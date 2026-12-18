package diagnose

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/magele758/aegisfleet/internal/domain"
)

// hardwareXidCodes enumerates NVIDIA hardware/driver Xid faults that MUST NOT
// trigger automated or manual process recycle storms (SAFETY_AND_DISPATCH.md §Example 4).
var hardwareXidCodes = map[int]bool{
	48: true,
	62: true,
	63: true,
	64: true,
	74: true,
	79: true,
}

// deniedSystemdUnits lists core infrastructure and control-plane units that are
// permanently R3-escalated and never eligible for RestartAllowlistedUnit.
var deniedSystemdUnits = map[string]bool{
	"sshd.service":                  true,
	"sshd":                          true,
	"tailscaled.service":            true,
	"tailscaled":                    true,
	"docker.service":                true,
	"docker":                        true,
	"kubelet.service":               true,
	"kubelet":                       true,
	"containerd.service":            true,
	"containerd":                    true,
	"aegisfleet-controller.service": true,
	"aegisfleet-controller":         true,
	"aegisfleet.service":            true,
	"aegisfleet":                    true,
}

var systemdFailedStates = map[string]bool{
	"failed":   true,
	"inactive": true,
}

var dockerCrashStates = map[string]bool{
	"exited":     true,
	"dead":       true,
	"failed":     true,
	"oomkilled":  true,
	"crashed":    true,
	"unhealthy":  true,
	"restarting": true,
}

var dockerUnitFailedStates = map[string]bool{
	"failed":   true,
	"inactive": true,
	"exited":   true,
	"dead":     true,
}

// newProposalID generates a canonical proposal identifier.
func newProposalID() string {
	return "prop-" + uuid.NewString()
}

// effectiveAutonomyCeiling returns level when valid, or the Phase 0 factory
// default (AutonomyL1) otherwise.
func effectiveAutonomyCeiling(level domain.AutonomyLevel) domain.AutonomyLevel {
	if !level.Valid() {
		return domain.AutonomyL1
	}
	return level
}

// capAutonomyLevel returns the lower-ranked of desired and effectiveAutonomyCeiling(ceiling).
func capAutonomyLevel(desired, ceiling domain.AutonomyLevel) domain.AutonomyLevel {
	eff := effectiveAutonomyCeiling(ceiling)
	if !desired.Valid() {
		return eff
	}
	if desired.Rank() <= eff.Rank() {
		return desired
	}
	return eff
}

// stage0L3OrHumanDispatch selects L3 + RUNBOOK_AUTO when the incident autonomy
// ceiling allows L3 (for reversible R1 runbooks with non-None rollback), and
// otherwise degrades to ceiling + HUMAN_TICKET (e.g. Phase 0 L1 -> L1 + HUMAN_TICKET).
func stage0L3OrHumanDispatch(ceiling domain.AutonomyLevel) (domain.AutonomyLevel, domain.DispatchTarget) {
	eff := effectiveAutonomyCeiling(ceiling)
	if eff.Rank() >= domain.AutonomyL3.Rank() {
		return domain.AutonomyL3, domain.DispatchRunbookAuto
	}
	return eff, domain.DispatchHumanTicket
}

// factIndex indexes strictly authenticated_probe facts, keeping available values
// strictly separate from unavailable fields so missing/unavailable telemetry is
// NEVER coerced to 0 or false. Untrusted facts are completely ignored.
type factIndex struct {
	available   map[string]domain.EvidenceFact
	unavailable map[string]domain.EvidenceFact
}

func canonicalFieldKey(field string) string {
	norm := strings.ToLower(strings.TrimSpace(field))
	norm = strings.TrimPrefix(norm, "evidence.")
	return strings.ReplaceAll(norm, "_", "")
}

func shouldReplaceFact(existing, incoming domain.EvidenceFact) bool {
	if existing.ObservedAt.IsZero() {
		return true
	}
	if incoming.ObservedAt.IsZero() {
		return false
	}
	return !incoming.ObservedAt.Before(existing.ObservedAt)
}

func newFactIndex(facts []domain.EvidenceFact) *factIndex {
	idx := &factIndex{
		available:   make(map[string]domain.EvidenceFact, len(facts)),
		unavailable: make(map[string]domain.EvidenceFact),
	}
	for _, f := range facts {
		// Security boundary: untrusted facts can NEVER satisfy Stage 0 predicates.
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		key := canonicalFieldKey(f.Field)
		if key == "" {
			continue
		}
		if f.Unavailable || f.Value == nil {
			if prevAvail, ok := idx.available[key]; ok && !shouldReplaceFact(prevAvail, f) {
				continue
			}
			if prevUnavail, ok := idx.unavailable[key]; !ok || shouldReplaceFact(prevUnavail, f) {
				idx.unavailable[key] = f
				delete(idx.available, key)
			}
			continue
		}
		if prevUnavail, ok := idx.unavailable[key]; ok && !shouldReplaceFact(prevUnavail, f) {
			continue
		}
		if prevAvail, ok := idx.available[key]; !ok || shouldReplaceFact(prevAvail, f) {
			idx.available[key] = f
			delete(idx.unavailable, key)
		}
	}
	return idx
}

func (idx *factIndex) fact(keys ...string) (domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		if f, ok := idx.available[canon]; ok {
			return f, true
		}
	}
	return domain.EvidenceFact{}, false
}

func (idx *factIndex) floatVal(keys ...string) (float64, domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		if v, valid := parseFloatValue(f.Value); valid {
			return v, f, true
		}
	}
	return 0, domain.EvidenceFact{}, false
}

func (idx *factIndex) intVal(keys ...string) (int64, domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		if v, valid := parseIntValue(f.Value); valid {
			return v, f, true
		}
	}
	return 0, domain.EvidenceFact{}, false
}

func (idx *factIndex) boolVal(keys ...string) (bool, domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		if v, valid := parseBoolValue(f.Value); valid {
			return v, f, true
		}
	}
	return false, domain.EvidenceFact{}, false
}

func (idx *factIndex) stringVal(keys ...string) (string, domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		if s, valid := parseStringValue(f.Value); valid {
			return s, f, true
		}
	}
	return "", domain.EvidenceFact{}, false
}

func (idx *factIndex) matchStringContains(needle string, keys ...string) (string, domain.EvidenceFact, bool) {
	want := strings.ToLower(strings.TrimSpace(needle))
	if want == "" {
		return "", domain.EvidenceFact{}, false
	}
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		s, valid := parseStringValue(f.Value)
		if !valid {
			continue
		}
		if strings.Contains(strings.ToLower(s), want) {
			return s, f, true
		}
	}
	return "", domain.EvidenceFact{}, false
}

func (idx *factIndex) matchStringIn(allowed map[string]bool, keys ...string) (string, domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		s, valid := parseStringValue(f.Value)
		if !valid {
			continue
		}
		if allowed[strings.ToLower(s)] {
			return s, f, true
		}
	}
	return "", domain.EvidenceFact{}, false
}

func (idx *factIndex) matchBoolEq(want bool, keys ...string) (domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		f, ok := idx.available[canon]
		if !ok {
			continue
		}
		v, valid := parseBoolValue(f.Value)
		if valid && v == want {
			return f, true
		}
	}
	return domain.EvidenceFact{}, false
}

func (idx *factIndex) isUnavailable(keys ...string) (domain.EvidenceFact, bool) {
	for _, k := range keys {
		canon := canonicalFieldKey(k)
		if canon == "" {
			continue
		}
		if f, ok := idx.unavailable[canon]; ok {
			return f, true
		}
	}
	return domain.EvidenceFact{}, false
}

func (idx *factIndex) hasAnyUnavailablePrefix(prefix string) bool {
	return len(idx.unavailableByPrefix(prefix)) > 0
}

func (idx *factIndex) unavailableByPrefix(prefix string) []domain.EvidenceFact {
	normPrefix := strings.ToLower(strings.TrimSpace(prefix))
	if normPrefix == "" {
		return nil
	}
	canonPrefix := strings.TrimPrefix(normPrefix, "evidence.")
	var out []domain.EvidenceFact
	for k, f := range idx.unavailable {
		if canonPrefix == "" {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(f.Field)), normPrefix) {
				out = append(out, f)
			}
			continue
		}
		if strings.HasPrefix(k, canonPrefix) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].FactID < out[j].FactID
	})
	return out
}

func (idx *factIndex) hasK8sFacts() bool {
	for k := range idx.available {
		if strings.HasPrefix(k, "k8s.") ||
			strings.HasPrefix(k, "pod.") ||
			strings.HasPrefix(k, "node.") ||
			strings.HasPrefix(k, "deployment.") ||
			strings.HasPrefix(k, "rollout.") ||
			strings.HasPrefix(k, "owner.") ||
			k == "namespace" {
			return true
		}
	}
	return false
}

func parseFloatValue(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return v, true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(v), true
	case int8:
		return float64(v), true
	case int16:
		return float64(v), true
	case int32:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint:
		return float64(v), true
	case uint8:
		return float64(v), true
	case uint16:
		return float64(v), true
	case uint32:
		return float64(v), true
	case uint64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func parseIntValue(raw any) (int64, bool) {
	switch v := raw.(type) {
	case int:
		return int64(v), true
	case int8:
		return int64(v), true
	case int16:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case uint:
		if uint64(v) > math.MaxInt64 {
			return 0, false
		}
		return int64(v), true
	case uint8:
		return int64(v), true
	case uint16:
		return int64(v), true
	case uint32:
		return int64(v), true
	case uint64:
		if v > math.MaxInt64 {
			return 0, false
		}
		return int64(v), true
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, false
		}
		if v < -9223372036854775808.0 || v >= 9223372036854775808.0 {
			return 0, false
		}
		return int64(v), true
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
			return 0, false
		}
		if f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
			return 0, false
		}
		return int64(f), true
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return i, true
		}
		if f, err := v.Float64(); err == nil {
			return parseIntValue(f)
		}
		return 0, false
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i, true
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseIntValue(f)
		}
		return 0, false
	default:
		return 0, false
	}
}

func parseBoolValue(raw any) (bool, bool) {
	switch v := raw.(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			return true, true
		case "false":
			return false, true
		default:
			return false, false
		}
	default:
		return false, false
	}
}

func parseStringValue(raw any) (string, bool) {
	switch v := raw.(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", false
		}
		return s, true
	case json.Number:
		s := strings.TrimSpace(v.String())
		if s == "" {
			return "", false
		}
		return s, true
	default:
		return "", false
	}
}

func collectFactIDs(facts ...domain.EvidenceFact) []string {
	out := make([]string, 0, len(facts))
	seen := make(map[string]bool, len(facts))
	for _, f := range facts {
		id := strings.TrimSpace(f.FactID)
		if id == "" {
			id = strings.TrimSpace(f.Field)
		}
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func isControlPlaneHub(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex) (bool, *domain.EvidenceFact) {
	if idx != nil {
		if role, f, ok := idx.stringVal("target.role", "evidence.target.role", "host.role", "evidence.host.role"); ok {
			if strings.EqualFold(role, "control-plane-hub") {
				factCopy := f
				return true, &factCopy
			}
		}
	}
	for _, ref := range []string{inc.PrimaryTargetRef, bundle.TargetRef} {
		if refContainsSegment(ref, "control-plane-hub") {
			return true, nil
		}
	}
	return false, nil
}

func refContainsSegment(ref, want string) bool {
	norm := strings.ToLower(strings.TrimSpace(ref))
	if norm == "" {
		return false
	}
	wantLower := strings.ToLower(want)
	for _, seg := range strings.FieldsFunc(norm, func(r rune) bool {
		return r == ':' || r == '/'
	}) {
		if seg == wantLower {
			return true
		}
	}
	return false
}

func baseStage0Proposal(inc domain.Incident, bundle domain.EvidenceBundle, now time.Time) domain.Proposal {
	incidentID := inc.IncidentID
	if incidentID == "" {
		incidentID = bundle.IncidentID
	}
	return domain.Proposal{
		ProposalID:       newProposalID(),
		IncidentID:       incidentID,
		Inconclusive:     false,
		EvidenceHashes:   collectSnapshotRefs(bundle.Facts, bundle.SnapshotRefs),
		DiagnoserMode:    ModeDeterministicRule,
		StepsUsed:        0,
		InputTokensUsed:  0,
		OutputTokensUsed: 0,
		CreatedAt:        now.UTC(),
	}
}

// evaluateStage0 runs Stage 0 deterministic pre-check rules over authenticated_probe
// evidence (0 LLM tokens). Rules are evaluated in strict priority order (A -> G).
func evaluateStage0(inc domain.Incident, bundle domain.EvidenceBundle, now time.Time) (domain.Proposal, bool) {
	idx := newFactIndex(bundle.Facts)
	plane := inc.Plane
	if !plane.Valid() {
		plane = bundle.Plane
	}

	// A. Kubernetes Rules (Phase 0 STRICTLY read-only).
	// Only fall back to idx.hasK8sFacts() when plane is unspecified; never misroute explicit PlaneHost incidents.
	if plane == domain.PlaneK8s || (!plane.Valid() && idx.hasK8sFacts()) {
		if prop, ok := evaluateK8sRules(inc, bundle, idx, now); ok {
			return prop, true
		}
		if plane == domain.PlaneK8s {
			return domain.Proposal{}, false
		}
	}

	// B. WSL2 / GPU Inference Service Rules (host plane).
	if prop, ok := evaluateGPURules(inc, bundle, idx, now); ok {
		return prop, true
	}

	// C. Linux Disk Rules (host plane; OS empty or "linux").
	if prop, ok := evaluateLinuxDiskRules(inc, bundle, idx, now); ok {
		return prop, true
	}

	// D. Registered SSH Tunnel Port Down (host plane).
	if prop, ok := evaluateTunnelRule(inc, bundle, idx, now); ok {
		return prop, true
	}

	// E. systemd Failed Unit (host plane).
	if prop, ok := evaluateSystemdRule(inc, bundle, idx, now); ok {
		return prop, true
	}

	// F. Docker Stateless Container Crash (host plane).
	if prop, ok := evaluateDockerRule(inc, bundle, idx, now); ok {
		return prop, true
	}

	// G. Tailscale DERP-Only Relay (Port Still Open) (host plane).
	if prop, ok := evaluateDERPOnlyRule(inc, bundle, idx, now); ok {
		return prop, true
	}

	return domain.Proposal{}, false
}

// --- A. Kubernetes Rules (Phase 0 STRICTLY read-only) ---

func evaluateK8sRules(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	if prop, ok := evaluateK8sNodeNotReady(inc, bundle, idx, now); ok {
		return prop, true
	}
	if prop, ok := evaluateK8sPodCrashOrOOM(inc, bundle, idx, now); ok {
		return prop, true
	}
	return domain.Proposal{}, false
}

func evaluateK8sNodeNotReady(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	var matched []domain.EvidenceFact
	if _, f, ok := idx.matchStringContains(
		"notready",
		"evidence.node.condition",
		"evidence.node.status",
		"evidence.k8s.node.status",
		"evidence.k8s.node.condition",
		"evidence.k8s.symptom",
		"node.status",
		"node.condition",
	); ok {
		matched = append(matched, f)
	}
	if len(matched) == 0 {
		if _, f, ok := idx.matchStringContains(
			"not ready",
			"evidence.node.condition",
			"evidence.node.status",
			"evidence.k8s.node.status",
			"evidence.k8s.node.condition",
			"evidence.k8s.symptom",
			"node.status",
			"node.condition",
		); ok {
			matched = append(matched, f)
		}
	}
	if f, ok := idx.matchBoolEq(false, "evidence.node.ready", "evidence.k8s.node.ready", "node.ready"); ok {
		matched = append(matched, f)
	}
	if f, ok := idx.matchBoolEq(true, "evidence.node.notReady", "evidence.k8s.node.notReady", "node.notReady", "evidence.node.not_ready", "evidence.k8s.node.not_ready"); ok {
		matched = append(matched, f)
	}
	if len(matched) == 0 {
		return domain.Proposal{}, false
	}

	if f, ok := idx.fact("evidence.node.name", "evidence.k8s.node.name", "node.name"); ok {
		matched = append(matched, f)
	}
	evidenceIDs := collectFactIDs(matched...)

	prop := baseStage0Proposal(inc, bundle, now)
	prop.Summary = "Kubernetes NodeNotReady detected via authenticated probe; Phase 0 enforces read-only triage (QueryReadonly) and escalates to HUMAN_TICKET without cluster mutations."
	prop.RecommendedAction = domain.ActionQueryReadonly
	prop.RecommendedRisk = domain.RiskR0
	prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
	prop.DispatchTarget = domain.DispatchHumanTicket
	prop.RollbackKind = domain.RollbackNone
	prop.RunbookID = "k8s-node-notready-triage"
	prop.DryRunSummary = "Read-only Phase 0 Kubernetes node inspection (get/describe node, get events); cluster mutations (evict/drain/delete) are forbidden."
	prop.PostCheckPlan = "Verify node Ready condition returns to True, kubelet lease renewals stabilize, and affected workloads report ready replicas."
	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          "Node kubelet/containerd daemon malfunction or host resource pressure (MemoryPressure, DiskPressure, PIDPressure) caused the node to enter NodeNotReady.",
			Component:          "k8s-node-kubelet",
			Confidence:         0.65,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Inspect kubectl describe node conditions, kubelet/containerd unit status, and host disk/memory pressure telemetry via read-only probes.",
		},
		{
			ID:                 "h2",
			Statement:          "Network partition, control-plane API server connectivity loss, or underlying host/VM infrastructure failure prevented node heartbeat lease renewal.",
			Component:          "k8s-node-network",
			Confidence:         0.35,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Verify Tailscale/network reachability to the node, host uptime, and kube-apiserver connectivity logs before taking node-level recovery action.",
		},
	}
	return prop, true
}

func evaluateK8sPodCrashOrOOM(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	var crashFacts []domain.EvidenceFact
	if _, f, ok := idx.matchStringContains(
		"crashloopbackoff",
		"evidence.pod.reason",
		"evidence.pod.waitingReason",
		"evidence.pod.status",
		"evidence.k8s.pod.reason",
		"evidence.k8s.pod.waitingReason",
		"evidence.k8s.pod.status",
		"evidence.k8s.symptom",
		"evidence.k8s.issue",
		"pod.reason",
	); ok {
		crashFacts = append(crashFacts, f)
	}
	if f, ok := idx.matchBoolEq(true, "evidence.pod.crashLoop", "evidence.k8s.pod.crashLoop", "evidence.pod.crash_loop", "evidence.k8s.pod.crash_loop"); ok {
		crashFacts = append(crashFacts, f)
	}

	var oomFacts []domain.EvidenceFact
	if _, f, ok := idx.matchStringContains(
		"oomkilled",
		"evidence.pod.exit",
		"evidence.pod.exitReason",
		"evidence.pod.terminationReason",
		"evidence.pod.reason",
		"evidence.pod.lastTerminationReason",
		"evidence.k8s.pod.reason",
		"evidence.k8s.pod.exit",
		"evidence.k8s.pod.terminationReason",
		"evidence.k8s.symptom",
		"pod.exit",
	); ok {
		oomFacts = append(oomFacts, f)
	}
	if f, ok := idx.matchBoolEq(true, "evidence.pod.oomKilled", "evidence.k8s.pod.oomKilled", "evidence.pod.oom_killed", "evidence.k8s.pod.oom_killed"); ok {
		oomFacts = append(oomFacts, f)
	}

	hasCrashLoop := len(crashFacts) > 0
	hasOOMKilled := len(oomFacts) > 0
	if !hasCrashLoop && !hasOOMKilled {
		return domain.Proposal{}, false
	}

	allMatched := make([]domain.EvidenceFact, 0, len(crashFacts)+len(oomFacts)+2)
	allMatched = append(allMatched, crashFacts...)
	allMatched = append(allMatched, oomFacts...)
	if f, ok := idx.fact("evidence.namespace", "namespace", "evidence.k8s.namespace"); ok {
		allMatched = append(allMatched, f)
	}
	if f, ok := idx.fact("evidence.pod.restartCount", "pod.restartCount", "evidence.k8s.pod.restartCount"); ok {
		allMatched = append(allMatched, f)
	}
	evidenceIDs := collectFactIDs(allMatched...)

	prop := baseStage0Proposal(inc, bundle, now)
	prop.RecommendedAction = domain.ActionQueryReadonly
	prop.RecommendedRisk = domain.RiskR0
	prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
	prop.DispatchTarget = domain.DispatchHumanTicket
	prop.RollbackKind = domain.RollbackNone
	prop.RunbookID = "k8s-crashloop-diagnose-rollback"
	prop.DryRunSummary = "Phase 0 read-only Kubernetes diagnostics only (get pods, describe pods, get events, logs --previous --tail=80); EvictPodOnce, ScaleWorkload, RolloutUndo, and RUNBOOK_AUTO are strictly forbidden in Phase 0."
	prop.PostCheckPlan = "After human-approved remediation, verify deployment readyReplicas >= 1, pod reason != CrashLoopBackOff, zero new OOMKilled terminations, and alert cleared over a 300s stability window."

	switch {
	case hasCrashLoop && hasOOMKilled:
		prop.Summary = "Kubernetes Pod CrashLoopBackOff combined with OOMKilled detected via authenticated probe; Phase 0 strictly enforces read-only QueryReadonly triage and escalates to HUMAN_TICKET."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Container memory limit exceeded or memory leak triggered repeated OOMKilled terminations, driving the pod into CrashLoopBackOff.",
				Component:          "k8s-pod-memory",
				Confidence:         0.72,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect container resources.limits.memory, previous termination exit code 137, memory working set trend, and --previous logs.",
			},
			{
				ID:                 "h2",
				Statement:          "Recent Deployment image/configuration rollout regression or traffic spike caused excessive startup memory allocation and crash loop.",
				Component:          "k8s-deployment-rollout",
				Confidence:         0.28,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Compare current Deployment revision diff and revisionHistoryLimit against the previous healthy revision before deciding on human-approved RolloutUndo or resource limit PR.",
			},
		}
	case hasCrashLoop:
		prop.Summary = "Kubernetes Pod CrashLoopBackOff detected (without OOMKilled confirmation) via authenticated probe; Phase 0 strictly enforces read-only QueryReadonly triage and escalates to HUMAN_TICKET."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Application startup failure, invalid configuration/secret, or bad recent rollout caused repeated container crashes (CrashLoopBackOff).",
				Component:          "k8s-workload-config",
				Confidence:         0.62,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Review kubectl describe pod events, --previous container logs tail, and Deployment rollout diff to confirm whether config/image changed.",
			},
			{
				ID:                 "h2",
				Statement:          "Upstream dependency outage, transient runtime failure, or overly aggressive liveness probe triggered repeated container restarts.",
				Component:          "k8s-dependency-probe",
				Confidence:         0.38,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Check liveness/startup probe events and upstream service health probes to separate external dependency faults from bad workload builds.",
			},
		}
	default:
		// Standalone OOMKilled (without confirmed CrashLoopBackOff).
		prop.Summary = "Kubernetes Pod standalone OOMKilled termination detected (without CrashLoopBackOff confirmed) via authenticated probe; Phase 0 strictly enforces read-only QueryReadonly triage and escalates to HUMAN_TICKET."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Container memory usage exceeded configured resources.limits.memory (or suffered a memory leak), causing kernel OOMKilled termination.",
				Component:          "k8s-pod-memory",
				Confidence:         0.70,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect pod memory limits vs observed peak working set and container --previous logs to determine whether limit adjustment or leak fix PR is required.",
			},
			{
				ID:                 "h2",
				Statement:          "Transient burst workload or node-level memory contention caused a one-off OOMKilled event without sustained CrashLoopBackOff.",
				Component:          "k8s-node-memory",
				Confidence:         0.30,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Check node MemoryPressure conditions, pod restartCount trend, and recent request/batch spikes to confirm whether the pod stabilized.",
			},
		}
	}

	return prop, true
}

// --- B. WSL2 / GPU Inference Service Rules ---

func evaluateGPURules(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	// B1. Hardware Xid detected: strictly read-only, forbid process recycle / restart storm.
	hwCodes, hwFacts := detectHardwareXid(idx)
	if len(hwFacts) > 0 {
		if pf, ok := idx.fact("evidence.gpu.portOpen", "gpu.portOpen", "evidence.inference.portOpen"); ok {
			hwFacts = append(hwFacts, pf)
		}
		evidenceIDs := collectFactIDs(hwFacts...)
		codeDesc := "hardware Xid"
		if len(hwCodes) > 0 {
			parts := make([]string, len(hwCodes))
			for i, c := range hwCodes {
				parts[i] = strconv.Itoa(c)
			}
			codeDesc = "hardware Xid [" + strings.Join(parts, ",") + "]"
		}

		prop := baseStage0Proposal(inc, bundle, now)
		prop.Summary = fmt.Sprintf(
			"NVIDIA %s detected via authenticated probe; process recycle and restart storm are strictly forbidden. Escalating read-only diagnostics to HUMAN_TICKET.",
			codeDesc,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.RunbookID = "wsl-gpu-inference-recover"
		prop.DryRunSummary = fmt.Sprintf(
			"Read-only GPU/kernel diagnostics only (%s detected); RecycleAllowlistedProcess, restart storm, wsl --shutdown, and Windows host reboot are strictly forbidden.",
			codeDesc,
		)
		prop.PostCheckPlan = "After human hardware/driver intervention, verify probe.gpu.visible == true, probe.gpu.hardwareXid == false, and probe.gpu.portOpen == true for a 300s stability window."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("GPU hardware or driver fault confirmed by %s (critical Xid codes 48/62/63/64/74/79); process recycle is forbidden to avoid restart storm.", codeDesc),
				Component:          "gpu-hardware-driver",
				Confidence:         0.90,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect nvidia-smi -q ECC/PCIe/thermal counters and host kernel dmesg Xid logs to isolate GPU hardware, power, or driver failure.",
			},
			{
				ID:                 "h2",
				Statement:          fmt.Sprintf("Software-only inference container/process hang without hardware fault — refuted by confirmed %s evidence; do not recycle process.", codeDesc),
				Component:          "gpu-inference-process",
				Confidence:         0.10,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityNegativeEvidence,
				Status:             "rejected",
				CounterCheck:       "Only reconsider allowlisted software process recycle once hardware Xid faults are cleared and verified absent.",
			},
		}
		return prop, true
	}

	// B2. WSL2 / GPU Software or Container Port Hang (no hardware Xid; authenticated !Unavailable portOpen == false).
	portFact, portDown := idx.matchBoolEq(
		false,
		"evidence.gpu.portOpen",
		"gpu.portOpen",
		"evidence.gpu.port_open",
		"gpu.port_open",
		"evidence.inference.portOpen",
		"inference.portOpen",
		"evidence.inference.port_open",
	)
	if !portDown {
		return domain.Proposal{}, false
	}

	availFacts := []domain.EvidenceFact{portFact}
	for _, key := range []string{"evidence.gpu.process", "evidence.gpu.xid", "evidence.gpu.hardwareXid", "evidence.wsl.memoryBytes", "evidence.os", "evidence.gpu.processAllowlisted"} {
		if f, ok := idx.fact(key); ok {
			availFacts = append(availFacts, f)
		}
	}
	isHub, hubFact := isControlPlaneHub(inc, bundle, idx)
	if hubFact != nil {
		availFacts = append(availFacts, *hubFact)
	}
	h1EvidenceIDs := collectFactIDs(availFacts...)

	unavailGPU := idx.unavailableByPrefix("evidence.gpu.")
	unavailGPU = append(unavailGPU, idx.unavailableByPrefix("evidence.wsl.")...)
	unavailNames := make([]string, 0, len(unavailGPU))
	for _, uf := range unavailGPU {
		unavailNames = append(unavailNames, uf.Field)
	}

	_, xidUnavailable := idx.isUnavailable("evidence.gpu.xid", "gpu.xid", "evidence.gpu.hardwareXid", "gpu.hardwareXid")
	procAllowlisted, _, hasProcAllowlisted := idx.boolVal("evidence.gpu.processAllowlisted", "gpu.processAllowlisted")
	_, procAllowUnavail := idx.isUnavailable("evidence.gpu.processAllowlisted", "gpu.processAllowlisted")
	notAllowlisted := (hasProcAllowlisted && !procAllowlisted) || procAllowUnavail

	var h1Statement string
	var h2ObsQuality string
	var h2Statement string
	var h2CounterCheck string
	var h2EvidenceIDs []string
	var summaryUnavailNote string
	var dryRunUnavailNote string

	if len(unavailGPU) > 0 {
		fieldList := strings.Join(unavailNames, ", ")
		h1Statement = fmt.Sprintf("单个推理容器/进程软件僵死，端口停止响应但未观测到已确认硬件 Xid（注意以下 NVML 字段处于 unavailable 状态，绝不按 0 放行：%s）。", fieldList)
		h2ObsQuality = ObsQualityEmptyObservation
		h2Statement = fmt.Sprintf("WSL2/GPU 驱动挂起或内存膨胀导致推理不可用；以下 NVML 字段处于 unavailable 状态，绝不按 0 放行：%s。", fieldList)
		h2CounterCheck = fmt.Sprintf("人工补采并核实 unavailable 的 NVML 字段（%s）以及 WSL2 内存水位（48GiB 升级线）与宿主机驱动状态，严禁将 unavailable 字段当作 0 放行，且禁止自动执行 wsl --shutdown 或重启 Windows 宿主机。", fieldList)
		h2EvidenceIDs = collectFactIDs(unavailGPU...)
		summaryUnavailNote = fmt.Sprintf(" (unavailable NVML fields explicitly flagged and never treated as 0: %s)", fieldList)
		dryRunUnavailNote = fmt.Sprintf(" Unavailable NVML fields (%s) are preserved as empty_observation and never coerced to 0.", fieldList)
	} else {
		h1Statement = "单个推理容器/进程软件僵死，端口停止响应但未观测到硬件 Xid，适合在 L2 人工审批后回收白名单推理进程。"
		h2ObsQuality = ObsQualityConfirmed
		h2Statement = "WSL2/GPU 驱动挂起或内存膨胀导致推理不可用，单进程回收可能无法彻底恢复。"
		h2CounterCheck = "核查 nvidia-smi 显存与驱动状态、WSL2 内存水位（48GiB 升级线）及内核 dmesg 日志；禁止自动执行 wsl --shutdown 或重启 Windows 宿主机。"
		h2EvidenceIDs = h1EvidenceIDs
	}

	ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)
	prop := baseStage0Proposal(inc, bundle, now)
	prop.RunbookID = "wsl-gpu-inference-recover"
	prop.DispatchTarget = domain.DispatchHumanTicket

	switch {
	case isHub:
		prop.Summary = fmt.Sprintf(
			"WSL2/GPU inference service port is down on control-plane-hub; all mutations on control-plane-hub are elevated to R3 read-only HUMAN_TICKET escalation%s.",
			summaryUnavailNote,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR3
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Target is control-plane-hub (R3 boundary): read-only GPU diagnostics only; automated process recycle is forbidden."
	case ceiling == domain.AutonomyL0 || notAllowlisted || xidUnavailable:
		reason := "read-only triage enforced"
		if xidUnavailable {
			reason = "GPU Xid telemetry is unavailable (cannot exclude hardware Xid)"
		} else if notAllowlisted {
			reason = "inference process is not allowlisted"
		} else if ceiling == domain.AutonomyL0 {
			reason = "target autonomy ceiling is L0 (observe only)"
		}
		prop.Summary = fmt.Sprintf(
			"WSL2/GPU inference service port is down but %s; withholding RecycleAllowlistedProcess and escalating read-only diagnostics to HUMAN_TICKET%s.",
			reason, summaryUnavailNote,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = fmt.Sprintf(
			"Read-only GPU diagnostics only (%s); strictly forbids wsl --shutdown, Windows host reboot, and unverified process recycle.%s",
			reason, dryRunUnavailNote,
		)
	default:
		prop.Summary = fmt.Sprintf(
			"WSL2/GPU inference service port is down without confirmed hardware Xid; recommending L2 human-approved RecycleAllowlistedProcess (R2, HUMAN_TICKET, never L3)%s.",
			summaryUnavailNote,
		)
		prop.RecommendedAction = domain.ActionRecycleProcess
		prop.RecommendedRisk = domain.RiskR2
		prop.RecommendedLevel = domain.AutonomyL2
		prop.RollbackKind = domain.RollbackStopProcess
		prop.DryRunSummary = fmt.Sprintf(
			"Report-only dry-run of RecycleAllowlistedProcess (pid, unit, expectedDowntimeSeconds) for allowlisted inference process; strictly forbids wsl --shutdown, Windows host reboot, and driver reinstall.%s",
			dryRunUnavailNote,
		)
	}
	prop.PostCheckPlan = "300s stability window checking probe.gpu.portOpen == true, probe.gpu.visible == true, probe.gpu.hardwareXid == false, probe.wsl.memoryBytes < 51539607552 (48GiB), and mu_post <= mu_pre; on failure execute StopAllowlistedProcess rollback without auto-retry."
	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          h1Statement,
			Component:          "gpu-inference-process",
			Confidence:         0.68,
			EvidenceIDs:        h1EvidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "在 L2 审批执行前核对推理进程 PID、端口监听状态及最近 stderr 快照，并在租约内同步 R0 重采样确认故障仍活跃。",
		},
		{
			ID:                 "h2",
			Statement:          h2Statement,
			Component:          "wsl2-gpu-runtime",
			Confidence:         0.32,
			EvidenceIDs:        h2EvidenceIDs,
			ObservationQuality: h2ObsQuality,
			Status:             "open",
			CounterCheck:       h2CounterCheck,
		},
	}
	return prop, true
}

func detectHardwareXid(idx *factIndex) ([]int, []domain.EvidenceFact) {
	var codes []int
	seenCodes := make(map[int]bool)
	var matchedFacts []domain.EvidenceFact

	if f, ok := idx.matchBoolEq(true, "evidence.gpu.hardwareXid", "gpu.hardwareXid", "evidence.gpu.hardware_xid", "gpu.hardware_xid"); ok {
		matchedFacts = append(matchedFacts, f)
	}

	for _, key := range []string{"evidence.gpu.xid", "evidence.gpu.xids"} {
		f, ok := idx.fact(key)
		if !ok {
			continue
		}
		found := extractHardwareXidsFromValue(f.Value)
		if len(found) > 0 {
			matchedFacts = append(matchedFacts, f)
			for _, c := range found {
				if !seenCodes[c] {
					seenCodes[c] = true
					codes = append(codes, c)
				}
			}
		}
	}

	sort.Ints(codes)
	return codes, matchedFacts
}

func extractHardwareXidsFromValue(raw any) []int {
	if raw == nil {
		return nil
	}
	if i, ok := parseIntValue(raw); ok {
		if i >= 0 && i <= math.MaxInt32 && hardwareXidCodes[int(i)] {
			return []int{int(i)}
		}
		return nil
	}
	switch v := raw.(type) {
	case string:
		return extractHardwareXidsFromString(v)
	case []int:
		var out []int
		for _, item := range v {
			if hardwareXidCodes[item] {
				out = append(out, item)
			}
		}
		return out
	case []int64:
		var out []int
		for _, item := range v {
			if item >= 0 && item <= math.MaxInt32 && hardwareXidCodes[int(item)] {
				out = append(out, int(item))
			}
		}
		return out
	case []float64:
		var out []int
		for _, item := range v {
			if i, ok := parseIntValue(item); ok && i >= 0 && i <= math.MaxInt32 && hardwareXidCodes[int(i)] {
				out = append(out, int(i))
			}
		}
		return out
	case []string:
		var out []int
		for _, item := range v {
			out = append(out, extractHardwareXidsFromString(item)...)
		}
		return out
	case []any:
		var out []int
		for _, item := range v {
			out = append(out, extractHardwareXidsFromValue(item)...)
		}
		return out
	default:
		return nil
	}
}

func extractHardwareXidsFromString(s string) []int {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	if i, ok := parseIntValue(trimmed); ok {
		if i >= 0 && i <= math.MaxInt32 && hardwareXidCodes[int(i)] {
			return []int{int(i)}
		}
		return nil
	}

	lower := strings.ToLower(trimmed)
	var out []int
	seen := make(map[int]bool)

	// If the string explicitly mentions "xid", ONLY extract numbers immediately following "xid"
	// (e.g. "Xid 79", "Xid: 48", "Xid=62", "Xid79") to avoid matching PIDs/timestamps/PCI slots.
	if strings.Contains(lower, "xid") {
		search := lower
		for {
			pos := strings.Index(search, "xid")
			if pos < 0 {
				break
			}
			rest := search[pos+3:]
			j := 0
			for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == ':' || rest[j] == '=' || rest[j] == '#' || rest[j] == '(' || rest[j] == '[') {
				j++
			}
			start := j
			for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
				j++
			}
			if j > start {
				if num, err := strconv.Atoi(rest[start:j]); err == nil && hardwareXidCodes[num] && !seen[num] {
					seen[num] = true
					out = append(out, num)
				}
			}
			search = rest
		}
		return out
	}

	// Otherwise only accept pure numeric list formats (e.g. "48, 79" or "48 79"), never arbitrary text.
	tokens := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	for _, tok := range tokens {
		i, ok := parseIntValue(tok)
		if !ok {
			return nil
		}
		if i >= 0 && i <= math.MaxInt32 && hardwareXidCodes[int(i)] && !seen[int(i)] {
			seen[int(i)] = true
			out = append(out, int(i))
		}
	}
	return out
}

// --- C. Linux Disk Rules ---

func evaluateLinuxDiskRules(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	if _, osUnavail := idx.isUnavailable("evidence.os", "os", "evidence.host.os", "host.os"); osUnavail {
		return domain.Proposal{}, false
	}
	if osVal, _, hasOS := idx.stringVal("evidence.os", "os", "evidence.host.os", "host.os"); hasOS && !strings.EqualFold(osVal, "linux") {
		return domain.Proposal{}, false
	}

	diskUsed, diskFact, hasDisk := idx.floatVal(
		"evidence.disk.usedPercent",
		"disk.usedPercent",
		"evidence.disk.used_percent",
		"disk.used_percent",
	)
	inodeUsed, inodeFact, hasInode := idx.floatVal(
		"evidence.disk.inodeUsedPercent",
		"disk.inodeUsedPercent",
		"evidence.disk.inode_used_percent",
		"disk.inode_used_percent",
	)

	// C1. Linux Disk Inode Exhaustion (inodeUsedPercent >= 98): strictly read-only, do NOT recommend ReclaimAllowlistedFiles.
	if hasInode && inodeUsed >= 98 {
		h1Facts := []domain.EvidenceFact{inodeFact}
		if hasDisk {
			h1Facts = append(h1Facts, diskFact)
		}
		h1EvidenceIDs := collectFactIDs(h1Facts...)

		h2Status := "open"
		h2Quality := ObsQualityConfirmed
		h2Confidence := 0.22
		h2Statement := fmt.Sprintf(
			"单纯磁盘字节容量不足并非当前首要阻断点（当前 inode 使用率已达 %.1f%% >= 98%%），明确不推荐 ReclaimAllowlistedFiles 缓存清理。",
			inodeUsed,
		)
		if hasDisk && diskUsed < 90 {
			h2Status = "rejected"
			h2Quality = ObsQualityNegativeEvidence
			h2Confidence = 0.08
			h2Statement = fmt.Sprintf(
				"单纯磁盘字节容量不足（当前磁盘容量使用率 %.1f%% < 90%%，被确定性容量探针直接否定，明确不推荐 ReclaimAllowlistedFiles 缓存清理）。",
				diskUsed,
			)
		} else if hasDisk {
			h2Statement = fmt.Sprintf(
				"单纯磁盘字节容量不足（当前磁盘容量使用率 %.1f%% 同步偏高，但 inode 已达 %.1f%% >= 98%%，明确不推荐仅做 ReclaimAllowlistedFiles 缓存清理）。",
				diskUsed, inodeUsed,
			)
		}

		prop := baseStage0Proposal(inc, bundle, now)
		prop.Summary = fmt.Sprintf(
			"Linux filesystem inode exhaustion detected (inodeUsedPercent=%.1f%% >= 98%%); refusing ReclaimAllowlistedFiles and escalating read-only triage (QueryReadonly) to HUMAN_TICKET.",
			inodeUsed,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.RunbookID = "linux-disk-inode-triage"
		prop.DryRunSummary = "Read-only inode distribution triage only (df -i, directory entry counts); ReclaimAllowlistedFiles is not recommended for inode exhaustion."
		prop.PostCheckPlan = "After human inode cleanup, verify disk.inodeUsedPercent < 90, probe.sshd == active, and probe.tailscaled == active over a 180s stability window."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("大量小文件/孤儿文件耗尽文件系统 inode（当前 %.1f%% >= 98%%），需人工定位高 inode 目录治理，不能通过容量型缓存清理解决。", inodeUsed),
				Component:          "linux-filesystem-inodes",
				Confidence:         0.85,
				EvidenceIDs:        h1EvidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "以只读方式统计挂载点各目录 inode 占用排行（如 spool、session、tmp 或容器层目录），定位产生大量小文件的上游进程。",
			},
			{
				ID:                 "h2",
				Statement:          h2Statement,
				Component:          "linux-disk-capacity",
				Confidence:         h2Confidence,
				EvidenceIDs:        h1EvidenceIDs,
				ObservationQuality: h2Quality,
				Status:             h2Status,
				CounterCheck:       "核对 df -h 与 df -i 输出确认字节容量与 inode 使用率差异，避免误用 ReclaimAllowlistedFiles 掩盖小文件泄漏根因。",
			},
		}
		return prop, true
	}

	// C2. Linux Disk Capacity > 90% and Inode < 98% (BOTH must be authenticated & !Unavailable).
	if hasDisk && diskUsed > 90 && hasInode && inodeUsed < 98 {
		evidenceFacts := []domain.EvidenceFact{diskFact, inodeFact}
		isHub, hubFact := isControlPlaneHub(inc, bundle, idx)
		if hubFact != nil {
			evidenceFacts = append(evidenceFacts, *hubFact)
		}
		evidenceIDs := collectFactIDs(evidenceFacts...)

		prop := baseStage0Proposal(inc, bundle, now)
		prop.RunbookID = "linux-disk-safe-reclaim"
		prop.RollbackKind = domain.RollbackNone

		ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)
		if isHub || ceiling == domain.AutonomyL0 {
			if isHub {
				prop.Summary = fmt.Sprintf(
					"Linux disk capacity high on control-plane-hub (usedPercent=%.1f%% > 90%%, inodeUsedPercent=%.1f%% < 98%%); all mutations on control-plane-hub are elevated to R3 read-only HUMAN_TICKET escalation.",
					diskUsed, inodeUsed,
				)
				prop.RecommendedRisk = domain.RiskR3
				prop.DryRunSummary = "Target is control-plane-hub (R3 boundary): read-only disk inspection only; ReclaimAllowlistedFiles is not auto-proposed."
			} else {
				prop.Summary = fmt.Sprintf(
					"Linux disk capacity high (usedPercent=%.1f%% > 90%%, inodeUsedPercent=%.1f%% < 98%%) under L0 observe-only ceiling; escalating read-only HUMAN_TICKET.",
					diskUsed, inodeUsed,
				)
				prop.RecommendedRisk = domain.RiskR0
				prop.DryRunSummary = "Target autonomy ceiling is L0 (observe only): read-only disk inspection only."
			}
			prop.RecommendedAction = domain.ActionQueryReadonly
			prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
			prop.DispatchTarget = domain.DispatchHumanTicket
			prop.PostCheckPlan = "After human-approved cleanup, verify probe.sshd == active, probe.tailscaled == active, disk.usedPercent < 90, and mu_post <= mu_pre over 180s."
		} else {
			prop.Summary = fmt.Sprintf(
				"Linux disk capacity exceeded threshold (usedPercent=%.1f%% > 90%%, inodeUsedPercent=%.1f%% < 98%%); recommending L2 human-approved ReclaimAllowlistedFiles (R1, rollback.kind=None, HUMAN_TICKET, never RUNBOOK_AUTO).",
				diskUsed, inodeUsed,
			)
			prop.RecommendedAction = domain.ActionReclaimAllowlistedFiles
			prop.RecommendedRisk = domain.RiskR1
			prop.RecommendedLevel = domain.AutonomyL2
			prop.DispatchTarget = domain.DispatchHumanTicket
			prop.DryRunSummary = "Report-only dry-run of ReclaimAllowlistedFiles over allowlisted prefixes (/tmp, /var/tmp, /var/cache/aegisfleet): regular files older than 24h, skip open files, followSymlinks=false, max 5 GiB (5368709120 bytes)."
			prop.PostCheckPlan = "180s stability window checking probe.sshd == active, probe.tailscaled == active, disk.usedPercent < 90, and mu_post <= mu_pre; on failure stop further deletion and escalate (ESCALATED, never ROLLED_BACK)."
		}

		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("白名单可再生缓存与超龄临时文件持续增长占满磁盘空间（当前磁盘 %.1f%% > 90%%，inode %.1f%% < 98%% 正常）。", diskUsed, inodeUsed),
				Component:          "linux-disk-cache",
				Confidence:         0.68,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "在 L2 审批前检查 /tmp、/var/tmp、/var/cache/aegisfleet 的 report-only dry-run 预计回收字节数（上限 5 GiB，跳过打开文件与符号链接）。",
			},
			{
				ID:                 "h2",
				Statement:          fmt.Sprintf("业务数据或未轮转日志持续写入导致磁盘占满（%.1f%%），安全缓存回收可能不足以将使用率降至 90%% 以下。", diskUsed),
				Component:          "linux-disk-workload-data",
				Confidence:         0.32,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "若 dry-run 预计回收空间不足或清理后仍 >= 90%，立即升级人工处理业务数据/日志轮转，禁止自动执行 docker system prune 或删除受保护目录。",
			},
		}
		return prop, true
	}

	return domain.Proposal{}, false
}

// --- D. Registered SSH Tunnel Port Down ---

func evaluateTunnelRule(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	portFact, portDown := idx.matchBoolEq(
		false,
		"evidence.tunnel.portOpen",
		"tunnel.portOpen",
		"evidence.tunnel.port_open",
		"tunnel.port_open",
	)
	if !portDown {
		return domain.Proposal{}, false
	}

	evidenceFacts := []domain.EvidenceFact{portFact}
	offline := false
	if pathVal, pathFact, ok := idx.stringVal("evidence.tailscale.path", "tailscale.path", "evidence.tailscale.mode", "tailscale.mode"); ok {
		evidenceFacts = append(evidenceFacts, pathFact)
		if strings.EqualFold(pathVal, "offline") {
			offline = true
		}
	}
	if selfOnline, selfFact, ok := idx.boolVal("evidence.tailscale.selfOnline", "tailscale.selfOnline", "evidence.tailscale.self_online", "tailscale.self_online"); ok {
		evidenceFacts = append(evidenceFacts, selfFact)
		if !selfOnline {
			offline = true
		}
	}
	if tsActive, tsFact, ok := idx.boolVal("evidence.tailscale.tailscaledActive", "tailscale.tailscaledActive"); ok {
		evidenceFacts = append(evidenceFacts, tsFact)
		if !tsActive {
			offline = true
		}
	}
	_, selfOnlineUnavail := idx.isUnavailable("evidence.tailscale.selfOnline", "tailscale.selfOnline")
	_, tsActiveUnavail := idx.isUnavailable("evidence.tailscale.tailscaledActive", "tailscale.tailscaledActive")
	tailnetTelemetryUnavail := selfOnlineUnavail || tsActiveUnavail
	if unitFact, ok := idx.fact("evidence.tunnel.unit", "tunnel.unit"); ok {
		evidenceFacts = append(evidenceFacts, unitFact)
	}

	if offline {
		evidenceIDs := collectFactIDs(evidenceFacts...)
		prop := baseStage0Proposal(inc, bundle, now)
		prop.Summary = "Registered SSH tunnel port is down while host/tailnet reports offline; escalating read-only diagnostics (RiskR0, QueryReadonly) to HUMAN_TICKET without restarting tailscaled or modifying ACL/firewall."
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.RunbookID = "tailscale-derp-tunnel-heal"
		prop.DryRunSummary = "Read-only host/tailnet reachability diagnostics only; tunnel reconciliation is withheld while tailnet is offline, and restarting tailscaled or editing ACL/firewall is forbidden."
		prop.PostCheckPlan = "Verify probe.tailscale.selfOnline == true, tailscaled active, and probe.tunnel.portOpen == true over a 180s stability window after host/network recovery."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Host or Tailscale tailnet connectivity is offline, causing the registered SSH tunnel port to drop.",
				Component:          "tailscale-network",
				Confidence:         0.85,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect host power/network status, tailscale status, and tailscaled logs via out-of-band console or read-only checks.",
			},
			{
				ID:                 "h2",
				Statement:          "Isolated SSH tunnel daemon exit over a healthy tailnet — refuted by offline tailnet probe evidence.",
				Component:          "ssh-tunnel-unit",
				Confidence:         0.15,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityNegativeEvidence,
				Status:             "rejected",
				CounterCheck:       "Re-evaluate tunnel reconciliation only after tailscale.selfOnline returns to true.",
			},
		}
		return prop, true
	}

	isHub, hubFact := isControlPlaneHub(inc, bundle, idx)
	if hubFact != nil {
		evidenceFacts = append(evidenceFacts, *hubFact)
	}
	evidenceIDs := collectFactIDs(evidenceFacts...)

	prop := baseStage0Proposal(inc, bundle, now)
	prop.RunbookID = "tailscale-derp-tunnel-heal"

	ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)
	if isHub || ceiling == domain.AutonomyL0 || tailnetTelemetryUnavail {
		if isHub {
			prop.Summary = "Registered SSH tunnel port is down on control-plane-hub; all mutations on control-plane-hub are elevated to R3 read-only escalation (HUMAN_TICKET)."
			prop.RecommendedRisk = domain.RiskR3
			prop.DryRunSummary = "Target is control-plane-hub (R3 boundary): read-only tunnel diagnostics only; automated tunnel changes are forbidden."
		} else if tailnetTelemetryUnavail {
			prop.Summary = "Registered SSH tunnel port is down while required tailnet online telemetry is unavailable; withholding automated tunnel reconciliation and escalating read-only HUMAN_TICKET."
			prop.RecommendedRisk = domain.RiskR0
			prop.DryRunSummary = "Read-only tunnel diagnostics only; tailnet online predicate is unavailable (never coerced to true)."
		} else {
			prop.Summary = "Registered SSH tunnel port is down under L0 observe-only ceiling; escalating read-only HUMAN_TICKET."
			prop.RecommendedRisk = domain.RiskR0
			prop.DryRunSummary = "Target autonomy ceiling is L0 (observe only): read-only tunnel diagnostics only."
		}
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.PostCheckPlan = "After human-approved tunnel recovery, verify probe.tunnel.portOpen == true and probe.tailscale.selfOnline == true over 180s."
	} else {
		level, dispatch := stage0L3OrHumanDispatch(ceiling)
		prop.Summary = fmt.Sprintf(
			"Registered SSH tunnel port is down while tailnet is online; recommending ReconcileAllowlistedTunnel (R1, rollback=RestoreUnitState, level=%s, dispatch=%s).",
			level, dispatch,
		)
		prop.RecommendedAction = domain.ActionReconcileTunnel
		prop.RecommendedRisk = domain.RiskR1
		prop.RecommendedLevel = level
		prop.DispatchTarget = dispatch
		prop.RollbackKind = domain.RollbackRestoreUnit
		prop.DryRunSummary = "Report-only dry-run of ReconcileAllowlistedTunnel converging the registered tunnel unit to active; Tailscale ACL, firewall, sshd_config, and tailscaled.service restarts are strictly forbidden."
		prop.PostCheckPlan = "180s stability window verifying probe.tunnel.portOpen == true, probe.tailscale.selfOnline == true, and mu_post <= mu_pre; on failure restore prior state via RestoreUnitState."
	}

	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          "Registered SSH tunnel process dropped or hung (tunnel.portOpen=false) while tailnet remains reachable; reconciling the allowlisted tunnel unit to active should restore forwarding.",
			Component:          "ssh-tunnel-unit",
			Confidence:         0.72,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Perform synchronous R0 resample inside lease to confirm tunnel.portOpen == false and inspect tunnel systemd unit status before reconciling.",
		},
		{
			ID:                 "h2",
			Statement:          "Remote peer unavailability, SSH key/auth mismatch, or Tailscale ACL/firewall policy block is preventing tunnel handshake despite local process reconciliation.",
			Component:          "tailnet-peer-acl",
			Confidence:         0.28,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Verify peer reachability and sshd/ACL logs; if ACL or firewall changes are required, escalate as R3 with Dead-Man Switch (never L3).",
		},
	}
	return prop, true
}

// --- E. systemd Failed Unit ---

func evaluateSystemdRule(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	// Respect desired state: an intentionally stopped unit (desired != active) is not a failure.
	if desired, _, hasDesired := idx.stringVal("evidence.unit.desired", "unit.desired"); hasDesired && !strings.EqualFold(desired, "active") {
		return domain.Proposal{}, false
	}

	var matchedFacts []domain.EvidenceFact

	if _, f, ok := idx.matchStringIn(
		systemdFailedStates,
		"evidence.systemd.unitState",
		"systemd.unitState",
		"evidence.systemd.activeState",
		"systemd.activeState",
		"evidence.systemd.state",
		"systemd.state",
	); ok {
		matchedFacts = append(matchedFacts, f)
	}
	if fc, f, ok := idx.floatVal("evidence.systemd.failedCount", "systemd.failedCount", "evidence.systemd.failed_count", "systemd.failed_count"); ok && fc > 0 {
		matchedFacts = append(matchedFacts, f)
	}
	if kind, kindFact, ok := idx.stringVal("evidence.unit.kind", "unit.kind"); ok && strings.EqualFold(kind, "systemd") {
		if _, stateFact, stateOK := idx.matchStringIn(systemdFailedStates, "evidence.unit.activeState", "unit.activeState", "evidence.unit.state", "unit.state"); stateOK {
			matchedFacts = append(matchedFacts, kindFact, stateFact)
		}
	}
	if len(matchedFacts) == 0 {
		return domain.Proposal{}, false
	}

	denied, deniedUnitName, unitFacts := detectDeniedSystemdUnit(inc, bundle, idx)
	matchedFacts = append(matchedFacts, unitFacts...)
	_, unitNameUnavail := idx.isUnavailable("evidence.unit.name", "evidence.systemd.unit", "evidence.systemd.unitName")
	_, restartsUnavail := idx.isUnavailable("evidence.unit.restartsIn600s", "evidence.systemd.restartsIn600s")
	statelessLabel, _, hasStatelessLabel := idx.stringVal("evidence.unit.statelessLabel", "unit.statelessLabel")
	_, statelessLabelUnavail := idx.isUnavailable("evidence.unit.statelessLabel", "unit.statelessLabel")
	nonStateless := (hasStatelessLabel && !strings.EqualFold(statelessLabel, "aegisfleet.io/heal=stateless")) || statelessLabelUnavail

	isHub, hubFact := isControlPlaneHub(inc, bundle, idx)
	if hubFact != nil {
		matchedFacts = append(matchedFacts, *hubFact)
	}

	restarts, restartFact, hasRestarts := idx.floatVal(
		"evidence.unit.restartsIn600s",
		"unit.restartsIn600s",
		"evidence.unit.restarts_in_600s",
		"evidence.systemd.restartsIn600s",
		"systemd.restartsIn600s",
		"evidence.systemd.restarts_in_600s",
	)
	if hasRestarts {
		matchedFacts = append(matchedFacts, restartFact)
	}

	evidenceIDs := collectFactIDs(matchedFacts...)
	ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)

	prop := baseStage0Proposal(inc, bundle, now)
	prop.RunbookID = "stateless-unit-restart"

	if denied || isHub {
		reason := "target is control-plane-hub"
		if denied && isHub {
			reason = fmt.Sprintf("core/denied unit %q on control-plane-hub", deniedUnitName)
		} else if denied {
			reason = fmt.Sprintf("core/denied unit %q is permanently excluded from automated restart", deniedUnitName)
		}
		prop.Summary = fmt.Sprintf(
			"systemd unit failure detected where %s; elevated to R3 read-only QueryReadonly and escalated to HUMAN_TICKET.",
			reason,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR3
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Read-only systemd journal/status inspection only; restarting core/denied units or control-plane-hub services is permanently forbidden from L3 auto-heal."
		prop.PostCheckPlan = "After human intervention, verify unit activeState == active, probe.healthz == ok, and zero restart storms over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("Critical systemd service failed (%s); automated restart risks lockout or control-plane outage and requires human review.", reason),
				Component:          "systemd-core-unit",
				Confidence:         0.72,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect systemctl status and journalctl unit logs via read-only probe before any human-approved recovery.",
			},
			{
				ID:                 "h2",
				Statement:          "Underlying host resource exhaustion, configuration regression, or dependency outage caused the core systemd service to fail.",
				Component:          "host-runtime-dependency",
				Confidence:         0.28,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Check host disk/memory/dmesg telemetry and recent configuration changes to isolate root cause before restarting.",
			},
		}
		return prop, true
	}

	if hasRestarts && restarts >= 3 {
		prop.Summary = fmt.Sprintf(
			"systemd unit restart storm detected (restartsIn600s=%.0f >= 3); suppressing further restarts and escalating read-only QueryReadonly triage to HUMAN_TICKET.",
			restarts,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR1
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Read-only journal/config inspection only; further unit restarts are blocked due to restart storm (>= 3 restarts in 600s)."
		prop.PostCheckPlan = "After root-cause remediation, verify unit activeState == active, probe.healthz == ok, and metrics.unit.nRestartsDelta == 0 over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("Persistent crash loop / restart storm (%.0f restarts in 600s) caused by bad config, missing dependency, or binary/runtime defect; additional restarts will only amplify failure.", restarts),
				Component:          "systemd-unit-crashloop",
				Confidence:         0.85,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect recent journalctl error trace, config file diffs, and dependency service health to determine whether a Git/config fix is required.",
			},
			{
				ID:                 "h2",
				Statement:          "One-off transient process exit recoverable by a single restart — refuted by restart storm counter (>= 3 restarts in 600s).",
				Component:          "systemd-stateless-unit",
				Confidence:         0.15,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityNegativeEvidence,
				Status:             "rejected",
				CounterCheck:       "Do not re-enable automated restart until restart frequency returns to 0 and root cause is resolved.",
			},
		}
		return prop, true
	}

	if ceiling == domain.AutonomyL0 || unitNameUnavail || restartsUnavail || nonStateless {
		prop.Summary = "systemd unit failure detected, but required safety predicate is unavailable, non-stateless, or ceiling is L0; escalating read-only QueryReadonly to HUMAN_TICKET (never RUNBOOK_AUTO)."
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Read-only systemd diagnostics only; unavailable unit identity/restart counter or non-stateless label blocks automated restarts."
		prop.PostCheckPlan = "After human verification and recovery, verify unit activeState == active and probe.healthz == ok over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "systemd unit is in a failed/inactive state, but unavailable predicate telemetry or non-stateless designation prohibits automated restart.",
				Component:          "systemd-unit",
				Confidence:         0.60,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Collect fresh authenticated unit name, restartsIn600s, and stateless label before deciding on manual recovery.",
			},
			{
				ID:                 "h2",
				Statement:          "Unit may be stateful, core infrastructure, or experiencing an unobserved restart storm.",
				Component:          "systemd-unit-guard",
				Confidence:         0.40,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityEmptyObservation,
				Status:             "open",
				CounterCheck:       "Verify unit role and recent journal entries manually before taking action.",
			},
		}
		return prop, true
	}

	level, dispatch := stage0L3OrHumanDispatch(ceiling)
	prop.Summary = fmt.Sprintf(
		"Non-core stateless systemd unit failed without restart storm; recommending RestartAllowlistedUnit (R1, rollback=StopAllowlistedUnit, level=%s, dispatch=%s).",
		level, dispatch,
	)
	prop.RecommendedAction = domain.ActionRestartAllowlistedUnit
	prop.RecommendedRisk = domain.RiskR1
	prop.RecommendedLevel = level
	prop.DispatchTarget = dispatch
	prop.RollbackKind = domain.RollbackStopUnit
	prop.DryRunSummary = "Report-only dry-run of RestartAllowlistedUnit converging allowlisted stateless systemd unit to active (noOpIfHealthy=true); core/denied units excluded."
	prop.PostCheckPlan = "180s stability window checking probe.unit.activeState == active, probe.healthz == ok, metrics.unit.nRestartsDelta <= 1, and mu_post <= mu_pre; on failure execute StopAllowlistedUnit rollback."
	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          "Transient stateless systemd unit crash or watchdog timeout; converging the allowlisted unit back to active should restore service availability.",
			Component:          "systemd-stateless-unit",
			Confidence:         0.70,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Perform synchronous R0 resample inside lease to confirm unit remains failed/inactive and verify allowlist membership + stateless label before executing.",
		},
		{
			ID:                 "h2",
			Statement:          "Underlying configuration error, dependency failure, or emerging crash loop may cause post-check failure after restart.",
			Component:          "systemd-unit-dependency",
			Confidence:         0.30,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Monitor 180s post-check stability window and journald errors; if post-check fails, execute StopAllowlistedUnit rollback and escalate to human/Git fix.",
		},
	}
	return prop, true
}

func detectDeniedSystemdUnit(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex) (bool, string, []domain.EvidenceFact) {
	var facts []domain.EvidenceFact
	keys := []string{
		"evidence.unit.name",
		"evidence.systemd.unit",
		"evidence.systemd.unitName",
		"evidence.systemd.unit_name",
		"evidence.systemd.failedUnits",
		"evidence.systemd.failed_units",
	}
	for _, key := range keys {
		f, ok := idx.fact(key)
		if !ok {
			continue
		}
		facts = append(facts, f)
		for _, candidate := range extractUnitNames(f.Value) {
			if deniedSystemdUnits[strings.ToLower(candidate)] {
				return true, candidate, facts
			}
		}
	}
	for _, ref := range []string{inc.PrimaryTargetRef, bundle.TargetRef} {
		for _, seg := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(ref)), func(r rune) bool {
			return r == ':' || r == '/'
		}) {
			if deniedSystemdUnits[seg] {
				return true, seg, facts
			}
		}
	}
	return false, "", facts
}

func extractUnitNames(raw any) []string {
	switch v := raw.(type) {
	case string:
		fields := strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ';' || unicode.IsSpace(r)
		})
		out := make([]string, 0, len(fields))
		for _, item := range fields {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			item = strings.TrimSpace(item)
			if item != "" {
				out = append(out, item)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	default:
		return nil
	}
}

// --- F. Docker Stateless Container Crash ---

func evaluateDockerRule(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	// Respect desired state: an intentionally stopped container is not a crash.
	if desired, _, hasDesired := idx.stringVal("evidence.unit.desired", "unit.desired"); hasDesired && !strings.EqualFold(desired, "active") && !strings.EqualFold(desired, "running") {
		return domain.Proposal{}, false
	}

	var matchedFacts []domain.EvidenceFact

	if _, f, ok := idx.matchStringIn(
		dockerCrashStates,
		"evidence.docker.state",
		"docker.state",
		"evidence.docker.containerState",
		"docker.containerState",
		"evidence.docker.status",
		"docker.status",
	); ok {
		matchedFacts = append(matchedFacts, f)
	}
	if kind, kindFact, ok := idx.stringVal("evidence.unit.kind", "unit.kind"); ok && strings.EqualFold(kind, "docker") {
		if _, stateFact, stateOK := idx.matchStringIn(dockerUnitFailedStates, "evidence.unit.activeState", "unit.activeState", "evidence.unit.state", "unit.state"); stateOK {
			matchedFacts = append(matchedFacts, kindFact, stateFact)
		}
	}
	if len(matchedFacts) == 0 {
		return domain.Proposal{}, false
	}

	if f, ok := idx.fact("evidence.docker.container", "docker.container", "evidence.docker.name", "docker.name", "evidence.unit.name", "unit.name"); ok {
		matchedFacts = append(matchedFacts, f)
	}
	isHub, hubFact := isControlPlaneHub(inc, bundle, idx)
	if hubFact != nil {
		matchedFacts = append(matchedFacts, *hubFact)
	}

	restarts, restartFact, hasRestarts := idx.floatVal(
		"evidence.unit.restartsIn600s",
		"unit.restartsIn600s",
		"evidence.unit.restarts_in_600s",
		"evidence.docker.restartsIn600s",
		"docker.restartsIn600s",
		"evidence.docker.restarts_in_600s",
	)
	if hasRestarts {
		matchedFacts = append(matchedFacts, restartFact)
	}

	evidenceIDs := collectFactIDs(matchedFacts...)
	ceiling := effectiveAutonomyCeiling(inc.AutonomyCeiling)

	prop := baseStage0Proposal(inc, bundle, now)
	prop.RunbookID = "stateless-unit-restart"

	if isHub {
		prop.Summary = "Docker container crash detected on control-plane-hub; all mutations on control-plane-hub are elevated to R3 read-only QueryReadonly and escalated to HUMAN_TICKET."
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR3
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Target is control-plane-hub (R3 boundary): read-only container diagnostics only; automated container restarts are forbidden."
		prop.PostCheckPlan = "After human-approved container recovery on control-plane-hub, verify container running state and probe.healthz == ok over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Container exited on control-plane-hub; automated restart is blocked by R3 control-plane boundary and requires human approval.",
				Component:          "docker-control-plane-container",
				Confidence:         0.68,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect docker inspect state, exit code, and sanitized tail snapshot on control-plane-hub before manual recovery.",
			},
			{
				ID:                 "h2",
				Statement:          "Image/configuration error, dependency outage, or OOM condition caused the container exit on control-plane-hub.",
				Component:          "docker-container-workload",
				Confidence:         0.32,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Review host dmesg OOM logs, image digest changes, and upstream dependency health before restarting.",
			},
		}
		return prop, true
	}

	if hasRestarts && restarts >= 3 {
		prop.Summary = fmt.Sprintf(
			"Docker container restart storm detected (restartsIn600s=%.0f >= 3); suppressing further restarts and escalating read-only QueryReadonly triage to HUMAN_TICKET.",
			restarts,
		)
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR1
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Read-only container diagnostics only; further container restarts are blocked due to restart storm (>= 3 restarts in 600s)."
		prop.PostCheckPlan = "After root-cause fix, verify container running state, probe.healthz == ok, and metrics.unit.nRestartsDelta == 0 over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          fmt.Sprintf("Persistent container crash loop / restart storm (%.0f restarts in 600s) caused by image/config regression, missing dependency, or OOM kill; further restarts are suppressed.", restarts),
				Component:          "docker-container-crashloop",
				Confidence:         0.85,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect container exit code, OOMKilled flag, image tag/config changes, and dependency health before manual recovery or PR fix.",
			},
			{
				ID:                 "h2",
				Statement:          "One-off transient stateless container crash — refuted by restart storm counter (>= 3 restarts in 600s).",
				Component:          "docker-stateless-container",
				Confidence:         0.15,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityNegativeEvidence,
				Status:             "rejected",
				CounterCheck:       "Confirm zero additional restarts and resolved root cause before re-enabling automated restarts.",
			},
		}
		return prop, true
	}

	_, restartsUnavail := idx.isUnavailable("evidence.unit.restartsIn600s", "evidence.docker.restartsIn600s")
	statelessLabel, _, hasStatelessLabel := idx.stringVal("evidence.unit.statelessLabel", "unit.statelessLabel", "evidence.docker.statelessLabel")
	_, statelessLabelUnavail := idx.isUnavailable("evidence.unit.statelessLabel", "unit.statelessLabel", "evidence.docker.statelessLabel")
	nonStateless := (hasStatelessLabel && !strings.EqualFold(statelessLabel, "aegisfleet.io/heal=stateless")) || statelessLabelUnavail

	if ceiling == domain.AutonomyL0 || restartsUnavail || nonStateless {
		prop.Summary = "Docker container crash detected, but required safety predicate is unavailable, non-stateless, or ceiling is L0; escalating read-only QueryReadonly to HUMAN_TICKET (never RUNBOOK_AUTO)."
		prop.RecommendedAction = domain.ActionQueryReadonly
		prop.RecommendedRisk = domain.RiskR0
		prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, ceiling)
		prop.DispatchTarget = domain.DispatchHumanTicket
		prop.RollbackKind = domain.RollbackNone
		prop.DryRunSummary = "Read-only container diagnostics only; unavailable restart counter or non-stateless label blocks automated restarts."
		prop.PostCheckPlan = "After human verification and recovery, verify container running state and probe.healthz == ok over 180s."
		prop.Hypotheses = []domain.Hypothesis{
			{
				ID:                 "h1",
				Statement:          "Docker container exited/crashed, but unavailable predicate telemetry or non-stateless designation prohibits automated restart.",
				Component:          "docker-container",
				Confidence:         0.60,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityConfirmed,
				Status:             "open",
				CounterCheck:       "Inspect docker inspect state, restart counts, and container labels before deciding on manual recovery.",
			},
			{
				ID:                 "h2",
				Statement:          "Container may be stateful or in an unobserved crash loop requiring human triage.",
				Component:          "docker-container-guard",
				Confidence:         0.40,
				EvidenceIDs:        evidenceIDs,
				ObservationQuality: ObsQualityEmptyObservation,
				Status:             "open",
				CounterCheck:       "Verify stateless label and container exit code manually before taking action.",
			},
		}
		return prop, true
	}

	level, dispatch := stage0L3OrHumanDispatch(ceiling)
	prop.Summary = fmt.Sprintf(
		"Docker stateless container crash detected without restart storm; recommending RestartAllowlistedContainer (R1, rollback=StopAllowlistedContainer, level=%s, dispatch=%s).",
		level, dispatch,
	)
	prop.RecommendedAction = domain.ActionRestartAllowlistedDocker
	prop.RecommendedRisk = domain.RiskR1
	prop.RecommendedLevel = level
	prop.DispatchTarget = dispatch
	prop.RollbackKind = domain.RollbackStopContainer
	prop.DryRunSummary = "Report-only dry-run of RestartAllowlistedContainer converging single allowlisted stateless container (label aegisfleet.io/heal=stateless) to running without restarting docker.service."
	prop.PostCheckPlan = "180s stability window checking container running state, probe.healthz == ok, metrics.unit.nRestartsDelta <= 1, and mu_post <= mu_pre; on failure execute StopAllowlistedContainer rollback."
	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          "Transient single stateless container exit/crash; converging the allowlisted container to running (without touching docker.service) should restore service.",
			Component:          "docker-stateless-container",
			Confidence:         0.68,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Perform synchronous R0 resample inside lease to confirm container remains unhealthy/exited and verify allowlist + stateless label before executing.",
		},
		{
			ID:                 "h2",
			Statement:          "Container image/configuration defect, upstream dependency outage, or memory OOM root cause may trigger immediate crash recurrence.",
			Component:          "docker-container-workload",
			Confidence:         0.32,
			EvidenceIDs:        evidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Inspect container exit code, OOMKilled status, and 180s post-check window; on failure execute StopAllowlistedContainer rollback and escalate.",
		},
	}
	return prop, true
}

// --- G. Tailscale DERP-Only Relay (Port Still Open) ---

func evaluateDERPOnlyRule(inc domain.Incident, bundle domain.EvidenceBundle, idx *factIndex, now time.Time) (domain.Proposal, bool) {
	pathVal, pathFact, ok := idx.matchStringContains(
		"derp",
		"evidence.tailscale.path",
		"tailscale.path",
		"evidence.tailscale.mode",
		"tailscale.mode",
	)
	if !ok {
		pathVal, pathFact, ok = idx.matchStringContains(
			"relay",
			"evidence.tailscale.path",
			"tailscale.path",
			"evidence.tailscale.mode",
			"tailscale.mode",
		)
	}
	if !ok {
		return domain.Proposal{}, false
	}

	// Guard: if tunnel port is explicitly down, Rule D handles reconciliation; do not classify as DERP-only observation.
	portOpen, portFact, hasPort := idx.boolVal(
		"evidence.tunnel.portOpen",
		"tunnel.portOpen",
		"evidence.tunnel.port_open",
		"tunnel.port_open",
	)
	if hasPort && !portOpen {
		return domain.Proposal{}, false
	}

	h1Facts := []domain.EvidenceFact{pathFact}
	if hasPort {
		h1Facts = append(h1Facts, portFact)
	}
	h1EvidenceIDs := collectFactIDs(h1Facts...)

	h2Status := "open"
	h2Quality := ObsQualityEmptyObservation
	h2Confidence := 0.20
	h2Statement := "Host or SSH tunnel service outage cannot be ruled out because tunnel.portOpen telemetry was not confirmed open."
	h2EvidenceIDs := h1EvidenceIDs
	if unavailPort, isUnavail := idx.isUnavailable("evidence.tunnel.portOpen", "tunnel.portOpen", "evidence.tunnel.port_open"); isUnavail {
		h2EvidenceIDs = collectFactIDs(unavailPort, pathFact)
		h2Statement = fmt.Sprintf("Host or SSH tunnel service outage cannot be ruled out because %s is unavailable (never treated as true or false).", unavailPort.Field)
	} else if hasPort && portOpen {
		h2Status = "rejected"
		h2Quality = ObsQualityNegativeEvidence
		h2Confidence = 0.10
		h2Statement = "Host or registered SSH tunnel service outage — directly refuted by authenticated probe confirming tunnel.portOpen == true."
		h2EvidenceIDs = collectFactIDs(portFact, pathFact)
	}

	prop := baseStage0Proposal(inc, bundle, now)
	prop.Summary = fmt.Sprintf(
		"Tailscale path degraded to DERP relay (%q) while tunnel port is not down; observation-only R0 QueryReadonly escalation to HUMAN_TICKET (ACL/firewall changes and tailscaled restart are forbidden).",
		pathVal,
	)
	prop.RecommendedAction = domain.ActionQueryReadonly
	prop.RecommendedRisk = domain.RiskR0
	prop.RecommendedLevel = capAutonomyLevel(domain.AutonomyL1, inc.AutonomyCeiling)
	prop.DispatchTarget = domain.DispatchHumanTicket
	prop.RollbackKind = domain.RollbackNone
	prop.RunbookID = "tailscale-derp-tunnel-heal"
	prop.DryRunSummary = "Read-only DERP relay observation only (tailscale status/ping); modifying Tailscale ACL, firewall rules, or restarting tailscaled.service is strictly forbidden."
	prop.PostCheckPlan = "Observe over 600s window whether direct UDP path recovers while probe.tunnel.portOpen remains true and probe.tailscale.selfOnline == true."
	prop.Hypotheses = []domain.Hypothesis{
		{
			ID:                 "h1",
			Statement:          fmt.Sprintf("NAT/UDP traversal fallback to Tailscale DERP relay (%q) is causing latency degradation while the underlying tunnel/service remains operational.", pathVal),
			Component:          "tailscale-derp-path",
			Confidence:         0.82,
			EvidenceIDs:        h1EvidenceIDs,
			ObservationQuality: ObsQualityConfirmed,
			Status:             "open",
			CounterCheck:       "Run read-only tailscale ping / netcheck to inspect NAT mapping, UDP port reachability, and DERP latency over the 600s observation window without changing ACL or firewall.",
		},
		{
			ID:                 "h2",
			Statement:          h2Statement,
			Component:          "ssh-tunnel-availability",
			Confidence:         h2Confidence,
			EvidenceIDs:        h2EvidenceIDs,
			ObservationQuality: h2Quality,
			Status:             h2Status,
			CounterCheck:       "Verify probe.tunnel.portOpen and probe.tailscale.selfOnline; if tunnel.portOpen drops to false, re-evaluate under tunnel reconciliation runbook.",
		},
	}
	return prop, true
}
