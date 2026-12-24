package diagnose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	ModeDeterministicRule = "deterministic_rule"
	ModeAdvisorLoop       = "advisor_loop"
	ModeAbstained         = "abstained"

	ObsQualityConfirmed        = "confirmed"
	ObsQualityNegativeEvidence = "negative_evidence"
	ObsQualityEmptyObservation = "empty_observation"
)

const (
	defaultAdvisorTimeout   = 30 * time.Second
	maxAdvisorResponseBytes = 1 << 20
	maxStructuredStringRune = 64
	maxIdentifierLen        = 128
	maxHostTargetRefLen     = 1024 // host:<kind>/<scope>/<path-escaped Windows service or NIC name>
	maxK8sDNSLabelRune      = 63
	maxK8sDNSSubdomainRune  = 253
	maxK8sScopedRefRune     = maxK8sDNSLabelRune + 1 + maxK8sDNSSubdomainRune // 317
	maxK8sContainerRefRune  = maxK8sScopedRefRune + 1 + maxK8sDNSLabelRune    // 381
)

var (
	ErrAdvisorDisabled    = errors.New("diagnose: advisor is disabled")
	ErrInvalidAdvisorJSON = errors.New("diagnose: invalid advisor JSON output")
	ErrNonReadOnlyProbe   = errors.New("diagnose: non-R0 probe forbidden in read-only investigation")
)

// AdvisorInput is the strictly sanitized, read-only input passed to an AdvisorClient.
// Raw logs and untrusted text never enter Facts; only validated hash pointers are passed via SnapshotRefs.
type AdvisorInput struct {
	IncidentID        string                `json:"incident_id"`
	Plane             domain.Plane          `json:"plane"`
	TargetRef         string                `json:"target_ref"`
	AutonomyCeiling   domain.AutonomyLevel  `json:"autonomy_ceiling"`
	Step              int                   `json:"step"`
	MaxSteps          int                   `json:"max_steps"`
	Facts             []domain.EvidenceFact `json:"facts"`
	SnapshotRefs      []string              `json:"snapshot_refs,omitempty"`
	TruncatedKeys     []string              `json:"truncated_keys,omitempty"`
	AllowedActions    []domain.ActionKind   `json:"allowed_actions"`
	AllowedProbeKinds []string              `json:"allowed_probe_kinds,omitempty"`
}

// AdvisorOutput is the structured JSON contract returned by an AdvisorClient.
type AdvisorOutput struct {
	Summary           string                `json:"summary"`
	Hypotheses        []domain.Hypothesis   `json:"hypotheses"`
	Inconclusive      bool                  `json:"inconclusive"`
	AbstainReason     string                `json:"abstain_reason,omitempty"`
	RecommendedAction domain.ActionKind     `json:"recommended_action,omitempty"`
	RecommendedRisk   domain.RiskTier       `json:"recommended_risk,omitempty"`
	RecommendedLevel  domain.AutonomyLevel  `json:"recommended_level,omitempty"`
	DispatchTarget    domain.DispatchTarget `json:"dispatch_target,omitempty"`
	RunbookID         string                `json:"runbook_id,omitempty"`
	RollbackKind      domain.RollbackKind   `json:"rollback_kind,omitempty"`
	DryRunSummary     string                `json:"dry_run_summary,omitempty"`
	PostCheckPlan     string                `json:"post_check_plan,omitempty"`
	NextProbes        []domain.ProbeRequest `json:"next_probes,omitempty"`
	InputTokens       int                   `json:"input_tokens,omitempty"`
	OutputTokens      int                   `json:"output_tokens,omitempty"`
}

// AdvisorClient defines the bounded read-only LLM Advisor boundary.
type AdvisorClient interface {
	Propose(ctx context.Context, prompt AdvisorInput) (AdvisorOutput, error)
}

var _ AdvisorClient = (*HTTPAdvisorClient)(nil)

type factValueKind uint8

const (
	factValNumber factValueKind = iota + 1
	factValBool
	factValEnum
	factValPattern
	factValUnavailableOnly
)

type factFieldSchema struct {
	kind      factValueKind
	enum      map[string]struct{}
	caseFold  bool
	pattern   *regexp.Regexp
	maxLen    int
	validator func(string) bool
}

var (
	reHostRole        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$`)
	reUnitName        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$`)
	reDockerName      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	reK8sDNSLabel     = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	reK8sDNSSubdomain = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*$`)
	reK8sScopedRef    = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?/[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*$`)
	reK8sContainerRef = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?/[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*/[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	reIndexedGPUFact  = regexp.MustCompile(`^evidence\.gpu\[(0|[1-9][0-9]*)\]\.(memoryUsedMiB|memoryTotalMiB|utilizationPercent|temperatureCelsius|name)$`)
	reRFC8259Number   = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
)

func enumSchema(caseFold bool, values ...string) factFieldSchema {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		if caseFold {
			set[strings.ToLower(v)] = struct{}{}
		} else {
			set[v] = struct{}{}
		}
	}
	return factFieldSchema{
		kind:     factValEnum,
		enum:     set,
		caseFold: caseFold,
	}
}

func patternSchema(re *regexp.Regexp, maxLen int) factFieldSchema {
	return factFieldSchema{
		kind:    factValPattern,
		pattern: re,
		maxLen:  maxLen,
	}
}

// registeredFactSchemas is the exact, closed whitelist of canonical structured fields
// admitted to AdvisorInput (supplemented by exact non-negative indexed GPU telemetry matching
// in lookupRegisteredFactSchema). No prefix wildcards and no nested collections (maps/slices) are allowed.
var registeredFactSchemas = buildRegisteredFactSchemas()

func buildRegisteredFactSchemas() map[string]factFieldSchema {
	num := factFieldSchema{kind: factValNumber}
	boolean := factFieldSchema{kind: factValBool}
	unavailOnly := factFieldSchema{kind: factValUnavailableOnly}

	osSchema := enumSchema(true, "linux", "darwin", "windows", "windows-wsl2", "wsl2")
	roleSchema := patternSchema(reHostRole, maxStructuredStringRune)
	healthzSchema := enumSchema(true, "ok", "degraded", "down", "fail", "failed", "unhealthy", "error", "unknown")

	systemdStateSchema := enumSchema(true, "active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown")
	unitNameSchema := patternSchema(reUnitName, maxStructuredStringRune)
	unitKindSchema := enumSchema(true, "systemd", "docker", "launchd", "process", "windows_service")
	winServiceStateSchema := enumSchema(true, "running", "stopped", "start_pending", "stop_pending", "paused", "missing")
	winServiceStartTypeSchema := enumSchema(true, "auto", "manual", "disabled", "unknown")
	wslDistroStateSchema := enumSchema(true, "running", "stopped", "installing", "missing")
	unitDesiredSchema := enumSchema(true, "active", "inactive", "running", "stopped")
	unitStateSchema := enumSchema(true,
		"active", "inactive", "failed", "activating", "deactivating", "reloading", "unknown",
		"running", "exited", "dead", "restarting", "paused", "created", "removing", "missing",
	)
	statelessLabelSchema := enumSchema(true, "aegisfleet.io/heal=stateless", "aegisfleet.io/heal=stateful", "stateless", "stateful")

	dockerStateSchema := enumSchema(true,
		"created", "restarting", "running", "removing", "paused", "exited", "dead", "missing",
		"failed", "oomkilled", "crashed", "unhealthy",
	)
	dockerNameSchema := patternSchema(reDockerName, maxStructuredStringRune)

	launchdStateSchema := enumSchema(true, "running", "not running", "waiting", "spawn scheduled")
	tailscalePathSchema := enumSchema(true, "offline", "direct", "derp", "relay", "relay(derp)")

	k8sNamespaceSchema := patternSchema(reK8sDNSLabel, maxK8sDNSLabelRune)
	k8sNodeNameSchema := patternSchema(reK8sDNSSubdomain, maxK8sDNSSubdomainRune)
	k8sScopedRefSchema := patternSchema(reK8sScopedRef, maxK8sScopedRefRune)
	k8sScopedRefSchema.validator = isValidK8sScopedRef
	k8sContainerRefSchema := patternSchema(reK8sContainerRef, maxK8sContainerRefRune)
	k8sContainerRefSchema.validator = isValidK8sContainerRef
	k8sNodeStatusSchema := enumSchema(true,
		"ready", "notready", "unknown", "memorypressure", "diskpressure", "pidpressure", "networkunavailable",
	)
	k8sPodPhaseSchema := enumSchema(true, "pending", "running", "succeeded", "failed", "unknown")
	k8sPodStatusSchema := enumSchema(true,
		"pending", "running", "succeeded", "failed", "unknown",
		"crashloopbackoff", "oomkilled", "imagepullbackoff", "errimagepull",
		"createcontainerconfigerror", "containercreating", "terminating", "evicted", "error",
	)
	k8sPodReasonSchema := enumSchema(true,
		"crashloopbackoff", "oomkilled", "imagepullbackoff", "errimagepull",
		"createcontainerconfigerror", "containercreating", "runcontainererror", "invalidimagename",
		"unschedulable", "failedscheduling", "evicted", "error", "completed", "started", "ready", "unknown",
	)
	k8sPodExitSchema := enumSchema(true,
		"oomkilled", "error", "completed", "containercannotrun", "deadlineexceeded", "evicted", "unknown",
	)
	k8sSymptomSchema := enumSchema(true,
		"notready", "crashloopbackoff", "oomkilled", "imagepullbackoff", "errimagepull",
		"pending", "unschedulable", "unavailablereplicas",
	)

	m := map[string]factFieldSchema{
		// Host OS, role, and generic health predicates.
		"evidence.os":          osSchema,
		"os":                   osSchema,
		"evidence.host.os":     osSchema,
		"host.os":              osSchema,
		"target.role":          roleSchema,
		"evidence.target.role": roleSchema,
		"host.role":            roleSchema,
		"evidence.host.role":   roleSchema,
		"healthy":              boolean,
		"probe_healthy":        boolean,
		"fault_active":         boolean,
		"probe.healthz":        healthzSchema,

		// Disk metrics (adapter/host/unix.go + Stage 0 rules).
		"evidence.disk.usedPercent":        num,
		"disk.usedPercent":                 num,
		"evidence.disk.used_percent":       num,
		"disk.used_percent":                num,
		"evidence.disk.inodeUsedPercent":   num,
		"disk.inodeUsedPercent":            num,
		"evidence.disk.inode_used_percent": num,
		"disk.inode_used_percent":          num,

		// systemd & generic unit predicates (adapter/host/unix.go + Stage 0 rules).
		"evidence.systemd.unitState":        systemdStateSchema,
		"systemd.unitState":                 systemdStateSchema,
		"evidence.systemd.activeState":      systemdStateSchema,
		"systemd.activeState":               systemdStateSchema,
		"evidence.systemd.state":            systemdStateSchema,
		"systemd.state":                     systemdStateSchema,
		"evidence.systemd.failedCount":      num,
		"systemd.failedCount":               num,
		"evidence.systemd.failed_count":     num,
		"systemd.failed_count":              num,
		"evidence.systemd.unit":             unitNameSchema,
		"systemd.unit":                      unitNameSchema,
		"evidence.systemd.unitName":         unitNameSchema,
		"systemd.unitName":                  unitNameSchema,
		"evidence.systemd.unit_name":        unitNameSchema,
		"systemd.unit_name":                 unitNameSchema,
		"evidence.systemd.restartsIn600s":   num,
		"systemd.restartsIn600s":            num,
		"evidence.systemd.restarts_in_600s": num,
		"systemd.restarts_in_600s":          num,
		"evidence.unit.kind":                unitKindSchema,
		"unit.kind":                         unitKindSchema,
		"evidence.unit.desired":             unitDesiredSchema,
		"unit.desired":                      unitDesiredSchema,
		"evidence.unit.activeState":         unitStateSchema,
		"unit.activeState":                  unitStateSchema,
		"evidence.unit.state":               unitStateSchema,
		"unit.state":                        unitStateSchema,
		"evidence.unit.name":                unitNameSchema,
		"unit.name":                         unitNameSchema,
		"evidence.unit.restartsIn600s":      num,
		"unit.restartsIn600s":               num,
		"evidence.unit.restarts_in_600s":    num,
		"unit.restarts_in_600s":             num,
		"evidence.unit.statelessLabel":      statelessLabelSchema,
		"unit.statelessLabel":               statelessLabelSchema,

		// Docker container predicates (adapter/host/unix.go + Stage 0 rules).
		"evidence.docker.state":            dockerStateSchema,
		"docker.state":                     dockerStateSchema,
		"evidence.docker.containerState":   dockerStateSchema,
		"docker.containerState":            dockerStateSchema,
		"evidence.docker.status":           dockerStateSchema,
		"docker.status":                    dockerStateSchema,
		"evidence.docker.container":        dockerNameSchema,
		"docker.container":                 dockerNameSchema,
		"evidence.docker.name":             dockerNameSchema,
		"docker.name":                      dockerNameSchema,
		"evidence.docker.restartsIn600s":   num,
		"docker.restartsIn600s":            num,
		"evidence.docker.restarts_in_600s": num,
		"docker.restarts_in_600s":          num,
		"evidence.docker.statelessLabel":   statelessLabelSchema,
		"docker.statelessLabel":            statelessLabelSchema,

		// launchd predicates (adapter/host/unix.go — ONLY exact state field is registered).
		"evidence.launchd.state": launchdStateSchema,
		"launchd.state":          launchdStateSchema,

		// Tunnel & Tailscale predicates (adapter/host/unix.go, telemetry.go + Stage 0 rules).
		"evidence.tunnel.portOpen":            boolean,
		"tunnel.portOpen":                     boolean,
		"evidence.tunnel.port_open":           boolean,
		"tunnel.port_open":                    boolean,
		"evidence.tunnel.unit":                unitNameSchema,
		"tunnel.unit":                         unitNameSchema,
		"evidence.tailscale.selfOnline":       boolean,
		"tailscale.selfOnline":                boolean,
		"evidence.tailscale.self_online":      boolean,
		"tailscale.self_online":               boolean,
		"evidence.tailscale.tailscaledActive": boolean,
		"tailscale.tailscaledActive":          boolean,
		"evidence.tailscale.path":             tailscalePathSchema,
		"tailscale.path":                      tailscalePathSchema,
		"evidence.tailscale.mode":             tailscalePathSchema,
		"tailscale.mode":                      tailscalePathSchema,

		// GPU & WSL2 telemetry (adapter/host/telemetry.go + Stage 0 rules).
		"evidence.gpu.memoryUsedMiB":          num,
		"gpu.memoryUsedMiB":                   num,
		"evidence.gpu.memoryTotalMiB":         num,
		"gpu.memoryTotalMiB":                  num,
		"evidence.gpu.utilizationPercent":     num,
		"gpu.utilizationPercent":              num,
		"evidence.gpu.temperatureCelsius":     num,
		"gpu.temperatureCelsius":              num,
		"evidence.gpu.utilization":            num,
		"gpu.utilization":                     num,
		"evidence.gpu.temperature":            num,
		"gpu.temperature":                     num,
		"evidence.gpu.activeComputeProcesses": num,
		"gpu.activeComputeProcesses":          num,
		"evidence.gpu.name":                   unavailOnly,
		"gpu.name":                            unavailOnly,
		"evidence.gpu.visible":                boolean,
		"gpu.visible":                         boolean,
		"evidence.gpu.portOpen":               boolean,
		"gpu.portOpen":                        boolean,
		"evidence.gpu.port_open":              boolean,
		"gpu.port_open":                       boolean,
		"evidence.inference.portOpen":         boolean,
		"inference.portOpen":                  boolean,
		"evidence.inference.port_open":        boolean,
		"evidence.gpu.hardwareXid":            boolean,
		"gpu.hardwareXid":                     boolean,
		"evidence.gpu.hardware_xid":           boolean,
		"gpu.hardware_xid":                    boolean,
		"evidence.gpu.xid":                    num,
		"gpu.xid":                             num,
		"evidence.gpu.process":                unitNameSchema,
		"gpu.process":                         unitNameSchema,
		"evidence.gpu.processAllowlisted":     boolean,
		"gpu.processAllowlisted":              boolean,
		"evidence.wsl.memoryBytes":            num,
		"wsl.memoryBytes":                     num,

		// Native Windows R0 telemetry: strictly typed scalars only (no free text, no nested objects).
		"evidence.ssh.reachable":                       boolean,
		"evidence.tailscale.remoteHealthWarnCount":     num,
		"evidence.winservice.state":                    winServiceStateSchema,
		"evidence.winservice.startType":                winServiceStartTypeSchema,
		"evidence.winservice.startTypeMatch":           boolean,
		"evidence.winservice.expectedRunning":          boolean,
		"evidence.winservice.critical":                 boolean,
		"evidence.winupdate.auOptions":                 num,
		"evidence.winupdate.auPolicyMatch":             boolean,
		"evidence.winupdate.noAutoRebootLoggedOn":      boolean,
		"evidence.winupdate.orchestratorRebootEnabled": boolean,
		"evidence.winupdate.rebootPending":             boolean,
		"evidence.winupdate.rebootPendingReasonsCount": num,
		"evidence.proxy.portOpen":                      boolean,
		"evidence.proxy.processRunning":                boolean,
		"evidence.proxy.runningAsService":              boolean,
		"evidence.proxy.sessionId":                     num,
		"evidence.proxy.tunActive":                     boolean,
		"evidence.proxy.tailnetRouteHijacked":          boolean,
		"evidence.winnic.linkUp":                       boolean,
		"evidence.winnic.linkSpeedMbps":                num,
		"evidence.winnic.eeeEnabled":                   boolean,
		"evidence.winnic.pnpPowerSavingEnabled":        boolean,
		"evidence.winnic.policyCompliant":              boolean,
		"evidence.winevent.plannedRebootCount":         num,
		"evidence.winevent.wuRebootDetected":           boolean,
		"evidence.winevent.unexpectedShutdownCount":    num,
		"evidence.winevent.nicResetCount":              num,
		"evidence.winevent.lastEventId":                num,
		"evidence.wsl.distroState":                     wslDistroStateSchema,
		"evidence.wsl.memoryExceeded":                  boolean,

		// Kubernetes analyzer facts (adapter/k8s/adapter.go) + normalized/Stage 0 facts.
		"namespace":                           k8sNamespaceSchema,
		"evidence.namespace":                  k8sNamespaceSchema,
		"evidence.k8s.namespace":              k8sNamespaceSchema,
		"k8s.namespace":                       k8sNamespaceSchema,
		"k8s.pod.pending":                     k8sScopedRefSchema,
		"k8s.pod.unschedulable":               k8sScopedRefSchema,
		"k8s.deployment.unavailable_replicas": k8sScopedRefSchema,
		"k8s.pod.crash_loop_back_off":         k8sContainerRefSchema,
		"k8s.pod.oom_killed":                  k8sContainerRefSchema,
		"k8s.pod.image_pull_back_off":         k8sContainerRefSchema,
		"k8s.node.not_ready":                  k8sNodeNameSchema,
		"evidence.k8s.pod.crashLoop":          boolean,
		"evidence.pod.crashLoop":              boolean,
		"evidence.pod.crash_loop":             boolean,
		"evidence.k8s.pod.crash_loop":         boolean,
		"evidence.k8s.pod.oomKilled":          boolean,
		"evidence.pod.oomKilled":              boolean,
		"evidence.pod.oom_killed":             boolean,
		"evidence.k8s.pod.oom_killed":         boolean,
		"evidence.k8s.node.ready":             boolean,
		"evidence.node.ready":                 boolean,
		"node.ready":                          boolean,
		"evidence.k8s.node.notReady":          boolean,
		"evidence.node.notReady":              boolean,
		"node.notReady":                       boolean,
		"evidence.node.not_ready":             boolean,
		"evidence.k8s.node.not_ready":         boolean,
		"evidence.node.name":                  k8sNodeNameSchema,
		"evidence.k8s.node.name":              k8sNodeNameSchema,
		"node.name":                           k8sNodeNameSchema,
		"evidence.node.status":                k8sNodeStatusSchema,
		"evidence.node.condition":             k8sNodeStatusSchema,
		"evidence.k8s.node.status":            k8sNodeStatusSchema,
		"evidence.k8s.node.condition":         k8sNodeStatusSchema,
		"node.status":                         k8sNodeStatusSchema,
		"node.condition":                      k8sNodeStatusSchema,
		"evidence.pod.phase":                  k8sPodPhaseSchema,
		"evidence.k8s.pod.phase":              k8sPodPhaseSchema,
		"pod.phase":                           k8sPodPhaseSchema,
		"k8s.pod.phase":                       k8sPodPhaseSchema,
		"evidence.pod.status":                 k8sPodStatusSchema,
		"evidence.k8s.pod.status":             k8sPodStatusSchema,
		"pod.status":                          k8sPodStatusSchema,
		"evidence.pod.reason":                 k8sPodReasonSchema,
		"evidence.pod.waitingReason":          k8sPodReasonSchema,
		"evidence.k8s.pod.reason":             k8sPodReasonSchema,
		"evidence.k8s.pod.waitingReason":      k8sPodReasonSchema,
		"pod.reason":                          k8sPodReasonSchema,
		"evidence.pod.exit":                   k8sPodExitSchema,
		"evidence.pod.exitReason":             k8sPodExitSchema,
		"evidence.pod.terminationReason":      k8sPodExitSchema,
		"evidence.pod.lastTerminationReason":  k8sPodExitSchema,
		"evidence.k8s.pod.exit":               k8sPodExitSchema,
		"evidence.k8s.pod.terminationReason":  k8sPodExitSchema,
		"pod.exit":                            k8sPodExitSchema,
		"evidence.pod.restartCount":           num,
		"pod.restartCount":                    num,
		"evidence.k8s.pod.restartCount":       num,
		"evidence.k8s.symptom":                k8sSymptomSchema,
		"evidence.k8s.issue":                  k8sSymptomSchema,
	}

	return m
}

// SanitizeFactsForAdvisor enforces strict prompt-injection isolation before facts reach any Advisor.
// It keeps validated snapshot_ref hash pointers from existingRefs and every fact (including facts
// that are dropped). Only TrustAuthenticatedProbe facts whose exact field name is registered in
// registeredFactSchemas and whose scalar value conforms to that field's bound schema rule are
// copied into AdvisorInput. Unregistered fields, type/enum/pattern mismatches, untrusted text,
// free-text/newlines, and all nested collections (maps/slices/arrays/structs/raw bytes) are omitted.
func SanitizeFactsForAdvisor(facts []domain.EvidenceFact, existingRefs []string) ([]domain.EvidenceFact, []string) {
	snapshotRefs := collectSnapshotRefs(facts, existingRefs)
	sanitized := make([]domain.EvidenceFact, 0, len(facts))

	for _, fact := range facts {
		if fact.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}
		schema, ok := lookupRegisteredFactSchema(fact.Field)
		if !ok {
			continue
		}
		if !isSafeMetadataText(fact.FactID) || !isSafeMetadataText(fact.Collector) || !isSafeTargetRefMetadata(fact.TargetRef) {
			continue
		}
		validatedVal, safe := validateFactValue(fact, schema)
		if !safe {
			continue
		}
		copied := fact
		copied.Value = validatedVal
		if !isSafeSnapshotRef(copied.SnapshotRef) {
			copied.SnapshotRef = ""
		}
		sanitized = append(sanitized, copied)
	}

	return sanitized, snapshotRefs
}

func lookupRegisteredFactSchema(field string) (factFieldSchema, bool) {
	if field == "" || strings.TrimSpace(field) != field {
		return factFieldSchema{}, false
	}
	if schema, ok := registeredFactSchemas[field]; ok {
		return schema, true
	}
	// Exact multi-GPU indexed telemetry emitted by internal/adapter/host/telemetry.go
	// for any non-negative GPU index (no leading zeros, exact metric suffix only).
	if matches := reIndexedGPUFact.FindStringSubmatch(field); len(matches) == 3 {
		if idx, err := strconv.Atoi(matches[1]); err != nil || idx < 0 {
			return factFieldSchema{}, false
		}
		if matches[2] == "name" {
			return factFieldSchema{kind: factValUnavailableOnly}, true
		}
		return factFieldSchema{kind: factValNumber}, true
	}
	return factFieldSchema{}, false
}

func isValidK8sDNSLabel(s string) bool {
	if s == "" || len(s) > maxK8sDNSLabelRune || strings.TrimSpace(s) != s {
		return false
	}
	return reK8sDNSLabel.MatchString(s)
}

func isValidK8sNamespace(s string) bool {
	return isValidK8sDNSLabel(s)
}

func isValidK8sDNSSubdomain(s string) bool {
	if s == "" || len(s) > maxK8sDNSSubdomainRune || strings.TrimSpace(s) != s {
		return false
	}
	return reK8sDNSSubdomain.MatchString(s)
}

func isValidK8sScopedRef(s string) bool {
	if s == "" || len(s) > maxK8sScopedRefRune || strings.TrimSpace(s) != s {
		return false
	}
	ns, name, ok := strings.Cut(s, "/")
	if !ok || strings.ContainsRune(name, '/') {
		return false
	}
	return isValidK8sNamespace(ns) && isValidK8sDNSSubdomain(name)
}

func isValidK8sContainerRef(s string) bool {
	if s == "" || len(s) > maxK8sContainerRefRune || strings.TrimSpace(s) != s {
		return false
	}
	ns, rest, ok := strings.Cut(s, "/")
	if !ok {
		return false
	}
	pod, container, ok := strings.Cut(rest, "/")
	if !ok || strings.ContainsRune(container, '/') {
		return false
	}
	return isValidK8sNamespace(ns) && isValidK8sDNSSubdomain(pod) && isValidK8sDNSLabel(container)
}

func isSafeJSONNumber(n json.Number) bool {
	s := n.String()
	if s == "" || strings.TrimSpace(s) != s || utf8.RuneCountInString(s) > maxStructuredStringRune {
		return false
	}
	if !reRFC8259Number.MatchString(s) {
		return false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return true
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isSafeMetadataText(s string) bool {
	if s == "" {
		return true
	}
	return isSafeSnapshotRef(s)
}

func isSafeTargetRefMetadata(s string) bool {
	if s == "" {
		return true
	}
	if strings.TrimSpace(s) != s {
		return false
	}
	if len(s) <= maxIdentifierLen || (strings.HasPrefix(s, "host:") && len(s) <= maxHostTargetRefLen) {
		return hasOnlySafeTargetRefChars(s)
	}
	// Allow valid Kubernetes scoped/container/canonical TargetRefs whose DNS subdomain names
	// exceed maxIdentifierLen (up to 253 chars per K8s RFC 1123 subdomain spec).
	return isValidK8sScopedRef(s) || isValidK8sContainerRef(s) || isValidK8sTargetRef(s)
}

func hasOnlySafeTargetRefChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == ':' || c == '.' || c == '_' || c == '-' || c == '/' || c == '@' || c == '%'
		if !ok {
			return false
		}
	}
	return true
}

func isSafeTargetRefSegment(s string) bool {
	if s == "" || len(s) > maxIdentifierLen || strings.TrimSpace(s) != s || strings.ContainsRune(s, '/') {
		return false
	}
	return hasOnlySafeTargetRefChars(s)
}

func isValidK8sTargetRef(s string) bool {
	if len(s) < 4 || !strings.EqualFold(s[:4], "k8s:") {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 5 {
		return false
	}
	kind := strings.ToLower(parts[0])
	switch len(parts) {
	case 2:
		if kind == "k8s:namespace" || kind == "k8s:ns" {
			return isValidK8sNamespace(parts[1])
		}
		return clusterScopedK8sRefKinds[kind] && isValidK8sDNSSubdomain(parts[1])
	case 3:
		if kind == "k8s:namespace" || kind == "k8s:ns" {
			return isSafeTargetRefSegment(parts[1]) && isValidK8sNamespace(parts[2])
		}
		if namespacedK8sRefKinds[kind] {
			return isValidK8sNamespace(parts[1]) && isValidK8sDNSSubdomain(parts[2])
		}
		if clusterScopedK8sRefKinds[kind] {
			return isSafeTargetRefSegment(parts[1]) && isValidK8sDNSSubdomain(parts[2])
		}
		return false
	case 4:
		if namespacedK8sRefKinds[kind] {
			return isSafeTargetRefSegment(parts[1]) && isValidK8sNamespace(parts[2]) && isValidK8sDNSSubdomain(parts[3])
		}
		return false
	case 5:
		if kind == "k8s:pod" {
			return isSafeTargetRefSegment(parts[1]) && isValidK8sNamespace(parts[2]) && isValidK8sDNSSubdomain(parts[3]) && isValidK8sDNSLabel(parts[4])
		}
		return false
	default:
		return false
	}
}

// isSafeSnapshotRef allows only compact single-line hash/pointer identifiers (e.g. sha256:..., snap-1)
// with no leading/trailing whitespace, control characters, or prompt-injection text.
func isSafeSnapshotRef(raw string) bool {
	if raw == "" || len(raw) > maxIdentifierLen || strings.TrimSpace(raw) != raw {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == ':' || c == '.' || c == '_' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

func sanitizeIdentifierList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if isSafeSnapshotRef(trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

// validateFactValue checks that a registered fact's scalar value strictly satisfies its schema rule.
// Maps, slices, arrays, raw bytes, structs, and mismatched scalar types are unconditionally rejected.
func validateFactValue(fact domain.EvidenceFact, schema factFieldSchema) (any, bool) {
	if fact.Unavailable {
		// Unavailable facts must never smuggle non-nil payloads into AdvisorInput.
		if fact.Value != nil {
			return nil, false
		}
		return nil, true
	}
	if fact.Value == nil {
		return nil, false
	}

	switch schema.kind {
	case factValNumber:
		return validateNumberValue(fact.Value)
	case factValBool:
		return validateBoolValue(fact.Value)
	case factValEnum:
		s, ok := validateStringValue(fact.Value)
		if !ok || s == "" || !isASCIIString(s) || strings.TrimSpace(s) != s || strings.ContainsAny(s, "\r\n\t") {
			return nil, false
		}
		lookup := s
		if schema.caseFold {
			lookup = strings.ToLower(s)
		}
		if _, allowed := schema.enum[lookup]; !allowed {
			return nil, false
		}
		return s, true
	case factValPattern:
		s, ok := validateStringValue(fact.Value)
		if !ok || s == "" || strings.TrimSpace(s) != s || strings.ContainsAny(s, "\r\n\t") {
			return nil, false
		}
		limit := schema.maxLen
		if limit <= 0 {
			limit = maxStructuredStringRune
		}
		if utf8.RuneCountInString(s) > limit {
			return nil, false
		}
		if schema.pattern == nil || !schema.pattern.MatchString(s) {
			return nil, false
		}
		if schema.validator != nil && !schema.validator(s) {
			return nil, false
		}
		return s, true
	case factValUnavailableOnly:
		return nil, false
	default:
		return nil, false
	}
}

func unwrapSinglePointer(v any) (any, bool) {
	if v == nil {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer {
		return v, true
	}
	if rv.IsNil() {
		return nil, false
	}
	elem := rv.Elem()
	if elem.Kind() == reflect.Pointer {
		return nil, false
	}
	return elem.Interface(), true
}

func validateNumberValue(raw any) (any, bool) {
	v, ok := unwrapSinglePointer(raw)
	if !ok {
		return nil, false
	}
	switch val := v.(type) {
	case int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64:
		return val, true
	case float32:
		f := float64(val)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return val, true
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, false
		}
		return val, true
	case json.Number:
		if !isSafeJSONNumber(val) {
			return nil, false
		}
		return val, true
	case bool, string, []byte, json.RawMessage:
		return nil, false
	}

	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint(), true
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return f, true
	default:
		return nil, false
	}
}

func validateBoolValue(raw any) (any, bool) {
	v, ok := unwrapSinglePointer(raw)
	if !ok {
		return nil, false
	}
	if b, ok := v.(bool); ok {
		return b, true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Bool {
		return rv.Bool(), true
	}
	return nil, false
}

func validateStringValue(raw any) (string, bool) {
	v, ok := unwrapSinglePointer(raw)
	if !ok {
		return "", false
	}
	switch val := v.(type) {
	case string:
		return val, true
	case json.Number, []byte, json.RawMessage:
		return "", false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.String {
		return rv.String(), true
	}
	return "", false
}

func collectSnapshotRefs(facts []domain.EvidenceFact, existingRefs []string) []string {
	seen := make(map[string]struct{}, len(existingRefs)+len(facts))
	var refs []string

	add := func(raw string) {
		if !isSafeSnapshotRef(raw) {
			return
		}
		if _, exists := seen[raw]; exists {
			return
		}
		seen[raw] = struct{}{}
		refs = append(refs, raw)
	}

	for _, ref := range existingRefs {
		add(ref)
	}
	for _, fact := range facts {
		add(fact.SnapshotRef)
	}
	return refs
}

func isValidObservationQuality(q string) bool {
	switch q {
	case ObsQualityConfirmed, ObsQualityNegativeEvidence, ObsQualityEmptyObservation:
		return true
	default:
		return false
	}
}

func closedForwardActionCatalog() []domain.ActionKind {
	return []domain.ActionKind{
		domain.ActionQueryReadonly,
		domain.ActionReclaimAllowlistedFiles,
		domain.ActionRestartAllowlistedUnit,
		domain.ActionRestartAllowlistedDocker,
		domain.ActionReconcileTunnel,
		domain.ActionRecycleProcess,
		domain.ActionEvictPodOnce,
		domain.ActionScaleWorkload,
		domain.ActionRolloutUndo,
	}
}

const advisorSystemPrompt = `You are the bounded read-only SRE Advisor for AegisFleet.
Analyze ONLY the provided structured authenticated_probe facts and snapshot_refs hash pointers.
Respond with a single valid JSON object matching the AdvisorOutput schema:
{
  "summary": "concise diagnosis summary",
  "hypotheses": [
    {
      "id": "h1",
      "statement": "root cause hypothesis",
      "component": "affected component",
      "confidence": 0.0,
      "evidence_ids": ["fact_id"],
      "observation_quality": "confirmed | negative_evidence | empty_observation",
      "status": "open | rejected",
      "counter_check": "what evidence would falsify or confirm this hypothesis"
    }
  ],
  "inconclusive": false,
  "abstain_reason": "",
  "recommended_action": "must be from allowed_actions or empty if inconclusive",
  "recommended_risk": "R0 | R1 | R2 | R3",
  "recommended_level": "L0 | L1 | L2 | L3 | L4 (never above autonomy_ceiling)",
  "dispatch_target": "HUMAN_TICKET | SRE_AGENT_LOOP | CODING_AGENT_PR",
  "runbook_id": "",
  "rollback_kind": "StopAllowlistedUnit | StopAllowlistedContainer | StopAllowlistedProcess | RestoreUnitState | RolloutUndo | None",
  "dry_run_summary": "",
  "post_check_plan": "",
  "next_probes": [
    {"plane": "host | k8s", "target_ref": "...", "probe_kind": "from allowed_probe_kinds", "risk": "R0"}
  ]
}
Hard rules:
- Provide at least 2 competing hypotheses with explicit observation_quality.
- If evidence is insufficient, conflicting, or empty, set "inconclusive": true and explain in "abstain_reason".
- Only propose actions from allowed_actions; never invent shell or destructive commands.
- Every entry in next_probes MUST have "risk": "R0".`

type chatCompletionRequest struct {
	Model          string                  `json:"model"`
	Temperature    float64                 `json:"temperature"`
	ResponseFormat chatResponseFormat      `json:"response_format"`
	Messages       []chatCompletionMessage `json:"messages"`
}

type chatResponseFormat struct {
	Type string `json:"type"`
}

type chatCompletionMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// HTTPAdvisorClient invokes an OpenAI-compatible Chat Completions endpoint for Stage 1 diagnosis.
type HTTPAdvisorClient struct {
	cfg        domain.AdvisorCfg
	httpClient *http.Client
	timeout    time.Duration
}

// NewHTTPAdvisorClient constructs an HTTPAdvisorClient with a bounded per-call timeout
// and redirects disabled to prevent Authorization header forwarding.
func NewHTTPAdvisorClient(cfg domain.AdvisorCfg, httpClient *http.Client) *HTTPAdvisorClient {
	timeout := defaultAdvisorTimeout
	if cfg.TimeoutSec > 0 {
		timeout = time.Duration(cfg.TimeoutSec) * time.Second
	}
	var client *http.Client
	if httpClient == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		copied := *httpClient
		if copied.Timeout <= 0 {
			copied.Timeout = timeout
		}
		if copied.CheckRedirect == nil {
			copied.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		client = &copied
	}
	return &HTTPAdvisorClient{
		cfg:        cfg,
		httpClient: client,
		timeout:    timeout,
	}
}

// Enabled reports whether the Advisor is explicitly enabled with a non-empty endpoint.
func (c *HTTPAdvisorClient) Enabled() bool {
	return c != nil && c.cfg.Enabled && strings.TrimSpace(c.cfg.Endpoint) != ""
}

// Propose sends sanitized structured facts to an OpenAI-compatible Chat Completions API
// and decodes the response into a strict AdvisorOutput.
func (c *HTTPAdvisorClient) Propose(ctx context.Context, prompt AdvisorInput) (AdvisorOutput, error) {
	if !c.Enabled() {
		return AdvisorOutput{}, ErrAdvisorDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Defensively isolate untrusted/raw-log facts and metadata even for direct callers.
	prompt.Facts, prompt.SnapshotRefs = SanitizeFactsForAdvisor(prompt.Facts, prompt.SnapshotRefs)
	prompt.TruncatedKeys = sanitizeIdentifierList(prompt.TruncatedKeys)

	timeout := c.timeout
	if timeout <= 0 {
		timeout = defaultAdvisorTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	userPayload, err := json.Marshal(prompt)
	if err != nil {
		return AdvisorOutput{}, fmt.Errorf("diagnose: marshal advisor input: %w", err)
	}

	chatReq := chatCompletionRequest{
		Model:          strings.TrimSpace(c.cfg.Model),
		Temperature:    0,
		ResponseFormat: chatResponseFormat{Type: "json_object"},
		Messages: []chatCompletionMessage{
			{Role: "system", Content: advisorSystemPrompt},
			{Role: "user", Content: string(userPayload)},
		},
	}

	reqBody, err := json.Marshal(chatReq)
	if err != nil {
		return AdvisorOutput{}, fmt.Errorf("diagnose: marshal chat completion request: %w", err)
	}

	endpoint, err := chatCompletionsEndpoint(c.cfg.Endpoint)
	if err != nil {
		return AdvisorOutput{}, err
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return AdvisorOutput{}, fmt.Errorf("diagnose: build advisor request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "aegisfleet-hub")
	if keyEnv := strings.TrimSpace(c.cfg.APIKeyEnv); keyEnv != "" {
		if key := strings.TrimSpace(os.Getenv(keyEnv)); key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
	}

	client := c.httpClient
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return AdvisorOutput{}, wrapAdvisorTransportErr(reqCtx, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAdvisorResponseBytes))
	if err != nil {
		return AdvisorOutput{}, wrapAdvisorTransportErr(reqCtx, err)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		// Never echo raw upstream error bodies (may contain echoed API keys or untrusted payloads).
		return AdvisorOutput{}, fmt.Errorf("diagnose: advisor HTTP %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var chatResp chatCompletionResponse
	if err := json.Unmarshal(body, &chatResp); err != nil {
		return AdvisorOutput{}, fmt.Errorf("%w: decode chat completion envelope: %v", ErrInvalidAdvisorJSON, err)
	}
	usageOut := AdvisorOutput{
		InputTokens:  chatResp.Usage.PromptTokens,
		OutputTokens: chatResp.Usage.CompletionTokens,
	}
	if len(chatResp.Choices) == 0 {
		return usageOut, fmt.Errorf("%w: empty choices", ErrInvalidAdvisorJSON)
	}

	content := stripMarkdownJSONFence(chatResp.Choices[0].Message.Content)
	if content == "" || !strings.HasPrefix(content, "{") {
		return usageOut, fmt.Errorf("%w: advisor content is not a JSON object", ErrInvalidAdvisorJSON)
	}

	var out AdvisorOutput
	dec := json.NewDecoder(strings.NewReader(content))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return usageOut, fmt.Errorf("%w: %v", ErrInvalidAdvisorJSON, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return usageOut, fmt.Errorf("%w: trailing content after JSON object", ErrInvalidAdvisorJSON)
	}

	out.InputTokens = chatResp.Usage.PromptTokens
	out.OutputTokens = chatResp.Usage.CompletionTokens
	return out, nil
}

func chatCompletionsEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("diagnose: invalid advisor endpoint URL")
	}
	if parsed.User != nil {
		return "", fmt.Errorf("diagnose: advisor endpoint URL must not embed credentials")
	}
	cleanPath := strings.TrimRight(parsed.Path, "/")
	if !strings.HasSuffix(cleanPath, "/chat/completions") {
		parsed.Path = cleanPath + "/chat/completions"
	} else {
		parsed.Path = cleanPath
	}
	return parsed.String(), nil
}

func stripMarkdownJSONFence(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	rest := strings.TrimPrefix(trimmed, "```")
	// Strip optional language tag on the opening fence line without eating into JSON '{'.
	if idx := strings.IndexByte(rest, '\n'); idx >= 0 {
		header := strings.TrimSpace(rest[:idx])
		if !strings.Contains(header, "{") {
			rest = rest[idx+1:]
		}
	} else if len(rest) >= 4 && strings.EqualFold(rest[:4], "json") {
		rest = rest[4:]
	}
	rest = strings.TrimSpace(rest)
	if strings.HasSuffix(rest, "```") {
		rest = strings.TrimSuffix(rest, "```")
		rest = strings.TrimSpace(rest)
	}
	return rest
}

func wrapAdvisorTransportErr(reqCtx context.Context, err error) error {
	if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("diagnose: advisor request timed out: %w", context.DeadlineExceeded)
	}
	if errors.Is(reqCtx.Err(), context.Canceled) {
		return fmt.Errorf("diagnose: advisor request canceled: %w", context.Canceled)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("diagnose: advisor request timed out: %w", context.DeadlineExceeded)
	}
	// Strip raw URL (and any query parameters) from *url.Error to avoid leaking secrets.
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return fmt.Errorf("diagnose: advisor request failed (%s): %w", urlErr.Op, urlErr.Err)
	}
	return fmt.Errorf("diagnose: advisor request failed: %w", err)
}
