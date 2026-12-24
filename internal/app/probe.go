package app

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/ingest"
)

const probeTimeout = 30 * time.Second

var namespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ProbeSummary describes the most recent one-shot sweep.
type ProbeSummary struct {
	CheckedAt time.Time      `json:"checked_at"`
	Targets   []TargetHealth `json:"targets"`
}

type TargetHealth struct {
	Plane       domain.Plane `json:"plane"`
	TargetRef   string       `json:"target_ref"`
	Status      string       `json:"status"`
	Symptoms    []string     `json:"symptoms,omitempty"`
	factsCount  int
	probeFailed bool
}

func (c *ControlPlane) ProbeOnce(ctx context.Context) (ProbeSummary, error) {
	return c.sweep(ctx, false)
}

func (c *ControlPlane) pollOnce(ctx context.Context) error {
	_, err := c.sweep(ctx, true)
	return err
}

func (c *ControlPlane) sweep(ctx context.Context, ingestFaults bool) (ProbeSummary, error) {
	summary := ProbeSummary{CheckedAt: c.now().UTC(), Targets: []TargetHealth{}}
	var failures []error
	sample := func(req domain.ProbeRequest, target *TargetHealth) {
		if ctx.Err() != nil {
			target.Status = mergeHealth(target.Status, "unknown")
			return
		}
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		result, err := c.adapter(req.Plane).Probe(probeCtx, req)
		cancel()
		target.factsCount += len(result.Facts)
		target.probeFailed = target.probeFailed || err != nil
		status, symptoms := classifyProbe(req, result, err, c.diskWarn(req.TargetRef))
		target.Status = mergeHealth(target.Status, status)
		for _, symptom := range symptoms {
			if !slices.Contains(target.Symptoms, symptom) {
				target.Symptoms = append(target.Symptoms, symptom)
			}
		}
		if !ingestFaults || status != "degraded" {
			return
		}
		for _, symptom := range symptoms {
			visible := !isNonPagingSymptom(symptom)
			severity := "page"
			if !visible {
				severity = "warn"
			}
			sig := c.normalizeSignal(ingest.FromProbeSignal(domain.SignalEnvelope{
				Plane: req.Plane, TargetRef: req.TargetRef, Namespace: req.Params["namespace"],
				SymptomClass: symptom, Severity: severity, Firing: true, UserVisible: visible, ObservedAt: c.now().UTC(),
			}))
			unlock := c.lockTarget(sig.Plane, sig.TargetRef)
			_, err := c.handleSignal(ctx, sig, &result)
			unlock()
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	for _, h := range c.cfg.Hosts {
		target := TargetHealth{Plane: domain.PlaneHost, TargetRef: h.Name, Status: "healthy"}
		sample(domain.ProbeRequest{Plane: target.Plane, TargetRef: target.TargetRef, ProbeKind: "all", Risk: domain.RiskR0}, &target)
		summary.Targets = append(summary.Targets, target)
	}
	for _, cluster := range c.cfg.Clusters {
		target := TargetHealth{Plane: domain.PlaneK8s, TargetRef: cluster.Name, Status: "healthy"}
		namespaces := cluster.Namespaces
		if len(namespaces) == 0 {
			namespaces = []string{""}
		}
		for _, ns := range namespaces {
			sample(domain.ProbeRequest{
				Plane: target.Plane, TargetRef: cluster.Name, ProbeKind: "k8s_pod", Risk: domain.RiskR0,
				Params: namespaceParams(ns),
			}, &target)
		}
		sample(domain.ProbeRequest{Plane: target.Plane, TargetRef: cluster.Name, ProbeKind: "k8s_node", Risk: domain.RiskR0}, &target)
		summary.Targets = append(summary.Targets, target)
	}
	if ingestFaults {
		_, _, err := c.FlushOutbox(ctx)
		failures = append(failures, err)
	}
	return summary, errors.Join(append(failures, ctx.Err())...)
}

func isNonPagingSymptom(symptom string) bool {
	switch symptom {
	case "disk", "tailscale-relay", "win-update-policy-drift", "win-reboot-pending",
		"win-proxy-session-drift", "win-service-config-drift", "win-service-warn",
		"win-nic-power-drift", "win-planned-reboot", "win-nic-reset", "wsl-memory-high":
		return true
	default:
		return false
	}
}

func mergeHealth(current, sample string) string {
	if current == "degraded" || sample == "degraded" {
		return "degraded"
	}
	if current == "unknown" || sample == "unknown" {
		return "unknown"
	}
	return "healthy"
}

func (c *ControlPlane) normalizeSignal(sig domain.SignalEnvelope) domain.SignalEnvelope {
	if !targetPattern.MatchString(sig.SymptomClass) {
		// Normalize labels such as "SSH Tunnel Down" before retaining the class.
		sig.SymptomClass = strings.Join(strings.Fields(sig.SymptomClass), "-")
		if !targetPattern.MatchString(sig.SymptomClass) {
			sig.SymptomClass = "unknown"
		}
	}
	sig.SymptomClass = strings.ToLower(sig.SymptomClass)
	if sig.Plane == domain.PlaneHost {
		if h := c.hostConfig(sig.TargetRef); h != nil {
			if sig.Labels == nil {
				sig.Labels = make(map[string]string, 2)
			}
			if h.OS != "" {
				sig.Labels["os"] = h.OS
			}
			if h.Role != "" {
				sig.Labels["role"] = h.Role
			}
			if !strings.HasPrefix(sig.TargetRef, "host:") || strings.HasPrefix(sig.TargetRef, "host:host/") {
				sig.TargetRef = h.Name
			}
			sig.HostName = h.Name
			if h.OS == "linux" && len(h.SystemdUnits) != 0 && len(h.TunnelPorts) != 0 &&
				(strings.Contains(sig.SymptomClass, "systemd") || strings.Contains(sig.SymptomClass, "tunnel")) {
				sig.SymptomClass, sig.Workload, sig.Namespace = "ssh-tunnel-service", "", ""
				sig.TargetRef = h.Name
			}
		}
	} else {
		parts := strings.Split(strings.TrimPrefix(sig.TargetRef, "k8s:"), "/")
		if len(parts) == 4 && strings.HasPrefix(sig.TargetRef, "k8s:") {
			// Resource-qualified webhooks carry a namespace and name even when
			// the optional explicit fields were omitted.
			sig.Namespace, sig.Workload = parts[2], parts[3]
		}
	}
	if !namespacePattern.MatchString(sig.Namespace) {
		sig.Namespace = ""
	}
	if !targetPattern.MatchString(sig.Workload) {
		sig.Workload = ""
	}
	return sig
}

func (c *ControlPlane) hostConfig(ref string) *domain.HostTargetCfg {
	for i := range c.cfg.Hosts {
		h := &c.cfg.Hosts[i]
		if h.Name == ref || h.SSHHost == ref {
			return h
		}
	}
	kind, scoped, ok := strings.Cut(strings.TrimPrefix(ref, "host:"), "/")
	if !ok || !strings.HasPrefix(ref, "host:") {
		return nil
	}
	rawScope, rawName, ok := strings.Cut(scoped, "/")
	if !ok || strings.Contains(rawName, "/") {
		return nil
	}
	name, nameErr := url.PathUnescape(rawName)
	if nameErr != nil {
		return nil
	}
	if rawRole, rawHost, hasAt := strings.Cut(rawScope, "@"); hasAt {
		role, roleErr := url.PathUnescape(rawRole)
		hostName, hostErr := url.PathUnescape(rawHost)
		if roleErr != nil || hostErr != nil || role == "" || hostName == "" {
			return nil
		}
		for i := range c.cfg.Hosts {
			h := &c.cfg.Hosts[i]
			if h.Role == role && h.Name == hostName && (kind != "host" || h.Name == name) {
				return h
			}
		}
		return nil
	}
	scope, scopeErr := url.PathUnescape(rawScope)
	if scopeErr != nil || scope == "" {
		return nil
	}
	if kind == "host" {
		for i := range c.cfg.Hosts {
			h := &c.cfg.Hosts[i]
			if h.Name == name && (scope == h.Role || scope == h.Name) {
				return h
			}
		}
		return nil
	}
	for i := range c.cfg.Hosts {
		h := &c.cfg.Hosts[i]
		if h.Role == "" && h.Name == scope {
			return h
		}
	}
	for i := range c.cfg.Hosts {
		if h := &c.cfg.Hosts[i]; h.Role == scope {
			return h
		}
	}
	for i := range c.cfg.Hosts {
		if h := &c.cfg.Hosts[i]; h.Name == scope {
			return h
		}
	}
	return nil
}

func (c *ControlPlane) diskWarn(ref string) float64 {
	if h := c.hostConfig(ref); h != nil {
		return h.DiskWarnPercent
	}
	return 90
}

func namespaceParams(namespace string) map[string]string {
	if namespace == "" {
		return nil
	}
	return map[string]string{"namespace": namespace}
}

func initialK8sProbes(inc domain.Incident, namespace string, facts []domain.EvidenceFact) []domain.ProbeRequest {
	target := inc.PrimaryTargetRef
	if inc.Plane != domain.PlaneK8s || namespace == "" ||
		(strings.Contains(target, "/") && !strings.HasPrefix(target, "k8s:cluster/")) {
		return nil
	}

	// The engine can lock to a namespace it observes in a validated pod identity.
	validated, _ := diagnose.SanitizeFactsForAdvisor(facts, nil)
	for _, fact := range validated {
		identity, _ := fact.Value.(string)
		if strings.HasPrefix(fact.Field, "k8s.pod.") && strings.HasPrefix(identity, namespace+"/") {
			return nil
		}
	}

	// The standalone event probe cannot produce pod facts without pod objects.
	return []domain.ProbeRequest{{
		Plane: inc.Plane, TargetRef: target, ProbeKind: "k8s_pod",
		Risk: domain.RiskR0, Params: namespaceParams(namespace),
	}}
}

func (c *ControlPlane) probeRequest(inc domain.Incident, j incidentJournal) domain.ProbeRequest {
	req := domain.ProbeRequest{Plane: inc.Plane, TargetRef: inc.PrimaryTargetRef, Risk: domain.RiskR0}
	if inc.Plane == domain.PlaneK8s {
		req.ProbeKind = "k8s_pod"
		req.Params = namespaceParams(j.namespace)
		if strings.HasPrefix(req.TargetRef, "k8s:node/") || strings.Contains(j.symptom, "node") {
			req.ProbeKind = "k8s_node"
			req.Params = nil
		}
		return req
	}
	req.ProbeKind = "all"
	if strings.HasPrefix(j.symptom, "disk") {
		req.ProbeKind = "disk"
	} else if strings.HasPrefix(j.symptom, "ssh-unreachable") {
		req.ProbeKind = "all"
	} else if strings.HasPrefix(j.symptom, "tailscale") {
		req.ProbeKind = "tailscale"
	} else if strings.HasPrefix(j.symptom, "container") || strings.HasPrefix(j.symptom, "docker") {
		req.ProbeKind = "docker"
	} else if strings.HasPrefix(j.symptom, "launchd") {
		req.ProbeKind = "launchd"
	} else if strings.HasPrefix(j.symptom, "gpu") {
		req.ProbeKind = "gpu"
	} else {
		switch j.symptom {
		case "win-service-failure", "win-service-config-drift", "win-service-warn":
			req.ProbeKind = "win_service"
		case "win-proxy-down", "win-proxy-session-drift":
			req.ProbeKind = "win_proxy"
		case "win-update-policy-drift", "win-reboot-pending":
			req.ProbeKind = "win_update"
		case "win-nic-down", "win-nic-power-drift":
			req.ProbeKind = "win_nic"
		case "win-unexpected-reboot", "win-wu-reboot", "win-planned-reboot", "win-nic-reset":
			req.ProbeKind = "win_eventlog"
		case "wsl-failure", "wsl-memory-high":
			req.ProbeKind = "wsl"
		}
	}
	for _, kind := range []string{"systemd", "tunnel", "docker", "launchd", "win_service", "win_proxy", "win_update", "win_nic", "win_eventlog", "wsl"} {
		if strings.HasPrefix(req.TargetRef, "host:"+kind+"/") {
			req.ProbeKind = kind
			break
		}
	}
	return req
}

type recordingAdapter struct {
	domain.TargetAdapter
	store      *fsm.Store
	incidentID string
	refs       []string
	err        error
}

func (a *recordingAdapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	result, err := a.TargetAdapter.Probe(ctx, req)
	return a.record(ctx, req, result), errors.Join(err, a.err)
}

func (a *recordingAdapter) record(ctx context.Context, req domain.ProbeRequest, result domain.ProbeResult) domain.ProbeResult {
	result.Facts = slices.Clone(result.Facts)
	if len(result.RawSnapshot) > 0 {
		// Preserve partial evidence even if this probe's own time budget expired.
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		ref, _, err := a.store.PutSnapshot(saveCtx, a.incidentID, req.ProbeKind, result.RawSnapshot)
		a.err = errors.Join(a.err, err)
		if err == nil {
			a.refs = append(a.refs, ref)
			for i := range result.Facts {
				result.Facts[i].SnapshotRef = ref
			}
		}
	}
	return normalizeFacts(req, result)
}

func normalizeFacts(req domain.ProbeRequest, result domain.ProbeResult) domain.ProbeResult {
	parts := strings.Split(req.TargetRef, "/")
	podTarget := strings.HasPrefix(req.TargetRef, "k8s:pod/") && len(parts) == 4
	nodeTarget := strings.HasPrefix(req.TargetRef, "k8s:node/") && len(parts) == 3
	facts := result.Facts[:0]
	for _, f := range result.Facts {
		if req.Plane == domain.PlaneK8s && f.Collector == "kubernetes_analyzer" {
			identity, _ := f.Value.(string)
			if podTarget && identity != parts[2]+"/"+parts[3] && !strings.HasPrefix(identity, parts[2]+"/"+parts[3]+"/") ||
				nodeTarget && identity != parts[2] {
				continue
			}
			// The analyzer reports matched object identities. Rules take
			// typed predicates and do not require those strings.
			switch f.Field {
			case "k8s.pod.crash_loop_back_off":
				f.Field, f.Value = "evidence.k8s.pod.crashLoop", true
			case "k8s.pod.oom_killed":
				f.Field, f.Value = "evidence.k8s.pod.oomKilled", true
			case "k8s.node.not_ready":
				f.Field, f.Value = "evidence.k8s.node.notReady", true
			}
		}
		facts = append(facts, f)
	}
	// For collectors that return many sibling observations, do not let a
	// subsequent healthy service/port hide a confirmed failed sibling.
	slices.SortStableFunc(facts, func(a, b domain.EvidenceFact) int {
		return diagnosisPriority(a) - diagnosisPriority(b)
	})
	result.Facts = facts
	return result
}

func diagnosisPriority(f domain.EvidenceFact) int {
	if f.Unavailable {
		return 0
	}
	switch f.Field {
	case "evidence.tunnel.portOpen", "evidence.tailscale.selfOnline", "evidence.ssh.reachable", "evidence.winservice.startTypeMatch", "evidence.proxy.portOpen", "evidence.proxy.processRunning", "evidence.winnic.linkUp", "evidence.winnic.policyCompliant":
		if value, ok := f.Value.(bool); ok && !value {
			return 1
		}
	case "evidence.proxy.tailnetRouteHijacked", "evidence.winevent.wuRebootDetected":
		if value, ok := f.Value.(bool); ok && value {
			return 1
		}
	case "evidence.winservice.state", "evidence.wsl.distroState":
		if value, ok := f.Value.(string); ok && value != "running" {
			return 1
		}
	case "evidence.winevent.unexpectedShutdownCount":
		if value, ok := healthNumber(f.Value); ok && value > 0 {
			return 1
		}
	case "evidence.systemd.unitState", "evidence.docker.state":
		if value, ok := f.Value.(string); ok && value != "active" && value != "running" {
			return 1
		}
	}
	return 0
}
