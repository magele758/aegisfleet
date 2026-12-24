package app

import (
	"context"
	"encoding/json"
	"math"
	"net/url"
	"slices"
	"strings"

	"github.com/magele758/aegisfleet/internal/domain"
)

type healthSample struct {
	group, symptom string
	known, healthy bool
}

func classifyProbe(req domain.ProbeRequest, result domain.ProbeResult, probeErr error, diskWarn float64) (string, []string) {
	samples := probeSamples(req, result.Facts, diskWarn)
	if req.Plane == domain.PlaneK8s && len(result.RawSnapshot) != 0 {
		if status, symptoms := summarizeHealth(samples, false); status == "degraded" {
			return status, symptoms
		}
		samples = append(samples, kubernetesHealth(req, result.RawSnapshot, ""))
	}
	return summarizeHealth(samples, probeErr != nil || result.Truncated)
}

func summarizeHealth(samples []healthSample, incomplete bool) (string, []string) {
	var symptoms []string
	hasHealth := false
	for _, sample := range samples {
		if !sample.known {
			incomplete = true
			continue
		}
		hasHealth = true
		if !sample.healthy && !slices.Contains(symptoms, sample.symptom) {
			symptoms = append(symptoms, sample.symptom)
		}
	}
	if len(symptoms) != 0 {
		return "degraded", symptoms
	}
	if incomplete || !hasHealth {
		return "unknown", nil
	}
	return "healthy", nil
}

type winServiceMeta struct {
	expectedRunning bool
	hasExpected     bool
	critical        bool
	hasCritical     bool
}

func probeSamples(req domain.ProbeRequest, facts []domain.EvidenceFact, diskWarn float64) []healthSample {
	hostScope := probeHostScope(req, facts)
	var svcMeta map[string]winServiceMeta
	for _, fact := range facts {
		if fact.SourceTrust != domain.TrustAuthenticatedProbe || fact.Unavailable || !sameProbeTarget(req, fact, hostScope) {
			continue
		}
		if fact.Field != "evidence.winservice.expectedRunning" && fact.Field != "evidence.winservice.critical" {
			continue
		}
		flag, ok := fact.Value.(bool)
		if !ok {
			continue
		}
		if svcMeta == nil {
			svcMeta = make(map[string]winServiceMeta)
		}
		m := svcMeta[fact.TargetRef]
		if fact.Field == "evidence.winservice.expectedRunning" {
			m.expectedRunning, m.hasExpected = flag, true
		} else {
			m.critical, m.hasCritical = flag, true
		}
		svcMeta[fact.TargetRef] = m
	}
	var samples []healthSample
	for _, fact := range facts {
		if fact.SourceTrust != domain.TrustAuthenticatedProbe || !sameProbeTarget(req, fact, hostScope) {
			continue
		}
		sample := factHealth(fact, diskWarn)
		if sample.group == "" {
			continue
		}
		if fact.Field == "evidence.winservice.state" {
			if m, ok := svcMeta[fact.TargetRef]; ok {
				if m.hasCritical && !m.critical {
					sample.group = "win_service_warn"
					sample.symptom = "win-service-warn"
				}
				if sample.known && !sample.healthy && m.hasExpected && !m.expectedRunning {
					sample.healthy = true
				}
			}
		}
		samples = append(samples, sample)
	}
	return samples
}

func escapeHostScope(s string) string {
	return strings.ReplaceAll(url.PathEscape(s), "@", "%40")
}

func probeHostScope(req domain.ProbeRequest, facts []domain.EvidenceFact) string {
	if req.Plane != domain.PlaneHost {
		return ""
	}
	if reqParts := strings.Split(req.TargetRef, "/"); len(reqParts) == 3 && reqParts[0] == "host:host" {
		return reqParts[1]
	}
	for _, fact := range facts {
		parts := strings.Split(fact.TargetRef, "/")
		if fact.SourceTrust == domain.TrustAuthenticatedProbe && fact.Collector == "host" &&
			len(parts) == 3 && parts[0] == "host:host" && parts[2] == url.PathEscape(req.TargetRef) {
			return parts[1]
		}
	}
	return escapeHostScope(req.TargetRef)
}

func sameProbeTarget(req domain.ProbeRequest, fact domain.EvidenceFact, hostScope string) bool {
	if fact.TargetRef == "" || fact.TargetRef == req.TargetRef {
		return true
	}
	// Host-wide probes include authenticated observations for resources owned by
	// the host. An explicitly selected resource requires its own observation.
	if req.Plane != domain.PlaneHost || fact.Collector != "host" {
		return false
	}
	parts := strings.Split(fact.TargetRef, "/")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "host:") {
		return false
	}
	hostName := url.PathEscape(req.TargetRef)
	if reqParts := strings.Split(req.TargetRef, "/"); len(reqParts) == 3 && reqParts[0] == "host:host" {
		hostName = reqParts[2]
	}
	if parts[0] == "host:host" {
		return parts[2] == hostName && parts[1] == hostScope
	}
	return hostScope != "" && (req.ProbeKind == "all" || parts[0] == "host:"+req.ProbeKind) &&
		(parts[1] == hostScope || !strings.Contains(hostScope, "@") && parts[1] == hostScope+"@"+hostName)
}

func factHealth(f domain.EvidenceFact, diskWarn float64) healthSample {
	value := f.Value
	if f.Unavailable {
		value = nil
	}
	flag, boolean := value.(bool)
	state, text := value.(string)
	num, number := healthNumber(value)
	switch f.Field {
	case "probe_healthy", "healthy":
		return healthSample{"explicit", "health-check", boolean, flag}
	case "fault_active":
		return healthSample{"explicit", "health-check", boolean, !flag}
	case "probe.healthz":
		return healthSample{"explicit", "health-check", text && state != "", state == "ok"}
	case "evidence.disk.usedPercent", "evidence.disk.inodeUsedPercent":
		return healthSample{"disk", "disk", number && num >= 0, num < diskWarn}
	case "evidence.systemd.failedCount":
		return healthSample{"systemd", "systemd-failure", number && num >= 0, num == 0}
	case "evidence.systemd.unitState":
		return healthSample{"systemd", "systemd-failure", text && state != "", state == "active"}
	case "evidence.tunnel.portOpen":
		return healthSample{"tunnel", "tunnel-failure", boolean, flag}
	case "evidence.docker.state":
		return healthSample{"docker", "container-failure", text && state != "", state == "running"}
	case "evidence.launchd.state":
		return healthSample{"launchd", "launchd-failure", text && state != "", state == "running"}
	case "evidence.tailscale.selfOnline", "evidence.tailscale.tailscaledActive":
		return healthSample{"tailscale", "tailscale-unreachable", boolean, flag}
	case "evidence.tailscale.path":
		switch state {
		case "derp":
			return healthSample{"tailscale-path", "tailscale-relay", true, false}
		case "offline":
			return healthSample{"tailscale-path", "tailscale-unreachable", true, false}
		case "direct":
			return healthSample{"tailscale-path", "tailscale-relay", true, true}
		}
		// Path is optional when an online peer is idle.
	case "evidence.ssh.reachable":
		return healthSample{"ssh", "ssh-unreachable", boolean, flag}
	case "evidence.winservice.state":
		return healthSample{"win_service", "win-service-failure", text && state != "", state == "running"}
	case "evidence.winservice.startTypeMatch":
		return healthSample{"win_service_cfg", "win-service-config-drift", boolean, flag}
	case "evidence.proxy.portOpen", "evidence.proxy.processRunning":
		return healthSample{"win_proxy", "win-proxy-down", boolean, flag}
	case "evidence.proxy.tailnetRouteHijacked":
		return healthSample{"win_proxy", "win-proxy-down", boolean, !flag}
	case "evidence.proxy.runningAsService":
		return healthSample{"win_proxy_session", "win-proxy-session-drift", boolean, flag}
	case "evidence.winupdate.auPolicyMatch":
		return healthSample{"win_update", "win-update-policy-drift", boolean, flag}
	case "evidence.winupdate.orchestratorRebootEnabled":
		return healthSample{"win_update", "win-update-policy-drift", boolean, !flag}
	case "evidence.winupdate.rebootPending":
		return healthSample{"win_reboot_pending", "win-reboot-pending", boolean, !flag}
	case "evidence.winnic.linkUp":
		return healthSample{"win_nic", "win-nic-down", boolean, flag}
	case "evidence.winnic.policyCompliant":
		return healthSample{"win_nic_power", "win-nic-power-drift", boolean, flag}
	case "evidence.winnic.eeeEnabled", "evidence.winnic.pnpPowerSavingEnabled":
		return healthSample{"win_nic_power", "win-nic-power-drift", boolean, !flag}
	case "evidence.winevent.unexpectedShutdownCount":
		return healthSample{"win_eventlog", "win-unexpected-reboot", number && num >= 0, num == 0}
	case "evidence.winevent.wuRebootDetected":
		return healthSample{"win_eventlog", "win-wu-reboot", boolean, !flag}
	case "evidence.winevent.plannedRebootCount":
		return healthSample{"win_eventlog_planned", "win-planned-reboot", number && num >= 0, num == 0}
	case "evidence.winevent.nicResetCount":
		return healthSample{"win_eventlog_nic", "win-nic-reset", number && num >= 0, num == 0}
	case "evidence.wsl.distroState":
		return healthSample{"wsl", "wsl-failure", text && state != "", state == "running"}
	case "evidence.wsl.memoryExceeded":
		return healthSample{"wsl_memory", "wsl-memory-high", boolean, !flag}
	case "evidence.gpu.visible", "evidence.gpu.portOpen":
		return healthSample{"gpu", "gpu-failure", boolean, flag}
	case "evidence.gpu.hardwareXid":
		return healthSample{"gpu", "gpu-failure", boolean, !flag}
	case "evidence.gpu.xid":
		integer := number && num >= 0 && num == math.Trunc(num)
		return healthSample{"gpu", "gpu-failure", integer, num == 0}
	case "k8s.pod.crash_loop_back_off", "k8s.pod.oom_killed", "k8s.pod.image_pull_back_off", "k8s.pod.pending", "k8s.pod.unschedulable":
		return healthSample{"k8s_pod", strings.ReplaceAll(strings.ReplaceAll(f.Field, ".", "-"), "_", "-"), text && state != "", false}
	case "k8s.node.not_ready":
		return healthSample{"k8s_node", "k8s-node-not-ready", text && state != "", false}
	case "k8s.deployment.unavailable_replicas":
		return healthSample{"k8s_deployment", "k8s-deployment-unavailable", text && state != "", false}
	case "evidence.k8s.pod.crashLoop":
		return healthSample{"k8s_pod", "k8s-pod-crash-loop-back-off", boolean, !flag}
	case "evidence.k8s.pod.oomKilled":
		return healthSample{"k8s_pod", "k8s-pod-oom-killed", boolean, !flag}
	case "evidence.k8s.node.ready":
		return healthSample{"k8s_node", "k8s-node-not-ready", boolean, flag}
	case "evidence.k8s.node.notReady":
		return healthSample{"k8s_node", "k8s-node-not-ready", boolean, !flag}
	}
	return healthSample{}
}

func healthNumber(value any) (float64, bool) {
	var n float64
	switch value := value.(type) {
	case int:
		n = float64(value)
	case int64:
		n = float64(value)
	case float64:
		n = value
	case json.Number:
		var err error
		n, err = value.Float64()
		if err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return n, !math.IsNaN(n) && !math.IsInf(n, 0)
}

type healthObject struct {
	Metadata struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		Labels            map[string]string `json:"labels"`
		DeletionTimestamp *string           `json:"deletionTimestamp"`
		Owners            []struct {
			Name       string `json:"name"`
			Kind       string `json:"kind"`
			Controller bool   `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		Containers []struct {
			Ready *bool `json:"ready"`
			State struct {
				Waiting    json.RawMessage `json:"waiting"`
				Terminated json.RawMessage `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

func (o healthObject) matchesWorkload(workload string) bool {
	if workload == "" || o.Metadata.Name == workload {
		return true
	}
	for _, owner := range o.Metadata.Owners {
		if !owner.Controller {
			continue
		}
		if owner.Name == workload {
			return true
		}
		if hash := o.Metadata.Labels["pod-template-hash"]; owner.Kind == "ReplicaSet" && hash != "" && owner.Name == workload+"-"+hash {
			return true
		}
	}
	return false
}

func kubernetesHealth(req domain.ProbeRequest, raw []byte, workload string) healthSample {
	sample := healthSample{group: req.ProbeKind, symptom: "k8s-pod-not-ready"}
	if req.ProbeKind == "k8s_node" {
		sample.symptom = "k8s-node-not-ready"
	} else if req.ProbeKind != "k8s_pod" {
		return sample
	}
	var list struct {
		Items []healthObject `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Items) == 0 {
		return sample
	}
	parts := strings.Split(req.TargetRef, "/")
	namespace := req.Params["namespace"]
	exactName := ""
	if parts[0] == "k8s:node" && len(parts) == 3 {
		exactName = parts[2]
	}
	if parts[0] == "k8s:pod" && len(parts) == 4 {
		namespace, exactName = parts[2], parts[3]
	}
	missing := false
	for _, item := range list.Items {
		if req.ProbeKind == "k8s_pod" && namespace != "" && item.Metadata.Namespace != namespace {
			continue
		}
		if exactName != "" && item.Metadata.Name != exactName || exactName == "" && !item.matchesWorkload(workload) {
			continue
		}
		if item.Metadata.DeletionTimestamp != nil || item.Metadata.Name == "" {
			missing = true
			continue
		}
		known, ready := item.ready(req.ProbeKind)
		if known && !ready {
			sample.known = true
			return sample
		}
		missing = missing || !known
		sample.known = sample.known || known
	}
	sample.known = sample.known && !missing
	sample.healthy = sample.known
	return sample
}

func (o healthObject) ready(kind string) (known, ready bool) {
	if kind == "k8s_pod" {
		switch o.Status.Phase {
		case "Succeeded":
			return true, true
		case "Failed", "Pending", "Unknown":
			return true, false
		case "Running":
		default:
			return false, false
		}
		for _, container := range o.Status.Containers {
			if container.Ready != nil && !*container.Ready ||
				len(container.State.Waiting) != 0 && string(container.State.Waiting) != "null" ||
				len(container.State.Terminated) != 0 && string(container.State.Terminated) != "null" {
				return true, false
			}
		}
	}
	for _, condition := range o.Status.Conditions {
		if condition.Type == "Ready" {
			switch condition.Status {
			case "True":
				known = true
			case "False", "Unknown":
				return true, false
			default:
				return false, false
			}
		}
	}
	return known, known
}

type dismissAdapter struct {
	domain.TargetAdapter
	control     *ControlPlane
	journal     incidentJournal
	incident    domain.Incident
	snapshotRef string
}

func (a *dismissAdapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	recorder := recordingAdapter{TargetAdapter: a.TargetAdapter, store: a.control.store, incidentID: a.incident.IncidentID}
	observed, err := recorder.Probe(ctx, req)
	if len(recorder.refs) != 0 {
		a.snapshotRef = recorder.refs[0]
	}
	result := domain.ProbeResult{ObservedAt: observed.ObservedAt, Truncated: observed.Truncated}
	if observed.Truncated || recorder.err != nil {
		return result, err
	}
	if err != nil {
		if ctx.Err() == nil && req.Plane == domain.PlaneHost && strings.Contains(a.journal.symptom, "ssh-unreachable") {
			all := probeSamples(req, observed.Facts, a.control.diskWarn(req.TargetRef))
			var relevant []healthSample
			for _, sample := range all {
				if sample.group == "ssh" && dismissHostGroup(req, a.journal.symptom, sample.group) {
					relevant = append(relevant, sample)
				}
			}
			if status, _ := summarizeHealth(relevant, false); status == "healthy" {
				result.Facts = []domain.EvidenceFact{{
					Field: "probe_healthy", Value: true, SourceTrust: domain.TrustAuthenticatedProbe,
					Collector: "dismiss", TargetRef: req.TargetRef, ObservedAt: observed.ObservedAt, SnapshotRef: a.snapshotRef,
				}}
				return result, nil
			}
		}
		return result, err
	}

	all := probeSamples(req, observed.Facts, a.control.diskWarn(req.TargetRef))
	var relevant []healthSample
	var explicit, systemd, tunnel bool
	for _, sample := range all {
		if sample.group == "explicit" || req.Plane == domain.PlaneHost && dismissHostGroup(req, a.journal.symptom, sample.group) {
			relevant = append(relevant, sample)
			if sample.known {
				explicit = explicit || sample.group == "explicit"
				systemd = systemd || sample.group == "systemd"
				tunnel = tunnel || sample.group == "tunnel"
			}
		}
	}
	if req.Plane == domain.PlaneK8s && len(observed.RawSnapshot) != 0 {
		relevant = append(relevant, kubernetesHealth(req, observed.RawSnapshot, a.journal.workload))
	}
	incomplete := false
	if req.Plane == domain.PlaneHost && !explicit && strings.Contains(a.journal.symptom, "ssh-tunnel-service") {
		if host := a.control.hostConfig(req.TargetRef); host != nil {
			incomplete = len(host.SystemdUnits) != 0 && !systemd || len(host.TunnelPorts) != 0 && !tunnel
		}
	}
	status, _ := summarizeHealth(relevant, incomplete)
	if status != "unknown" {
		result.Facts = []domain.EvidenceFact{{
			Field: "probe_healthy", Value: status == "healthy", SourceTrust: domain.TrustAuthenticatedProbe,
			Collector: "dismiss", TargetRef: req.TargetRef, ObservedAt: observed.ObservedAt, SnapshotRef: a.snapshotRef,
		}}
	}
	return result, nil
}

func dismissHostGroup(req domain.ProbeRequest, symptom, group string) bool {
	if req.ProbeKind != "all" {
		switch symptom {
		case "win-service-warn":
			return req.ProbeKind == "win_service" && group == "win_service_warn"
		case "win-service-config-drift":
			return req.ProbeKind == "win_service" && group == "win_service_cfg"
		case "win-proxy-session-drift":
			return req.ProbeKind == "win_proxy" && group == "win_proxy_session"
		case "win-reboot-pending":
			return req.ProbeKind == "win_update" && group == "win_reboot_pending"
		case "win-nic-power-drift":
			return req.ProbeKind == "win_nic" && group == "win_nic_power"
		case "win-planned-reboot":
			return req.ProbeKind == "win_eventlog" && group == "win_eventlog_planned"
		case "win-nic-reset":
			return req.ProbeKind == "win_eventlog" && group == "win_eventlog_nic"
		case "wsl-memory-high":
			return req.ProbeKind == "wsl" && group == "wsl_memory"
		}
		return req.ProbeKind == group
	}
	switch {
	case strings.Contains(symptom, "disk") || strings.Contains(symptom, "inode"):
		return group == "disk"
	case strings.Contains(symptom, "ssh-unreachable"):
		return group == "ssh"
	case strings.Contains(symptom, "tailscale") || strings.Contains(symptom, "reachab"):
		return group == "tailscale" || group == "tailscale-path"
	case strings.Contains(symptom, "gpu") || strings.Contains(symptom, "nvml"):
		return group == "gpu"
	case strings.Contains(symptom, "ssh-tunnel-service"):
		return group == "systemd" || group == "tunnel"
	case strings.Contains(symptom, "tunnel"):
		return group == "tunnel"
	case strings.Contains(symptom, "systemd"):
		return group == "systemd"
	case strings.Contains(symptom, "container") || strings.Contains(symptom, "docker"):
		return group == "docker"
	case strings.Contains(symptom, "launchd"):
		return group == "launchd"
	case strings.Contains(symptom, "win-service-config-drift"):
		return group == "win_service_cfg"
	case strings.Contains(symptom, "win-service-warn"):
		return group == "win_service_warn"
	case strings.Contains(symptom, "win-service"):
		return group == "win_service"
	case strings.Contains(symptom, "win-proxy-session-drift"):
		return group == "win_proxy_session"
	case strings.Contains(symptom, "win-proxy"):
		return group == "win_proxy"
	case strings.Contains(symptom, "win-update-policy-drift"):
		return group == "win_update"
	case strings.Contains(symptom, "win-reboot-pending"):
		return group == "win_reboot_pending"
	case strings.Contains(symptom, "win-nic-power-drift"):
		return group == "win_nic_power"
	case strings.Contains(symptom, "win-nic-down"):
		return group == "win_nic"
	case strings.Contains(symptom, "win-planned-reboot"):
		return group == "win_eventlog_planned"
	case strings.Contains(symptom, "win-nic-reset"):
		return group == "win_eventlog_nic"
	case strings.Contains(symptom, "win-unexpected-reboot"), strings.Contains(symptom, "win-wu-reboot"):
		return group == "win_eventlog"
	case strings.Contains(symptom, "wsl-memory-high"):
		return group == "wsl_memory"
	case strings.Contains(symptom, "wsl-failure"):
		return group == "wsl"
	case strings.Contains(symptom, "service") || strings.Contains(symptom, "workload"):
		return group == "systemd" || group == "docker" || group == "launchd"
	}
	return false
}
