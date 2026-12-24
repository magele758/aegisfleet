package app

import (
	"testing"

	"github.com/magele758/aegisfleet/internal/domain"
)

func TestClassifyProbeSSHBlackholeUsesAuthenticatedEvidence(t *testing.T) {
	req := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: "all"}
	facts := []domain.EvidenceFact{
		{Field: "evidence.tailscale.selfOnline", Value: true, SourceTrust: domain.TrustAuthenticatedProbe},
		{Field: "evidence.ssh.reachable", Value: false, SourceTrust: domain.TrustAuthenticatedProbe},
	}
	status, symptoms := classifyProbe(req, domain.ProbeResult{Facts: facts}, nil, 90)
	if status != "degraded" || len(symptoms) != 1 || symptoms[0] != "ssh-unreachable" {
		t.Fatalf("classifyProbe() = %q, %v; want degraded ssh-unreachable", status, symptoms)
	}
	// Unauthenticated evidence cannot be used to infer target health.
	status, symptoms = classifyProbe(req, domain.ProbeResult{Facts: []domain.EvidenceFact{
		{Field: "evidence.tailscale.selfOnline", Value: true, SourceTrust: domain.TrustUntrustedText},
		{Field: "evidence.ssh.reachable", Value: false, SourceTrust: domain.TrustUntrustedText},
	}}, nil, 90)
	if status != "unknown" || len(symptoms) != 0 {
		t.Fatalf("untrusted facts classified as %q, %v", status, symptoms)
	}
	if isNonPagingSymptom("ssh-unreachable") {
		t.Fatal("ssh-unreachable must remain a paging symptom")
	}
}

func TestWindowsHealthMappingsAndPaging(t *testing.T) {
	tests := []struct {
		field   string
		bad     any
		good    any
		symptom string
		group   string
		paging  bool
	}{
		{"evidence.winservice.state", "stopped", "running", "win-service-failure", "win_service", true},
		{"evidence.winservice.startTypeMatch", false, true, "win-service-config-drift", "win_service_cfg", false},
		{"evidence.proxy.portOpen", false, true, "win-proxy-down", "win_proxy", true},
		{"evidence.proxy.tailnetRouteHijacked", true, false, "win-proxy-down", "win_proxy", true},
		{"evidence.proxy.runningAsService", false, true, "win-proxy-session-drift", "win_proxy_session", false},
		{"evidence.winupdate.auPolicyMatch", false, true, "win-update-policy-drift", "win_update", false},
		{"evidence.winupdate.orchestratorRebootEnabled", true, false, "win-update-policy-drift", "win_update", false},
		{"evidence.winupdate.rebootPending", true, false, "win-reboot-pending", "win_reboot_pending", false},
		{"evidence.winnic.linkUp", false, true, "win-nic-down", "win_nic", true},
		{"evidence.winnic.policyCompliant", false, true, "win-nic-power-drift", "win_nic_power", false},
		{"evidence.winnic.eeeEnabled", true, false, "win-nic-power-drift", "win_nic_power", false},
		{"evidence.winnic.pnpPowerSavingEnabled", true, false, "win-nic-power-drift", "win_nic_power", false},
		{"evidence.winevent.unexpectedShutdownCount", 2, 0, "win-unexpected-reboot", "win_eventlog", true},
		{"evidence.winevent.wuRebootDetected", true, false, "win-wu-reboot", "win_eventlog", true},
		{"evidence.winevent.plannedRebootCount", 2, 0, "win-planned-reboot", "win_eventlog_planned", false},
		{"evidence.winevent.nicResetCount", 2, 0, "win-nic-reset", "win_eventlog_nic", false},
		{"evidence.wsl.distroState", "stopped", "running", "wsl-failure", "wsl", true},
		{"evidence.wsl.memoryExceeded", true, false, "wsl-memory-high", "wsl_memory", false},
	}
	for _, tc := range tests {
		t.Run(tc.field, func(t *testing.T) {
			bad := factHealth(domain.EvidenceFact{Field: tc.field, Value: tc.bad}, 90)
			if !bad.known || bad.healthy || bad.group != tc.group || bad.symptom != tc.symptom {
				t.Fatalf("bad fact health = %+v", bad)
			}
			good := factHealth(domain.EvidenceFact{Field: tc.field, Value: tc.good}, 90)
			if !good.known || !good.healthy || good.group != tc.group || good.symptom != tc.symptom {
				t.Fatalf("good fact health = %+v", good)
			}
			if isNonPagingSymptom(tc.symptom) == tc.paging {
				t.Errorf("isNonPagingSymptom(%q) = %t, want %t", tc.symptom, !tc.paging, tc.paging)
			}
			status, symptoms := classifyProbe(domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge"}, domain.ProbeResult{Facts: []domain.EvidenceFact{{Field: tc.field, Value: tc.bad, SourceTrust: domain.TrustAuthenticatedProbe}}}, nil, 90)
			if status != "degraded" || len(symptoms) != 1 || symptoms[0] != tc.symptom {
				t.Errorf("classifyProbe() = %q, %v", status, symptoms)
			}
		})
	}
	for symptom, paging := range map[string]bool{
		"disk": false, "tailscale-relay": false,
		"win-update-policy-drift": false, "win-reboot-pending": false,
		"win-proxy-session-drift": false, "win-service-config-drift": false,
		"win-nic-power-drift": false, "win-planned-reboot": false,
		"win-nic-reset": false, "wsl-memory-high": false,
		"ssh-unreachable": true, "win-service-failure": true, "win-proxy-down": true,
		"win-nic-down": true, "win-unexpected-reboot": true, "win-wu-reboot": true, "wsl-failure": true,
	} {
		if got := isNonPagingSymptom(symptom); got == paging {
			t.Errorf("isNonPagingSymptom(%q) = %t, want %t", symptom, got, !paging)
		}
	}
}

func TestUnavailableHealthEvidenceIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{
		{"evidence.ssh.reachable", false},
		{"evidence.winservice.state", "running"},
		{"evidence.winevent.unexpectedShutdownCount", 0},
	} {
		fact := domain.EvidenceFact{Field: tc.field, Value: tc.value, Unavailable: true, SourceTrust: domain.TrustAuthenticatedProbe}
		sample := factHealth(fact, 90)
		if sample.known {
			t.Errorf("unavailable %s treated as known: %+v", tc.field, sample)
		}
		status, symptoms := classifyProbe(domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host"}, domain.ProbeResult{Facts: []domain.EvidenceFact{fact}}, nil, 90)
		if status != "unknown" || len(symptoms) != 0 {
			t.Errorf("unavailable %s classified as %q, %v", tc.field, status, symptoms)
		}
	}
	// A known, healthy sibling cannot turn an unavailable observation into healthy.
	facts := []domain.EvidenceFact{
		{Field: "evidence.tailscale.selfOnline", Value: true, SourceTrust: domain.TrustAuthenticatedProbe},
		{Field: "evidence.ssh.reachable", Value: false, Unavailable: true, SourceTrust: domain.TrustAuthenticatedProbe},
	}
	status, symptoms := classifyProbe(domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host"}, domain.ProbeResult{Facts: facts}, nil, 90)
	if status != "unknown" || len(symptoms) != 0 {
		t.Fatalf("healthy sibling masked unavailable SSH result: %q, %v", status, symptoms)
	}
}

func TestNormalizeSignalAddsHostLabels(t *testing.T) {
	cp := &ControlPlane{cfg: domain.AegisConfig{Hosts: []domain.HostTargetCfg{{Name: "windows-edge", SSHHost: "edge", OS: "windows-wsl2", Role: "tailscale-win-gpu-nodes"}}}}
	got := cp.normalizeSignal(domain.SignalEnvelope{Plane: domain.PlaneHost, TargetRef: "edge", SymptomClass: "win-proxy-down"})
	if got.Labels == nil || got.Labels["os"] != "windows-wsl2" || got.Labels["role"] != "tailscale-win-gpu-nodes" || got.HostName != "windows-edge" {
		t.Fatalf("normalized host signal = %+v", got)
	}
}

func TestProbeRequestAndDismissGroupsForHostSymptoms(t *testing.T) {
	tests := []struct{ symptom, kind string }{
		{"ssh-unreachable", "all"},
		{"win-service-failure", "win_service"}, {"win-service-config-drift", "win_service_cfg"},
		{"win-proxy-down", "win_proxy"}, {"win-proxy-session-drift", "win_proxy_session"},
		{"win-update-policy-drift", "win_update"}, {"win-reboot-pending", "win_reboot_pending"},
		{"win-nic-down", "win_nic"}, {"win-nic-power-drift", "win_nic_power"},
		{"win-unexpected-reboot", "win_eventlog"}, {"win-wu-reboot", "win_eventlog"},
		{"win-planned-reboot", "win_eventlog_planned"}, {"win-nic-reset", "win_eventlog_nic"},
		{"wsl-failure", "wsl"}, {"wsl-memory-high", "wsl_memory"},
	}
	for _, tc := range tests {
		t.Run(tc.symptom, func(t *testing.T) {
			incident := domain.Incident{Plane: domain.PlaneHost, PrimaryTargetRef: "windows-edge"}
			cp := &ControlPlane{}
			req := cp.probeRequest(incident, incidentJournal{symptom: tc.symptom})
			if req.ProbeKind != tc.kind {
				t.Errorf("probeRequest kind = %q, want %q", req.ProbeKind, tc.kind)
			}
			if tc.kind != "all" {
				if !dismissHostGroup(req, tc.symptom, tc.kind) {
					t.Errorf("dismissHostGroup rejected expected group %q", tc.kind)
				}
				if dismissHostGroup(req, tc.symptom, "unrelated") {
					t.Error("dismissHostGroup accepted unrelated group")
				}
			}
			if tc.kind != "all" {
				targetReq := cp.probeRequest(domain.Incident{Plane: domain.PlaneHost, PrimaryTargetRef: "host:" + tc.kind + "/windows-edge/1"}, incidentJournal{symptom: "other"})
				if targetReq.ProbeKind != tc.kind {
					t.Errorf("target-prefixed probe kind = %q, want %q", targetReq.ProbeKind, tc.kind)
				}
			}
		})
	}
	all := domain.ProbeRequest{Plane: domain.PlaneHost, ProbeKind: "all"}
	for _, tc := range []struct{ symptom, group string }{
		{"ssh-unreachable", "tailscale"}, {"ssh-unreachable", "tailscale-path"}, {"ssh-unreachable", "ssh"},
		{"win-service-failure", "win_service"}, {"win-service-config-drift", "win_service_cfg"},
		{"win-proxy-down", "win_proxy"}, {"win-proxy-session-drift", "win_proxy_session"},
		{"win-update-policy-drift", "win_update"}, {"win-reboot-pending", "win_reboot_pending"},
		{"win-nic-down", "win_nic"}, {"win-nic-power-drift", "win_nic_power"},
		{"win-unexpected-reboot", "win_eventlog"}, {"win-wu-reboot", "win_eventlog"},
		{"win-planned-reboot", "win_eventlog_planned"}, {"win-nic-reset", "win_eventlog_nic"},
		{"wsl-failure", "wsl"}, {"wsl-memory-high", "wsl_memory"},
	} {
		if !dismissHostGroup(all, tc.symptom, tc.group) {
			t.Errorf("dismissHostGroup(all, %q, %q) = false", tc.symptom, tc.group)
		}
	}
}

func TestDiagnosisPriorityFailedWindowsFactsPrecedeHealthySiblings(t *testing.T) {
	pairs := []struct{ failed, healthy domain.EvidenceFact }{
		{domain.EvidenceFact{Field: "evidence.ssh.reachable", Value: false}, domain.EvidenceFact{Field: "evidence.ssh.reachable", Value: true}},
		{domain.EvidenceFact{Field: "evidence.winservice.state", Value: "stopped"}, domain.EvidenceFact{Field: "evidence.winservice.state", Value: "running"}},
		{domain.EvidenceFact{Field: "evidence.proxy.portOpen", Value: false}, domain.EvidenceFact{Field: "evidence.proxy.portOpen", Value: true}},
		{domain.EvidenceFact{Field: "evidence.proxy.tailnetRouteHijacked", Value: true}, domain.EvidenceFact{Field: "evidence.proxy.tailnetRouteHijacked", Value: false}},
		{domain.EvidenceFact{Field: "evidence.winnic.linkUp", Value: false}, domain.EvidenceFact{Field: "evidence.winnic.linkUp", Value: true}},
		{domain.EvidenceFact{Field: "evidence.winnic.policyCompliant", Value: false}, domain.EvidenceFact{Field: "evidence.winnic.policyCompliant", Value: true}},
		{domain.EvidenceFact{Field: "evidence.wsl.distroState", Value: "stopped"}, domain.EvidenceFact{Field: "evidence.wsl.distroState", Value: "running"}},
		{domain.EvidenceFact{Field: "evidence.winevent.wuRebootDetected", Value: true}, domain.EvidenceFact{Field: "evidence.winevent.wuRebootDetected", Value: false}},
		{domain.EvidenceFact{Field: "evidence.winevent.unexpectedShutdownCount", Value: 1}, domain.EvidenceFact{Field: "evidence.winevent.unexpectedShutdownCount", Value: 0}},
	}
	for _, pair := range pairs {
		if failed, healthy := diagnosisPriority(pair.failed), diagnosisPriority(pair.healthy); failed != 1 || healthy >= failed {
			t.Errorf("priority(%s failed=%v, healthy=%v) = %d, %d; want failed first", pair.failed.Field, pair.failed.Value, pair.healthy.Value, failed, healthy)
		}
	}
}
