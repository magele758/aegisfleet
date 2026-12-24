package app

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/adapter/host"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/verify"
)

type stubHostRunner struct{}

func (stubHostRunner) Run(_ context.Context, name string, _ ...string) ([]byte, error) {
	if name == "tailscale" {
		return []byte(`{"BackendState":"Running","Self":{"HostName":"windows-edge","Online":true}}`), nil
	}
	return []byte(`{}`), nil
}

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
		{"evidence.proxy.processRunning", false, true, "win-proxy-down", "win_proxy", true},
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
		"win-service-warn": false, "win-nic-power-drift": false, "win-planned-reboot": false,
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
	tests := []struct{ symptom, kind, group string }{
		{"ssh-unreachable", "all", "ssh"},
		{"win-service-failure", "win_service", "win_service"},
		{"win-service-warn", "win_service", "win_service_warn"},
		{"win-service-config-drift", "win_service", "win_service_cfg"},
		{"win-proxy-down", "win_proxy", "win_proxy"},
		{"win-proxy-session-drift", "win_proxy", "win_proxy_session"},
		{"win-update-policy-drift", "win_update", "win_update"},
		{"win-reboot-pending", "win_update", "win_reboot_pending"},
		{"win-nic-down", "win_nic", "win_nic"},
		{"win-nic-power-drift", "win_nic", "win_nic_power"},
		{"win-unexpected-reboot", "win_eventlog", "win_eventlog"},
		{"win-wu-reboot", "win_eventlog", "win_eventlog"},
		{"win-planned-reboot", "win_eventlog", "win_eventlog_planned"},
		{"win-nic-reset", "win_eventlog", "win_eventlog_nic"},
		{"wsl-failure", "wsl", "wsl"},
		{"wsl-memory-high", "wsl", "wsl_memory"},
	}
	adapter := host.NewAdapter([]domain.HostTargetCfg{{
		Name: "windows-edge", SSHHost: "user@100.64.0.10", OS: "windows",
		Windows: &domain.WindowsHostCfg{
			Services:     []domain.WinServiceCfg{{Name: "sshd", ExpectedStartType: "auto", Critical: true}},
			UpdatePolicy: &domain.WinUpdatePolicyCfg{ExpectedAUOptions: 2},
			Proxy:        &domain.WinProxyCfg{ProcessName: "verge-mihomo"},
			NICPower:     &domain.WinNICPowerCfg{AdapterPattern: "Realtek*"},
			EventLog:     &domain.WinEventLogCfg{LookbackMinutes: 60},
			WSL:          &domain.WinWSLCfg{Distros: []string{"Ubuntu"}},
		},
	}}, stubHostRunner{})
	for _, tc := range tests {
		t.Run(tc.symptom, func(t *testing.T) {
			incident := domain.Incident{Plane: domain.PlaneHost, PrimaryTargetRef: "windows-edge"}
			cp := &ControlPlane{}
			req := cp.probeRequest(incident, incidentJournal{symptom: tc.symptom})
			if req.ProbeKind != tc.kind {
				t.Errorf("probeRequest kind = %q, want %q", req.ProbeKind, tc.kind)
			}
			if _, err := adapter.Probe(context.Background(), req); err != nil {
				t.Errorf("host adapter rejected probeRequest(%s -> %s): %v", tc.symptom, req.ProbeKind, err)
			}
			if !dismissHostGroup(req, tc.symptom, tc.group) {
				t.Errorf("dismissHostGroup(%q, %q, %q) = false", req.ProbeKind, tc.symptom, tc.group)
			}
			if dismissHostGroup(req, tc.symptom, "unrelated") {
				t.Error("dismissHostGroup accepted unrelated group")
			}
			if tc.group != tc.kind && tc.kind != "all" {
				if dismissHostGroup(req, tc.symptom, tc.kind) {
					t.Errorf("dismissHostGroup(%q, %q, %q) should isolate sub-group %q", req.ProbeKind, tc.symptom, tc.kind, tc.group)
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
	if !dismissHostGroup(all, "ssh-unreachable", "ssh") {
		t.Error("dismissHostGroup(all, ssh-unreachable, ssh) = false")
	}
	for _, excluded := range []string{"tailscale", "tailscale-path"} {
		if dismissHostGroup(all, "ssh-unreachable", excluded) {
			t.Errorf("dismissHostGroup(all, ssh-unreachable, %q) = true; must match ssh only", excluded)
		}
	}
	for _, tc := range []struct{ symptom, group string }{
		{"win-service-failure", "win_service"}, {"win-service-warn", "win_service_warn"}, {"win-service-config-drift", "win_service_cfg"},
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
	winSvcReq := domain.ProbeRequest{Plane: domain.PlaneHost, ProbeKind: "win_service"}
	for _, req := range []domain.ProbeRequest{all, winSvcReq} {
		if dismissHostGroup(req, "win-service-failure", "win_service_warn") {
			t.Errorf("dismissHostGroup(%q, win-service-failure, win_service_warn) = true; must isolate warn group", req.ProbeKind)
		}
		if dismissHostGroup(req, "win-service-warn", "win_service") {
			t.Errorf("dismissHostGroup(%q, win-service-warn, win_service) = true; must isolate critical group", req.ProbeKind)
		}
	}
}

func TestScopedWindowsProbeReadsMatchingChildResourcesAndServiceExpectations(t *testing.T) {
	req := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: "win_service"}
	svcTarget := "host:win_service/win-edge/OptionalSvc"
	otherKind := "host:win_proxy/win-edge/local-proxy"
	otherHost := "host:win_service/other-host/OptionalSvc"
	auth := domain.TrustAuthenticatedProbe

	// Scoped win_service probe accepts win_service children on win-edge, rejects win_proxy and other hosts.
	facts := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.expectedRunning", Value: false, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.proxy.portOpen", Value: false, SourceTrust: auth, Collector: "host", TargetRef: otherKind},
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: otherHost},
	}
	status, symptoms := classifyProbe(req, domain.ProbeResult{Facts: facts}, nil, 90)
	if status != "healthy" || len(symptoms) != 0 {
		t.Fatalf("expectedRunning=false stopped service = %q, %v; want healthy", status, symptoms)
	}

	// Non-critical stopped service emits non-paging win-service-warn.
	nonCritical := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.critical", Value: false, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
	}
	status, symptoms = classifyProbe(req, domain.ProbeResult{Facts: nonCritical}, nil, 90)
	if status != "degraded" || len(symptoms) != 1 || symptoms[0] != "win-service-warn" {
		t.Fatalf("non-critical stopped service = %q, %v; want degraded [win-service-warn]", status, symptoms)
	}

	// Critical stopped service emits paging win-service-failure.
	critical := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.critical", Value: true, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
	}
	status, symptoms = classifyProbe(req, domain.ProbeResult{Facts: critical}, nil, 90)
	if status != "degraded" || len(symptoms) != 1 || symptoms[0] != "win-service-failure" {
		t.Fatalf("critical stopped service = %q, %v; want degraded [win-service-failure]", status, symptoms)
	}

	// Untrusted or unavailable expectedRunning=false cannot suppress a stopped service.
	for _, bad := range []domain.EvidenceFact{
		{Field: "evidence.winservice.expectedRunning", Value: false, SourceTrust: domain.TrustUntrustedText, Collector: "host", TargetRef: svcTarget},
		{Field: "evidence.winservice.expectedRunning", Value: false, Unavailable: true, SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
	} {
		status, symptoms = classifyProbe(req, domain.ProbeResult{Facts: []domain.EvidenceFact{
			{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: svcTarget},
			bad,
		}}, nil, 90)
		if status != "degraded" || len(symptoms) != 1 || symptoms[0] != "win-service-failure" {
			t.Fatalf("untrusted/unavailable expectedRunning masked failure: %q, %v", status, symptoms)
		}
	}
}

func TestDiagnosisPriorityFailedWindowsFactsPrecedeHealthySiblings(t *testing.T) {
	pairs := []struct{ failed, healthy domain.EvidenceFact }{
		{domain.EvidenceFact{Field: "evidence.ssh.reachable", Value: false}, domain.EvidenceFact{Field: "evidence.ssh.reachable", Value: true}},
		{domain.EvidenceFact{Field: "evidence.winservice.state", Value: "stopped"}, domain.EvidenceFact{Field: "evidence.winservice.state", Value: "running"}},
		{domain.EvidenceFact{Field: "evidence.winservice.startTypeMatch", Value: false}, domain.EvidenceFact{Field: "evidence.winservice.startTypeMatch", Value: true}},
		{domain.EvidenceFact{Field: "evidence.proxy.portOpen", Value: false}, domain.EvidenceFact{Field: "evidence.proxy.portOpen", Value: true}},
		{domain.EvidenceFact{Field: "evidence.proxy.processRunning", Value: false}, domain.EvidenceFact{Field: "evidence.proxy.processRunning", Value: true}},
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

type stubProbeAdapter struct {
	plane  domain.Plane
	result domain.ProbeResult
	err    error
}

func (s stubProbeAdapter) Plane() domain.Plane { return s.plane }

func (s stubProbeAdapter) Discover(context.Context) (domain.ResourceGraph, error) {
	return domain.ResourceGraph{}, nil
}

func (s stubProbeAdapter) Probe(context.Context, domain.ProbeRequest) (domain.ProbeResult, error) {
	return s.result, s.err
}

func TestDismissAdapterSSHPartialSweepRecovery(t *testing.T) {
	now := time.Now().UTC()
	auth := domain.TrustAuthenticatedProbe
	partialErr := errors.New("tailscale probe: exit status 1")
	req := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: "all", Risk: domain.RiskR0}
	inc := domain.Incident{IncidentID: "inc-ssh", State: domain.StateVerifying, Plane: domain.PlaneHost, PrimaryTargetRef: "win-edge"}
	cp := &ControlPlane{}

	tests := []struct {
		name       string
		symptom    string
		probeRes   domain.ProbeResult
		probeErr   error
		wantPassed bool
		wantErr    bool
	}{
		{
			name:    "ssh_reachable_true_overrides_partial_sibling_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					{Field: "evidence.tailscale.selfOnline", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: true,
			wantErr:    false,
		},
		{
			name:    "ssh_reachable_false_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "ssh_unavailable_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: nil, Unavailable: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "missing_ssh_fact_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.tailscale.selfOnline", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "untrusted_ssh_fact_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: domain.TrustUntrustedText, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "other_host_ssh_fact_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/other/other"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "conflicting_ssh_facts_return_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					{Field: "evidence.ssh.reachable", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "mixed_ssh_true_and_unavailable_returns_error",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					{Field: "evidence.ssh.reachable", Value: nil, Unavailable: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "truncated_probe_still_rejected",
			symptom: "ssh-unreachable",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Truncated:  true,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
		{
			name:    "non_ssh_symptom_still_returns_error",
			symptom: "win-service-failure",
			probeRes: domain.ProbeResult{
				ObservedAt: now,
				Facts: []domain.EvidenceFact{
					{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
				},
			},
			probeErr:   partialErr,
			wantPassed: false,
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			da := &dismissAdapter{
				TargetAdapter: stubProbeAdapter{plane: domain.PlaneHost, result: tc.probeRes, err: tc.probeErr},
				control:       cp,
				journal:       incidentJournal{symptom: tc.symptom},
				incident:      inc,
			}
			res, err := da.Probe(context.Background(), req)
			if (err != nil) != tc.wantErr {
				t.Fatalf("dismissAdapter.Probe() err = %v, wantErr %t (res=%+v)", err, tc.wantErr, res)
			}
			vr := verify.VerifyFastDismiss(context.Background(), inc, da, req)
			if vr.Passed != tc.wantPassed || vr.ProbeHealthy != tc.wantPassed {
				t.Fatalf("VerifyFastDismiss() = %+v, want Passed/ProbeHealthy = %t", vr, tc.wantPassed)
			}
		})
	}

	// Non-all ProbeKind must not allow partial SSH override.
	t.Run("non_all_probe_kind_rejected", func(t *testing.T) {
		winSvcReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: "win_service", Risk: domain.RiskR0}
		da := &dismissAdapter{
			TargetAdapter: stubProbeAdapter{
				plane: domain.PlaneHost,
				result: domain.ProbeResult{
					ObservedAt: now,
					Facts: []domain.EvidenceFact{
						{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					},
				},
				err: partialErr,
			},
			control:  cp,
			journal:  incidentJournal{symptom: "ssh-unreachable"},
			incident: inc,
		}
		if _, err := da.Probe(context.Background(), winSvcReq); err == nil {
			t.Fatal("non-all probe kind must not swallow partial error for ssh-unreachable")
		}
	})

	// Canceled context must not accept partial SSH override.
	t.Run("canceled_context_rejected", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		da := &dismissAdapter{
			TargetAdapter: stubProbeAdapter{
				plane: domain.PlaneHost,
				result: domain.ProbeResult{
					ObservedAt: now,
					Facts: []domain.EvidenceFact{
						{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					},
				},
				err: partialErr,
			},
			control:  cp,
			journal:  incidentJournal{symptom: "ssh-unreachable"},
			incident: inc,
		}
		if _, err := da.Probe(ctx, req); err == nil {
			t.Fatal("canceled context must not swallow partial error for ssh-unreachable")
		}
	})

	// Snapshot persistence failure (recorder.err != nil) must never be swallowed.
	t.Run("snapshot_recorder_error_rejected", func(t *testing.T) {
		store, err := fsm.Open(filepath.Join(t.TempDir(), "closed.db"), "hub-test")
		if err != nil {
			t.Fatal(err)
		}
		_ = store.Close()
		da := &dismissAdapter{
			TargetAdapter: stubProbeAdapter{
				plane: domain.PlaneHost,
				result: domain.ProbeResult{
					ObservedAt:  now,
					RawSnapshot: []byte(`{"ssh":"ok"}`),
					Facts: []domain.EvidenceFact{
						{Field: "evidence.ssh.reachable", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:host/win-edge/win-edge"},
					},
				},
				err: partialErr,
			},
			control:  &ControlPlane{store: store},
			journal:  incidentJournal{symptom: "ssh-unreachable"},
			incident: inc,
		}
		if _, err := da.Probe(context.Background(), req); err == nil {
			t.Fatal("snapshot persistence error must not be swallowed by partial SSH recovery")
		}
	})
}

func TestDismissAdapterWinServiceWarnIsolation(t *testing.T) {
	now := time.Now().UTC()
	auth := domain.TrustAuthenticatedProbe
	req := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: "win_service", Risk: domain.RiskR0}
	inc := domain.Incident{IncidentID: "inc-svc", State: domain.StateVerifying, Plane: domain.PlaneHost, PrimaryTargetRef: "win-edge"}
	cp := &ControlPlane{}

	// Critical sshd recovered while non-critical OptionalSvc remains stopped.
	mixedFacts := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "running", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.critical", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.critical", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
	}
	stub := stubProbeAdapter{plane: domain.PlaneHost, result: domain.ProbeResult{ObservedAt: now, Facts: mixedFacts}}

	for _, kind := range []string{"win_service", "all"} {
		kReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: kind, Risk: domain.RiskR0}
		failDismiss := &dismissAdapter{TargetAdapter: stub, control: cp, journal: incidentJournal{symptom: "win-service-failure"}, incident: inc}
		if vr := verify.VerifyFastDismiss(context.Background(), inc, failDismiss, kReq); !vr.Passed || !vr.ProbeHealthy {
			t.Fatalf("win-service-failure (%s) should dismiss when critical sshd is running despite non-critical OptionalSvc stopped: %+v", kind, vr)
		}

		warnDismiss := &dismissAdapter{TargetAdapter: stub, control: cp, journal: incidentJournal{symptom: "win-service-warn"}, incident: inc}
		if vr := verify.VerifyFastDismiss(context.Background(), inc, warnDismiss, kReq); vr.Passed || vr.ProbeHealthy {
			t.Fatalf("win-service-warn (%s) must not dismiss while non-critical OptionalSvc is stopped: %+v", kind, vr)
		}
	}

	// Non-critical service with expectedRunning=false stopped is healthy and lets win-service-warn dismiss.
	disabledOptional := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.expectedRunning", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.critical", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
	}
	if status, symptoms := classifyProbe(req, domain.ProbeResult{ObservedAt: now, Facts: disabledOptional}, nil, 90); status != "healthy" || len(symptoms) != 0 {
		t.Fatalf("non-critical expectedRunning=false stopped classified as %q, %v; want healthy", status, symptoms)
	}
	disabledWarnDismiss := &dismissAdapter{
		TargetAdapter: stubProbeAdapter{plane: domain.PlaneHost, result: domain.ProbeResult{ObservedAt: now, Facts: disabledOptional}},
		control:       cp, journal: incidentJournal{symptom: "win-service-warn"}, incident: inc,
	}
	if vr := verify.VerifyFastDismiss(context.Background(), inc, disabledWarnDismiss, req); !vr.Passed || !vr.ProbeHealthy {
		t.Fatalf("win-service-warn should dismiss when non-critical service has expectedRunning=false: %+v", vr)
	}

	// Unavailable non-critical service blocks win-service-warn (unknown) without blocking win-service-failure.
	unavailOptional := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "running", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.critical", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.state", Value: nil, Unavailable: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.critical", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
	}
	unavailStub := stubProbeAdapter{plane: domain.PlaneHost, result: domain.ProbeResult{ObservedAt: now, Facts: unavailOptional}}
	if vr := verify.VerifyFastDismiss(context.Background(), inc, &dismissAdapter{TargetAdapter: unavailStub, control: cp, journal: incidentJournal{symptom: "win-service-failure"}, incident: inc}, req); !vr.Passed || !vr.ProbeHealthy {
		t.Fatalf("unavailable non-critical service must not block win-service-failure dismissal: %+v", vr)
	}
	if vr := verify.VerifyFastDismiss(context.Background(), inc, &dismissAdapter{TargetAdapter: unavailStub, control: cp, journal: incidentJournal{symptom: "win-service-warn"}, incident: inc}, req); vr.Passed || !vr.MissingData {
		t.Fatalf("unavailable non-critical service must block win-service-warn dismissal as missing data: %+v", vr)
	}

	// Once OptionalSvc recovers, win-service-warn dismisses cleanly too (even under ProbeKind "all").
	recoveredFacts := []domain.EvidenceFact{
		{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.critical", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/sshd"},
		{Field: "evidence.winservice.state", Value: "running", SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
		{Field: "evidence.winservice.critical", Value: false, SourceTrust: auth, Collector: "host", TargetRef: "host:win_service/win-edge/OptionalSvc"},
	}
	recoveredStub := stubProbeAdapter{plane: domain.PlaneHost, result: domain.ProbeResult{ObservedAt: now, Facts: recoveredFacts}}
	for _, kind := range []string{"win_service", "all"} {
		kReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "win-edge", ProbeKind: kind, Risk: domain.RiskR0}
		warnRec := &dismissAdapter{TargetAdapter: recoveredStub, control: cp, journal: incidentJournal{symptom: "win-service-warn"}, incident: inc}
		if vr := verify.VerifyFastDismiss(context.Background(), inc, warnRec, kReq); !vr.Passed || !vr.ProbeHealthy {
			t.Fatalf("win-service-warn (%s) should dismiss once OptionalSvc is running: %+v", kind, vr)
		}
		failStillDown := &dismissAdapter{TargetAdapter: recoveredStub, control: cp, journal: incidentJournal{symptom: "win-service-failure"}, incident: inc}
		if vr := verify.VerifyFastDismiss(context.Background(), inc, failStillDown, kReq); vr.Passed || vr.ProbeHealthy {
			t.Fatalf("win-service-failure (%s) must not dismiss while critical sshd is stopped: %+v", kind, vr)
		}
	}
}

func TestHostScopePreventsRoleAtHostCollision(t *testing.T) {
	auth := domain.TrustAuthenticatedProbe
	fact := func(targetRef string) domain.EvidenceFact {
		return domain.EvidenceFact{
			Field:       "evidence.winservice.state",
			Value:       "stopped",
			SourceTrust: auth,
			Collector:   "host",
			TargetRef:   targetRef,
		}
	}

	// Direction 1: host:host/office/edge matches office and office@edge, NOT office%40edge.
	officeReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host:host/office/edge", ProbeKind: "win_service"}
	officeScope := probeHostScope(officeReq, nil)
	if officeScope != "office" {
		t.Fatalf("probeHostScope(%q) = %q, want office", officeReq.TargetRef, officeScope)
	}
	if !sameProbeTarget(officeReq, fact("host:win_service/office/sshd"), officeScope) {
		t.Error("host:host/office/edge should match host:win_service/office/sshd")
	}
	if !sameProbeTarget(officeReq, fact("host:win_service/office@edge/sshd"), officeScope) {
		t.Error("host:host/office/edge should match host:win_service/office@edge/sshd")
	}
	if sameProbeTarget(officeReq, fact("host:win_service/office%40edge/sshd"), officeScope) {
		t.Error("host:host/office/edge must NOT match host:win_service/office%40edge/sshd")
	}
	if sameProbeTarget(officeReq, fact("host:host/office%40edge/edge"), officeScope) {
		t.Error("host:host/office/edge must NOT match host:host/office%40edge/edge")
	}

	// Direction 2: host:host/office%40edge/edge matches office%40edge (and office%40edge@edge), NOT office@edge or office.
	literalReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host:host/office%40edge/edge", ProbeKind: "win_service"}
	literalScope := probeHostScope(literalReq, nil)
	if literalScope != "office%40edge" {
		t.Fatalf("probeHostScope(%q) = %q, want office%%40edge", literalReq.TargetRef, literalScope)
	}
	if !sameProbeTarget(literalReq, fact("host:win_service/office%40edge/sshd"), literalScope) {
		t.Error("host:host/office%40edge/edge should match host:win_service/office%40edge/sshd")
	}
	if !sameProbeTarget(literalReq, fact("host:win_service/office%40edge@edge/sshd"), literalScope) {
		t.Error("host:host/office%40edge/edge should match host:win_service/office%40edge@edge/sshd")
	}
	if sameProbeTarget(literalReq, fact("host:win_service/office@edge/sshd"), literalScope) {
		t.Error("host:host/office%40edge/edge must NOT match host:win_service/office@edge/sshd")
	}
	if sameProbeTarget(literalReq, fact("host:win_service/office/sshd"), literalScope) {
		t.Error("host:host/office%40edge/edge must NOT match host:win_service/office/sshd")
	}

	// Raw '@' in hostScope must never synthesize an extra @hostName suffix.
	rawAtReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host:host/office@edge/edge", ProbeKind: "win_service"}
	rawAtScope := probeHostScope(rawAtReq, nil)
	if rawAtScope != "office@edge" {
		t.Fatalf("probeHostScope(%q) = %q, want office@edge", rawAtReq.TargetRef, rawAtScope)
	}
	if !sameProbeTarget(rawAtReq, fact("host:win_service/office@edge/sshd"), rawAtScope) {
		t.Error("host:host/office@edge/edge should match exact scope office@edge")
	}
	if sameProbeTarget(rawAtReq, fact("host:win_service/office@edge@edge/sshd"), rawAtScope) {
		t.Error("raw '@' in hostScope must NOT synthesize office@edge@edge")
	}

	// Bare target name fallback escapes '@' to '%40' so bare "office@edge" does not collide with role "office" + host "edge".
	bareReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "office@edge", ProbeKind: "win_service"}
	bareScope := probeHostScope(bareReq, nil)
	if bareScope != "office%40edge" {
		t.Fatalf("probeHostScope(%q) fallback = %q, want office%%40edge", bareReq.TargetRef, bareScope)
	}
	if !sameProbeTarget(bareReq, fact("host:win_service/office%40edge/sshd"), bareScope) {
		t.Error("bare office@edge should match host:win_service/office%40edge/sshd")
	}
	if sameProbeTarget(bareReq, fact("host:win_service/office@edge/sshd"), bareScope) {
		t.Error("bare office@edge must NOT match host:win_service/office@edge/sshd")
	}

	// Empty hostScope must never synthesize @hostName or match empty-scope child resources.
	emptyScopeReq := domain.ProbeRequest{Plane: domain.PlaneHost, TargetRef: "host:host//edge", ProbeKind: "win_service"}
	if emptyScope := probeHostScope(emptyScopeReq, nil); emptyScope != "" {
		t.Fatalf("probeHostScope(%q) = %q, want empty", emptyScopeReq.TargetRef, emptyScope)
	}
	if sameProbeTarget(emptyScopeReq, fact("host:win_service/@edge/sshd"), "") {
		t.Error("empty hostScope must NOT match host:win_service/@edge/sshd")
	}
	if sameProbeTarget(emptyScopeReq, fact("host:win_service//sshd"), "") {
		t.Error("empty hostScope must NOT match host:win_service//sshd")
	}

	// ControlPlane.hostConfig preserves literal %40 vs separator @ without colliding roles.
	cp := &ControlPlane{cfg: domain.AegisConfig{Hosts: []domain.HostTargetCfg{
		{Name: "edge", Role: "office"},
		{Name: "node2", Role: "office@edge"},
	}}}
	if h := cp.hostConfig("host:win_service/office%40edge/sshd"); h == nil || h.Name != "node2" {
		t.Fatalf("hostConfig(office%%40edge) = %+v, want node2", h)
	}
	if h := cp.hostConfig("host:win_service/office@edge/sshd"); h == nil || h.Name != "edge" {
		t.Fatalf("hostConfig(office@edge) = %+v, want edge", h)
	}
	if h := cp.hostConfig("host:win_service/office%40edge@node2/sshd"); h == nil || h.Name != "node2" {
		t.Fatalf("hostConfig(office%%40edge@node2) = %+v, want node2", h)
	}
	if h := cp.hostConfig("host:host/office%40edge/edge"); h != nil {
		t.Fatalf("hostConfig(cross-role host:host/office%%40edge/edge) = %+v, want nil", h)
	}
	if h := cp.hostConfig("host:host/office@node2/edge"); h != nil {
		t.Fatalf("hostConfig(mismatched host:host/office@node2/edge) = %+v, want nil", h)
	}
	// A host whose Name equals another host's Role must not hijack canonical role-scoped refs.
	cpOverlap := &ControlPlane{cfg: domain.AegisConfig{Hosts: []domain.HostTargetCfg{
		{Name: "office", Role: "infra"},
		{Name: "edge", Role: "office"},
	}}}
	if h := cpOverlap.hostConfig("host:host/office/edge"); h == nil || h.Name != "edge" {
		t.Fatalf("hostConfig(host:host/office/edge) = %+v, want edge", h)
	}
	if h := cpOverlap.hostConfig("host:win_service/office/sshd"); h == nil || h.Name != "edge" {
		t.Fatalf("hostConfig(host:win_service/office/sshd) = %+v, want edge", h)
	}
}

func TestHandleSignalAdmitsLongHostTargetRef(t *testing.T) {
	cjkService := strings.Repeat("服", 85)
	longRef := "host:win_service/win-edge/" + url.PathEscape(cjkService)
	if len(longRef) != 791 {
		t.Fatalf("len(longRef) = %d, want 791", len(longRef))
	}

	// Boundary checks on validSignalTargetRef.
	if !validSignalTargetRef(longRef) {
		t.Fatalf("validSignalTargetRef rejected 791-byte host ref")
	}
	maxHostRef := "host:" + strings.Repeat("a", 1019)
	if len(maxHostRef) != 1024 || !validSignalTargetRef(maxHostRef) {
		t.Fatalf("validSignalTargetRef rejected 1024-byte host ref (len=%d)", len(maxHostRef))
	}
	if validSignalTargetRef(maxHostRef + "b") {
		t.Fatal("validSignalTargetRef accepted 1025-byte host ref")
	}
	if validSignalTargetRef("host:win_service/win-edge/bad name") {
		t.Fatal("validSignalTargetRef accepted host ref with whitespace")
	}
	maxNonHostRef := strings.Repeat("k", 255)
	if !validSignalTargetRef(maxNonHostRef) {
		t.Fatal("validSignalTargetRef rejected 255-byte non-host ref")
	}
	if validSignalTargetRef(maxNonHostRef + "x") {
		t.Fatal("validSignalTargetRef accepted 256-byte non-host ref")
	}

	// Full HandleSignal intake accepts the 791-byte escaped host:win_service/... ref.
	dir := t.TempDir()
	cfg := domain.AegisConfig{
		HubID:           "hub-test",
		DBPath:          filepath.Join(dir, "aegis.db"),
		PolicyPath:      filepath.Join("..", "..", "policies", "baseline.cedar"),
		AutonomyCeiling: domain.AutonomyL1,
		Hosts: []domain.HostTargetCfg{{
			Name: "win-edge", SSHHost: "user@100.64.0.10", OS: "windows",
			Windows: &domain.WindowsHostCfg{
				Services: []domain.WinServiceCfg{{Name: cjkService, ExpectedStartType: "auto", Critical: true}},
			},
		}},
	}
	probe := stubProbeAdapter{
		plane: domain.PlaneHost,
		result: domain.ProbeResult{
			ObservedAt: time.Now().UTC(),
			Facts: []domain.EvidenceFact{
				{Field: "evidence.winservice.state", Value: "stopped", SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: longRef},
				{Field: "evidence.winservice.expectedRunning", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: longRef},
				{Field: "evidence.winservice.critical", Value: true, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "host", TargetRef: longRef},
			},
		},
	}
	cp, err := New(cfg, WithHostAdapter(probe), WithDispatchers())
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer cp.Close()

	inc, err := cp.HandleSignal(context.Background(), domain.SignalEnvelope{
		Source:       "alertmanager",
		Plane:        domain.PlaneHost,
		TargetRef:    longRef,
		SymptomClass: "win-service-failure",
		Severity:     "page",
		Firing:       true,
		UserVisible:  true,
		ObservedAt:   time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("HandleSignal(791-byte host ref) error = %v", err)
	}
	if inc.PrimaryTargetRef != longRef {
		t.Fatalf("incident PrimaryTargetRef len=%d, want 791 (%q)", len(inc.PrimaryTargetRef), inc.PrimaryTargetRef)
	}
	if _, err := cp.HandleSignal(context.Background(), domain.SignalEnvelope{
		Plane:        domain.PlaneHost,
		TargetRef:    maxHostRef + "b",
		SymptomClass: "win-service-failure",
		Firing:       true,
	}); !errors.Is(err, ErrInvalidSignal) {
		t.Fatalf("HandleSignal(1025-byte host ref) err = %v, want ErrInvalidSignal", err)
	}
	if _, err := cp.HandleSignal(context.Background(), domain.SignalEnvelope{
		Plane:        domain.PlaneK8s,
		TargetRef:    maxNonHostRef + "x",
		SymptomClass: "pod-crashloop",
		Firing:       true,
	}); !errors.Is(err, ErrInvalidSignal) {
		t.Fatalf("HandleSignal(256-byte k8s ref) err = %v, want ErrInvalidSignal", err)
	}
}
