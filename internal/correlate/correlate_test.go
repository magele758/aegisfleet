package correlate

import (
	"sync"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func signal(at time.Time, target, symptom string) domain.SignalEnvelope {
	return domain.SignalEnvelope{
		Source:       "probe",
		Plane:        domain.PlaneHost,
		TargetRef:    target,
		SymptomClass: symptom,
		Severity:     "page",
		UserVisible:  true,
		Firing:       true,
		ObservedAt:   at,
		Labels:       map[string]string{},
	}
}

func TestDecideDeduplicatesFlappingAndBudgetsPages(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Date(2026, 12, 18, 1, 2, 3, 0, time.FixedZone("PST", -8*60*60))

	first := c.Decide(signal(at, "node-1", "disk_full"))
	if !first.ShouldCreateOrAttach || !first.ShouldPage || first.DedupKey == "" {
		t.Fatalf("first signal should create and page: %+v", first)
	}
	second := c.Decide(signal(at.Add(30*time.Second), "node-1", "disk_full"))
	if !second.ShouldCreateOrAttach || second.ShouldPage || second.SuppressedReason != "flap_window" {
		t.Fatalf("repeat should attach without page: %+v", second)
	}
	third := c.Decide(signal(at.Add(6*time.Minute), "node-1", "disk_full"))
	if third.ShouldPage || third.SuppressedReason != "page_budget" {
		t.Fatalf("page budget should suppress repeat: %+v", third)
	}
	fourth := c.Decide(signal(at.Add(11*time.Minute), "node-1", "disk_full"))
	if !fourth.ShouldPage {
		t.Fatalf("page budget should expire: %+v", fourth)
	}
}

func TestDecideOnlyPagesUserVisibleFiring(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Unix(100, 0)
	cases := []domain.SignalEnvelope{
		{TargetRef: "a", SymptomClass: "latency", Severity: "page", Firing: true},
		{TargetRef: "b", SymptomClass: "latency", Severity: "page", UserVisible: true},
		{TargetRef: "c", SymptomClass: "latency", Severity: "info", UserVisible: true, Firing: true},
	}
	for i, s := range cases {
		s.ObservedAt = at.Add(time.Duration(i) * time.Minute)
		got := c.Decide(s)
		if i < 2 && got.ShouldPage {
			t.Fatalf("signal %d should not page: %+v", i, got)
		}
		if i == 2 && !got.ShouldPage {
			t.Fatalf("a user-visible firing signal should page regardless of severity label: %+v", got)
		}
	}
}

func TestHeartbeatHasSeparateKey(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Unix(200, 0)
	business := signal(at, "node-1", "service_down")
	heartbeat := signal(at.Add(time.Second), "node-1", "heartbeat_failed")
	businessDecision := c.Decide(business)
	heartbeatDecision := c.Decide(heartbeat)
	if businessDecision.DedupKey == heartbeatDecision.DedupKey {
		t.Fatal("heartbeat must not share business symptom key")
	}
	if heartbeatDecision.ShouldPage {
		t.Fatal("per-target page budget may suppress a separate heartbeat page")
	}
}

func TestWindowsGPUSignalsCrossLayerMerge(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Unix(300, 0)
	memory := signal(at, "wsl-memory", "wsl_memory_oom")
	memory.HostName = "win-gpu-01"
	memory.Labels["role"] = "tailscale-win-gpu-nodes"
	port := signal(at.Add(time.Second), "inference-port", "inference_port_failed")
	port.HostName = "win-gpu-01"
	port.Namespace = "inference"
	port.Workload = "vllm"
	port.Labels["role"] = "tailscale-win-gpu-nodes"
	memory.Namespace = "system"
	memory.Workload = "wsl"
	first := c.Decide(memory)
	second := c.Decide(port)
	if first.DedupKey != second.DedupKey || !second.CrossLayerMerged {
		t.Fatalf("expected cross-layer merge: first=%+v second=%+v", first, second)
	}
	if second.ShouldPage {
		t.Fatalf("cross-layer repeat should not page: %+v", second)
	}
}

func TestDiskNamedSystemdUnitSharesServiceDedupKey(t *testing.T) {
	at := time.Unix(700, 0)
	failed := signal(at, "node-1", "disk")
	failed.Source = "beszel"
	failed.SymptomClass = "service"
	failed.Workload = "disk-worker.service"
	failed.RawSummary = "disk-worker.service is failed on recovered-node"
	recovered := failed
	recovered.ObservedAt = at.Add(time.Second)
	recovered.Firing = false
	recovered.RawSummary = "disk-worker.service is active on recovered-node"
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	first, second := c.Decide(failed), c.Decide(recovered)
	if symptomFamily(failed) != "service" || symptomFamily(recovered) != "service" {
		t.Fatalf("systemd service family mismatch: %q %q", symptomFamily(failed), symptomFamily(recovered))
	}
	if first.DedupKey == "" || first.DedupKey != second.DedupKey {
		t.Fatalf("systemd service should share dedup key: first=%+v second=%+v", first, second)
	}
	if second.SuppressedReason != "flap_window" || second.ShouldPage || second.CrossLayerMerged {
		t.Fatalf("same-layer service recovery should flap-suppress without cross-layer merge: second=%+v", second)
	}
}

func TestSystemdServiceFamilyAndHostPrefix(t *testing.T) {
	at := time.Unix(500, 0)
	first := signal(at, "active.service", "active.service")
	first.Source = "beszel"
	first.HostName = "active"
	first.RawSummary = "active: active.service: Failed with result exit-code"
	second := signal(at.Add(time.Second), "active.service", "service")
	second.Source = "beszel"
	second.HostName = "active"
	second.RawSummary = "active.service is running"

	if got := symptomFamily(first); got != "service" {
		t.Fatalf("systemd unit should take service-family priority: %q", got)
	}
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	a, b := c.Decide(first), c.Decide(second)
	if a.DedupKey != b.DedupKey || b.SuppressedReason != "flap_window" || b.ShouldPage || b.CrossLayerMerged {
		t.Fatalf("same-layer systemd signals should share service incident without cross-layer merge: first=%+v second=%+v", a, b)
	}
}

func TestDiskStorageInodeFamilyCorrelationAndSystemdSeparation(t *testing.T) {
	at := time.Unix(800, 0)
	c := NewCorrelator(domain.DefaultRuntimeDefaults())

	probeDisk := signal(at, "hub-node", "disk")
	probeDisk.Source = "probe"
	alertDiskFull := signal(at.Add(time.Second), "hub-node", "disk_full")
	alertDiskFull.Source = "alertmanager"
	alertInode := signal(at.Add(2*time.Second), "hub-node", "inode_exhausted")
	alertInode.Source = "alertmanager"
	alertStorage := signal(at.Add(3*time.Second), "hub-node", "storage_pressure")
	alertStorage.Source = "beszel"

	for _, sig := range []domain.SignalEnvelope{probeDisk, alertDiskFull, alertInode, alertStorage} {
		if got := symptomFamily(sig); got != "disk" {
			t.Fatalf("symptom %q mapped to family %q, want disk", sig.SymptomClass, got)
		}
	}

	d1 := c.Decide(probeDisk)
	d2 := c.Decide(alertDiskFull)
	d3 := c.Decide(alertInode)
	d4 := c.Decide(alertStorage)
	if d1.DedupKey != d2.DedupKey || d1.DedupKey != d3.DedupKey || d1.DedupKey != d4.DedupKey {
		t.Fatalf("disk/storage/inode signals should share dedup key: %+v %+v %+v %+v", d1, d2, d3, d4)
	}
	if d2.CrossLayerMerged || d2.ShouldPage || d2.SuppressedReason != "flap_window" {
		t.Fatalf("repeated disk signal should flap-suppress cleanly: %+v", d2)
	}

	svc := signal(at.Add(4*time.Second), "hub-node", "service")
	svc.Source = "beszel"
	svc.Workload = "disk-worker.service"
	svc.RawSummary = "disk-worker.service is failed on hub-node"
	if got := symptomFamily(svc); got != "service" {
		t.Fatalf("disk-worker.service mapped to %q, want service", got)
	}
	if dSvc := c.Decide(svc); dSvc.DedupKey == d1.DedupKey {
		t.Fatalf("disk-worker.service should not collide with host disk dedup key: %q", dSvc.DedupKey)
	}

	// Discriminating UTF-8 byte-length-changing case-fold tests in Go:
	// - U+023A 'Ⱥ' (2 bytes) expands to U+2C65 'ⱥ' (3 bytes) under strings.ToLower.
	// - U+212A 'K' (3 bytes) shrinks to 'k' (1 byte) under strings.ToLower.
	// 1. Proves a competing family keyword inside a UTF-8 host prefix is genuinely stripped
	//    (SymptomClass is empty, so failing to strip "Ⱥ-service:" would misclassify as "service").
	utf8StripSig := signal(at.Add(5*time.Second), "ⱥ-service", "")
	utf8StripSig.HostName = "ⱥ-service"
	utf8StripSig.RawSummary = "Ⱥ-service: disk usage exceeded 95%"
	if got := symptomFamily(utf8StripSig); got != "disk" {
		t.Fatalf("utf8 host prefix was not stripped: family=%q want disk", got)
	}
	// 2. Proves mismatched byte lengths (HostName "ⱥⱥⱥ" is 9 bytes vs RawSummary "ȺȺȺ:" 7 bytes;
	//    and HostName "KKK" is 9 bytes vs RawSummary "kkk:" 4 bytes) where the legacy
	//    summary[len(prefix):] would panic with slice-bounds-out-of-range.
	for _, tc := range []struct {
		host    string
		summary string
	}{
		{host: "ⱥⱥⱥ", summary: "ȺȺȺ:"},
		{host: "KKK", summary: "kkk:"},
	} {
		sig := signal(at.Add(6*time.Second), tc.host, "")
		sig.HostName = tc.host
		sig.RawSummary = tc.summary
		if got := stripHostPrefixLower(sig.RawSummary, sig.HostName); got != "" {
			t.Fatalf("stripHostPrefixLower(%q, %q) = %q, want empty", sig.RawSummary, sig.HostName, got)
		}
		if got := symptomFamily(sig); got != "unknown" {
			t.Fatalf("utf8 empty-after-strip (%q) family = %q, want unknown", tc.summary, got)
		}
	}
}

func TestReasonSignalNeverPages(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	s := signal(time.Unix(400, 0), "node-1", "reason_context")
	s.Labels["signal_role"] = "reason"
	got := c.Decide(s)
	if !got.ShouldCreateOrAttach || got.ShouldPage || got.SuppressedReason != "reason_signal" {
		t.Fatalf("reason should attach without page: %+v", got)
	}
}

func TestComputeSeverityMuEqualWeight(t *testing.T) {
	if got := ComputeSeverityMu(0, 0, 0); got != 0 {
		t.Fatalf("zero severity = %v, want 0", got)
	}
	if got := ComputeSeverityMu(3, 6, 0); got != 3 {
		t.Fatalf("equal-weight severity = %v, want 3", got)
	}
	if got := ComputeSeverityMu(0, 1, 2); got != 1 {
		t.Fatalf("equal-weight severity = %v, want 1", got)
	}
}

func TestDecideIsThreadSafe(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Unix(500, 0)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Decide(signal(at, "node-1", "service_down"))
		}()
	}
	wg.Wait()
}

func TestWindowsDriftWarningsKeepDistinctDedupKeys(t *testing.T) {
	c := NewCorrelator(domain.DefaultRuntimeDefaults())
	at := time.Unix(900, 0)
	mk := func(symptom string) domain.SignalEnvelope {
		s := signal(at, "win-gpu-node-4090", symptom)
		s.HostName = "win-gpu-node-4090"
		s.Labels["os"] = "windows"
		s.Labels["role"] = "tailscale-win-gpu-nodes"
		return s
	}
	nonPaging := []string{
		"win-service-config-drift",
		"win-service-warn",
		"win-proxy-session-drift",
		"win-update-policy-drift",
		"win-reboot-pending",
		"win-nic-power-drift",
		"win-planned-reboot",
		"win-nic-reset",
		"wsl-memory-high",
	}
	seen := make(map[string]string, len(nonPaging))
	for _, symptom := range nonPaging {
		s := mk(symptom)
		if got := symptomFamily(s); got != symptom {
			t.Fatalf("symptomFamily(%q) = %q, want %q", symptom, got, symptom)
		}
		d := c.Decide(s)
		if prev, dup := seen[d.DedupKey]; dup {
			t.Fatalf("non-paging symptoms %q and %q share DedupKey %q", prev, symptom, d.DedupKey)
		}
		seen[d.DedupKey] = symptom
	}
	svcDrift := c.Decide(mk("win-service-config-drift"))
	svcWarn := c.Decide(mk("win-service-warn"))
	svcFail := c.Decide(mk("win-service-failure"))
	if svcDrift.DedupKey == svcFail.DedupKey || svcWarn.DedupKey == svcFail.DedupKey {
		t.Fatalf("service drift/warn collided with win-service-failure: drift=%q warn=%q fail=%q", svcDrift.DedupKey, svcWarn.DedupKey, svcFail.DedupKey)
	}
	wslMem := c.Decide(mk("wsl-memory-high"))
	wslFail := c.Decide(mk("wsl-failure"))
	if wslMem.DedupKey == wslFail.DedupKey {
		t.Fatalf("wsl-memory-high collided with wsl-failure: %q", wslMem.DedupKey)
	}
}
