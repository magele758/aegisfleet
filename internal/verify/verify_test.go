package verify_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/verify"
)

func TestEvaluateTriad(t *testing.T) {
	for _, test := range []struct {
		name         string
		alertCleared bool
		probeHealthy bool
		muPre        float64
		muPost       float64
		missingData  bool
		wantPass     bool
		wantNoReg    bool
		wantMissing  bool
	}{
		{"improved", true, true, 2, 1, false, true, true, false},
		{"equal", true, true, 2, 2, false, true, true, false},
		{"regressed", true, true, 2, 3, false, false, false, false},
		{"firing alert", false, true, 2, 1, false, false, true, false},
		{"unhealthy probe", true, false, 2, 1, false, false, true, false},
		{"missing data", true, true, 2, 1, true, false, false, true},
		{"missing data takes priority", false, false, 2, 3, true, false, false, true},
		{"missing baseline", true, true, math.NaN(), 1, false, false, false, true},
		{"infinite severity", true, true, 2, math.Inf(-1), false, false, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := verify.EvaluateTriad(test.alertCleared, test.probeHealthy, test.muPre, test.muPost, test.missingData)
			if got.Passed != test.wantPass || got.NoRegression != test.wantNoReg || got.MissingData != test.wantMissing {
				t.Fatalf("EvaluateTriad() = %+v", got)
			}
			if got.AlertCleared != test.alertCleared || got.ProbeHealthy != test.probeHealthy {
				t.Fatalf("EvaluateTriad() changed oracle observations: %+v", got)
			}
			if !math.IsNaN(test.muPre) && got.MuPre != test.muPre {
				t.Errorf("baseline = %v, want %v", got.MuPre, test.muPre)
			}
			if !math.IsInf(test.muPost, 0) && got.MuPost != test.muPost {
				t.Errorf("post-check severity = %v, want %v", got.MuPost, test.muPost)
			}
			if _, err := json.Marshal(got); err != nil {
				t.Errorf("cannot encode result: %v", err)
			}
			checkOutcome(t, got)
		})
	}
}

func TestVerifyFastDismiss(t *testing.T) {
	fact := func(field string, value any) domain.EvidenceFact {
		return domain.EvidenceFact{Field: field, Value: value, SourceTrust: domain.TrustAuthenticatedProbe}
	}
	healthy := fact("healthy", true)
	unavailable := fact("healthy", true)
	unavailable.Unavailable = true
	untrusted := fact("healthy", true)
	untrusted.SourceTrust = domain.TrustUntrustedText
	wrongTarget := fact("healthy", true)
	wrongTarget.TargetRef = "another-host"

	inc := domain.Incident{State: domain.StateVerifying, Plane: domain.PlaneHost, PrimaryTargetRef: "hub"}
	request := domain.ProbeRequest{ProbeKind: "blackbox", Params: map[string]string{"monitor": "aegisfleet"}}
	wantRequest := domain.ProbeRequest{
		Plane: inc.Plane, TargetRef: inc.PrimaryTargetRef, Risk: domain.RiskR0,
		ProbeKind: request.ProbeKind, Params: request.Params,
	}
	for _, test := range []struct {
		name        string
		facts       []domain.EvidenceFact
		err         error
		truncated   bool
		wantPass    bool
		wantMissing bool
	}{
		{name: "healthy", facts: []domain.EvidenceFact{healthy}, wantPass: true},
		{name: "probe healthy", facts: []domain.EvidenceFact{fact("probe_healthy", true)}, wantPass: true},
		{name: "external health check OK", facts: []domain.EvidenceFact{fact("probe.healthz", "ok")}, wantPass: true},
		{name: "fault cleared", facts: []domain.EvidenceFact{fact("fault_active", false)}, wantPass: true},
		{name: "unhealthy", facts: []domain.EvidenceFact{fact("healthy", false)}},
		{name: "fault remains active", facts: []domain.EvidenceFact{fact("fault_active", true)}},
		{name: "external health check failed", facts: []domain.EvidenceFact{fact("probe.healthz", "error")}},
		{name: "disagreeing health facts", facts: []domain.EvidenceFact{fact("fault_active", true), healthy}},
		{name: "no facts", wantMissing: true},
		{name: "unknown health field", facts: []domain.EvidenceFact{fact("unrelated", true)}, wantMissing: true},
		{name: "malformed health fact", facts: []domain.EvidenceFact{fact("healthy", "true")}, wantMissing: true},
		{name: "malformed second health fact", facts: []domain.EvidenceFact{healthy, fact("probe_healthy", 1)}, wantMissing: true},
		{name: "missing additional data", facts: []domain.EvidenceFact{healthy, fact("other", nil)}, wantMissing: true},
		{name: "unavailable fact", facts: []domain.EvidenceFact{unavailable}, wantMissing: true},
		{name: "unavailable additional fact", facts: []domain.EvidenceFact{healthy, unavailable}, wantMissing: true},
		{name: "untrusted health fact", facts: []domain.EvidenceFact{untrusted}, wantMissing: true},
		{name: "wrong target", facts: []domain.EvidenceFact{wrongTarget}, wantMissing: true},
		{name: "truncated", facts: []domain.EvidenceFact{healthy}, truncated: true, wantMissing: true},
		{name: "probe failed", facts: []domain.EvidenceFact{healthy}, err: errors.New("connection unavailable"), wantMissing: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			adapter := probeAdapter(func(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
				calls++
				if ctx != t.Context() || !reflect.DeepEqual(req, wantRequest) {
					t.Errorf("Probe() received unexpected context or request: %+v", req)
				}
				return domain.ProbeResult{Facts: test.facts, Truncated: test.truncated, RawSnapshot: []byte("healthy")}, test.err
			})
			got := verify.VerifyFastDismiss(t.Context(), inc, adapter, request)
			if got.Passed != test.wantPass || got.ProbeHealthy != test.wantPass || got.MissingData != test.wantMissing {
				t.Fatalf("VerifyFastDismiss() = %+v", got)
			}
			if got.AlertCleared || got.NoRegression {
				t.Errorf("fast probe asserted unobserved triad results: %+v", got)
			}
			if calls != 1 {
				t.Errorf("Probe() called %d times, want 1", calls)
			}
			checkOutcome(t, got)
		})
	}
}

func TestVerifyFastDismissRejectsInvalidRequest(t *testing.T) {
	for _, test := range []struct {
		name       string
		state      domain.IncidentState
		plane      domain.Plane
		request    domain.ProbeRequest
		cancelled  bool
		nilAdapter bool
	}{
		{name: "proposed", state: domain.StateProposed},
		{name: "awaiting approval", state: domain.StateAwaitingApproval},
		{name: "higher risk", state: domain.StateVerifying, request: domain.ProbeRequest{Risk: domain.RiskR1}},
		{name: "mismatched plane", state: domain.StateVerifying, request: domain.ProbeRequest{Plane: domain.PlaneK8s}},
		{name: "adapter for another plane", state: domain.StateVerifying, plane: domain.PlaneK8s},
		{name: "mismatched target", state: domain.StateVerifying, request: domain.ProbeRequest{TargetRef: "other"}},
		{name: "cancelled", state: domain.StateVerifying, cancelled: true},
		{name: "adapter unavailable", state: domain.StateVerifying, nilAdapter: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var adapter domain.TargetAdapter = probeAdapter(func(context.Context, domain.ProbeRequest) (domain.ProbeResult, error) {
				t.Fatal("Probe() called despite invalid request")
				return domain.ProbeResult{}, nil
			})
			if test.nilAdapter {
				adapter = nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if test.cancelled {
				cancel()
			}
			inc := domain.Incident{State: test.state, Plane: domain.PlaneHost, PrimaryTargetRef: "hub"}
			if test.plane != "" {
				inc.Plane = test.plane
			}
			got := verify.Verifier{}.VerifyFastDismiss(ctx, inc, adapter, test.request)
			if got.Passed || got.MissingData != (test.cancelled || test.nilAdapter) {
				t.Errorf("VerifyFastDismiss() = %+v", got)
			}
			checkOutcome(t, got)
		})
	}
}

func TestVerifyFastDismissDoesNotPassAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	adapter := probeAdapter(func(context.Context, domain.ProbeRequest) (domain.ProbeResult, error) {
		cancel()
		return domain.ProbeResult{Facts: []domain.EvidenceFact{
			{Field: "healthy", Value: true, SourceTrust: domain.TrustAuthenticatedProbe},
		}}, nil
	})
	inc := domain.Incident{State: domain.StateVerifying}
	got := verify.VerifyFastDismiss(ctx, inc, adapter, domain.ProbeRequest{})
	if got.Passed || !got.MissingData {
		t.Fatalf("VerifyFastDismiss() = %+v", got)
	}
	checkOutcome(t, got)
}

type probeAdapter func(context.Context, domain.ProbeRequest) (domain.ProbeResult, error)

func (probeAdapter) Plane() domain.Plane { return domain.PlaneHost }

func (probeAdapter) Discover(context.Context) (domain.ResourceGraph, error) {
	panic("fast dismiss should only call Probe")
}

func (adapter probeAdapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	return adapter(ctx, req)
}

func checkOutcome(t *testing.T, result domain.VerifyResult) {
	t.Helper()
	if result.CheckedAt.IsZero() {
		t.Error("CheckedAt was not recorded")
	}
	if result.CheckedAt.Location() != time.UTC {
		t.Errorf("CheckedAt = %s, want UTC", result.CheckedAt)
	}
	var want []domain.ReasonCode
	switch {
	case result.MissingData:
		want = []domain.ReasonCode{domain.ReasonMissingVerifyProbe}
	case !result.Passed:
		want = []domain.ReasonCode{domain.ReasonInconclusive}
	}
	if !reflect.DeepEqual(result.ReasonCodes, want) {
		t.Errorf("ReasonCodes = %v, want %v", result.ReasonCodes, want)
	}
}
