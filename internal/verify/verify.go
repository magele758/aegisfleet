// Package verify evaluates authenticated observations for incident recovery.
package verify

import (
	"context"
	"math"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// Verifier evaluates read-only observations independently of the diagnoser.
// Its zero value is ready to use.
type Verifier struct{}

// VerifyFastDismiss performs a read-only recovery check for an incident in VERIFYING.
func VerifyFastDismiss(ctx context.Context, inc domain.Incident, adapter domain.TargetAdapter, probe domain.ProbeRequest) domain.VerifyResult {
	return Verifier{}.VerifyFastDismiss(ctx, inc, adapter, probe)
}

// VerifyFastDismiss checks probe health for an incident in VERIFYING. Omitted
// request plane and target default to the incident's values. Omitted risk defaults to R0.
// Health facts use boolean healthy, probe_healthy or fault_active (inverted), or
// the probe.healthz string status ("ok" for healthy).
func (Verifier) VerifyFastDismiss(ctx context.Context, inc domain.Incident, adapter domain.TargetAdapter, probe domain.ProbeRequest) domain.VerifyResult {
	if probe.Plane == "" {
		probe.Plane = inc.Plane
	}
	if probe.TargetRef == "" {
		probe.TargetRef = inc.PrimaryTargetRef
	}
	if probe.Risk == "" {
		probe.Risk = domain.RiskR0
	}
	if inc.State != domain.StateVerifying || probe.Risk != domain.RiskR0 ||
		(inc.Plane != "" && probe.Plane != inc.Plane) ||
		(inc.PrimaryTargetRef != "" && probe.TargetRef != inc.PrimaryTargetRef) {
		return newResult(false, false)
	}
	if adapter == nil || ctx.Err() != nil {
		return newResult(false, true)
	}
	if adapterPlane := adapter.Plane(); adapterPlane != "" && probe.Plane != "" && adapterPlane != probe.Plane {
		return newResult(false, false)
	}

	observations, err := adapter.Probe(ctx, probe)
	if err != nil || ctx.Err() != nil || observations.Truncated {
		return newResult(false, true)
	}

	hasHealthFact := false
	allHealthy := true
	for _, fact := range observations.Facts {
		if fact.Unavailable || fact.Value == nil {
			return newResult(false, true)
		}
		if fact.SourceTrust != domain.TrustAuthenticatedProbe {
			continue
		}

		var healthy, valid bool
		switch fact.Field {
		case "healthy", "probe_healthy":
			healthy, valid = fact.Value.(bool)
		case "fault_active":
			var active bool
			active, valid = fact.Value.(bool)
			healthy = !active
		case "probe.healthz":
			var status string
			status, valid = fact.Value.(string)
			valid = valid && status != ""
			healthy = status == "ok"
		default:
			continue
		}

		if !valid || (fact.TargetRef != "" && probe.TargetRef != "" && fact.TargetRef != probe.TargetRef) {
			return newResult(false, true)
		}
		hasHealthFact = true
		allHealthy = allHealthy && healthy
	}

	result := newResult(hasHealthFact && allHealthy, !hasHealthFact)
	result.ProbeHealthy = result.Passed
	return result
}

// EvaluateTriad checks alert clearance, probe health and severity non-regression.
func EvaluateTriad(alertCleared, probeHealthy bool, muPre, muPost float64, missingData bool) domain.VerifyResult {
	return Verifier{}.EvaluateTriad(alertCleared, probeHealthy, muPre, muPost, missingData)
}

// EvaluateTriad evaluates the three oracles and treats non-finite severity as missing.
func (Verifier) EvaluateTriad(alertCleared, probeHealthy bool, muPre, muPost float64, missingData bool) domain.VerifyResult {
	if math.IsNaN(muPre) || math.IsInf(muPre, 0) {
		missingData = true
		muPre = 0
	}
	if math.IsNaN(muPost) || math.IsInf(muPost, 0) {
		missingData = true
		muPost = 0
	}

	noRegression := !missingData && muPost <= muPre
	result := newResult(alertCleared && probeHealthy && noRegression, missingData)
	result.AlertCleared = alertCleared
	result.ProbeHealthy = probeHealthy
	result.NoRegression = noRegression
	result.MuPre = muPre
	result.MuPost = muPost
	return result
}

func newResult(passed, missingData bool) domain.VerifyResult {
	result := domain.VerifyResult{Passed: passed, MissingData: missingData, CheckedAt: time.Now().UTC()}
	switch {
	case missingData:
		result.ReasonCodes = []domain.ReasonCode{domain.ReasonMissingVerifyProbe}
	case !passed:
		result.ReasonCodes = []domain.ReasonCode{domain.ReasonInconclusive}
	}
	return result
}
