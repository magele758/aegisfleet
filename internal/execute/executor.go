// Package execute implements the TNR (Transactional Non-Regression) host remediation engine.
package execute

import (
	"context"
	"errors"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/policy"
	"github.com/magele758/aegisfleet/internal/runbook"
)

var (
	// ErrAmbiguous indicates lease renewal failed or execution stopped with uncertain target state.
	ErrAmbiguous = errors.New("execute: ambiguous step outcome")
	// ErrPolicyDenied indicates Cedar PEP or guardrail checks blocked execution.
	ErrPolicyDenied = errors.New("execute: denied by policy")
	// ErrResampleFailed indicates the in-lease R0 health resample failed closed.
	ErrResampleFailed = errors.New("execute: in-lease resample failed")
)

// Config configures the TNR engine. Zero durations fall back to domain.DefaultRuntimeDefaults().
type Config struct {
	HubID              string
	LeaseDuration      time.Duration
	LeaseRenewInterval time.Duration
	VerifyWindowR1     time.Duration
	VerifyWindowR2     time.Duration
	VerifyPollInterval time.Duration // defaults to 5s when <= 0
	Now                func() time.Time
	Sleep              func(context.Context, time.Duration) error
}

// Request represents one authorized remediation execution attempt (L2 approved or L3 allowlisted).
type Request struct {
	Incident       domain.Incident
	Runbook        runbook.Policy
	Action         domain.ActionRequest
	Autonomy       domain.AutonomyLevel
	HumanApproved  bool
	Whitelisted    bool
	EvidenceTrust  domain.SourceTrust
	TicketID       string
	Actor          string
	DryRunDigest   string
	ProbeRequest   domain.ProbeRequest
	HalfOpenProbe  bool
	PrepareFacts   func(facts []domain.EvidenceFact) []domain.EvidenceFact
	SymptomCleared func(facts []domain.EvidenceFact) bool
	ProbeHealthy   func(facts []domain.EvidenceFact) bool
	ComputeMu      func(facts []domain.EvidenceFact) (float64, bool)
}

// Outcome summarizes the durable terminal result of one TNR execution attempt.
type Outcome struct {
	Incident     domain.Incident
	FinalState   domain.IncidentState
	NoOp         bool
	RolledBack   bool
	Ambiguous    bool
	StepKey      string
	Receipt      *domain.StepReceipt
	Rollback     *domain.StepReceipt
	Verification *domain.VerifyResult
	Decision     domain.PolicyDecision
}

// Dependencies supplies the store, PEP, read-only adapter, and typed mutator.
type Dependencies struct {
	Store   *fsm.Store
	Policy  *policy.Engine
	Adapter domain.TargetAdapter
	Mutator domain.TargetMutator
}
