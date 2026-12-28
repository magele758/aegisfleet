package domain

import (
	"context"
	"time"
)

// RemediationCfg controls Phase 1 host-plane typed remediation.
// Enabled defaults to false (strict L1 read-only safety posture).
type RemediationCfg struct {
	Enabled     bool                     `yaml:"enabled" json:"enabled"`
	RunbooksDir string                   `yaml:"runbooks_dir,omitempty" json:"runbooks_dir,omitempty"`
	Allowlists  []TargetRunbookAllowlist `yaml:"allowlists,omitempty" json:"allowlists,omitempty"`
}

// TargetRunbookAllowlist grants explicit per-(target_ref, runbook_id@version) autonomy ceiling.
// L3 is never granted globally; each target and pinned runbook version must be opted in individually.
type TargetRunbookAllowlist struct {
	TargetRef      string        `yaml:"target_ref" json:"target_ref"`
	RunbookID      string        `yaml:"runbook_id" json:"runbook_id"`
	RunbookVersion string        `yaml:"runbook_version" json:"runbook_version"`
	MaxAutonomy    AutonomyLevel `yaml:"max_autonomy" json:"max_autonomy"` // L1 | L2 | L3
}

// ApprovalTicket binds a human L2 plan approval to a single immutable proposal,
// pinned runbook version, runbook YAML digest, dry-run digest, action kind, target, and canonical args.
type ApprovalTicket struct {
	TicketID       string     `json:"ticket_id"`
	IncidentID     string     `json:"incident_id"`
	ProposalID     string     `json:"proposal_id"`
	RunbookID      string     `json:"runbook_id"`
	RunbookVersion string     `json:"runbook_version"`
	RunbookDigest  string     `json:"runbook_digest,omitempty"`
	DryRunDigest   string     `json:"dry_run_digest"`
	ActionKind     ActionKind `json:"action_kind"`
	TargetRef      string     `json:"target_ref"`
	ParamsJSON     string     `json:"params_json"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RemindedAt     *time.Time `json:"reminded_at,omitempty"`
	Decision       string     `json:"decision,omitempty"` // "" | approved | rejected | expired | superseded
	DecidedBy      string     `json:"decided_by,omitempty"`
	DecisionReason string     `json:"decision_reason,omitempty"`
	DecidedAt      *time.Time `json:"decided_at,omitempty"`
}

// ApprovalTicketSummary is the sanitized approval snapshot embedded in IncidentCard.
type ApprovalTicketSummary struct {
	TicketID       string     `json:"ticket_id"`
	ProposalID     string     `json:"proposal_id"`
	RunbookID      string     `json:"runbook_id"`
	RunbookVersion string     `json:"runbook_version"`
	RunbookDigest  string     `json:"runbook_digest,omitempty"`
	DryRunDigest   string     `json:"dry_run_digest"`
	ActionKind     ActionKind `json:"action_kind"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RemindedAt     *time.Time `json:"reminded_at,omitempty"`
	Decision       string     `json:"decision,omitempty"`
}

// Summary returns the card-safe projection of an approval ticket.
func (t ApprovalTicket) Summary() ApprovalTicketSummary {
	return ApprovalTicketSummary{
		TicketID:       t.TicketID,
		ProposalID:     t.ProposalID,
		RunbookID:      t.RunbookID,
		RunbookVersion: t.RunbookVersion,
		RunbookDigest:  t.RunbookDigest,
		DryRunDigest:   t.DryRunDigest,
		ActionKind:     t.ActionKind,
		ExpiresAt:      t.ExpiresAt,
		RemindedAt:     t.RemindedAt,
		Decision:       t.Decision,
	}
}

// StepLedgerRecord tracks one idempotent remediation or rollback execution step.
type StepLedgerRecord struct {
	StepKey      string    `json:"step_key"`
	IncidentID   string    `json:"incident_id"`
	RunbookID    string    `json:"runbook_id"`
	StepID       string    `json:"step_id"`
	TargetRef    string    `json:"target_ref"`
	LedgerState  string    `json:"ledger_state"` // running | succeeded | failed | ambiguous | skipped
	FencingToken int64     `json:"fencing_token"`
	RequestHash  string    `json:"request_hash"`
	ReceiptJSON  string    `json:"receipt_json,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// RunbookRecord persists loaded runbook metadata and operator enable/disable flags.
type RunbookRecord struct {
	RunbookID      string    `json:"runbook_id"`
	RunbookVersion string    `json:"runbook_version"`
	Digest         string    `json:"digest"`
	DocJSON        string    `json:"doc_json"`
	Enabled        bool      `json:"enabled"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// GuardrailSnapshot persists policy.Engine runtime safety state across Hub restarts.
// Keys live in the SQLite guardrail_state table under (scope, key).
type GuardrailSnapshot struct {
	FleetKill      KillSwitchState            `json:"fleet_kill"`
	PlaneKills     map[string]KillSwitchState `json:"plane_kills,omitempty"`
	TargetKills    map[string]KillSwitchState `json:"target_kills,omitempty"`
	Breakers       map[string]BreakerSnapshot `json:"breakers,omitempty"`
	Cooldowns      map[string]CooldownRecord  `json:"cooldowns,omitempty"`
	RunbookLocks   map[string]RunbookLockRec  `json:"runbook_locks,omitempty"`
	TargetRunbooks map[string]string          `json:"target_runbooks,omitempty"`
	Throttle       *ThrottleSnapshot          `json:"throttle,omitempty"`
	UpdatedAt      time.Time                  `json:"updated_at"`
}

// ThrottleSnapshot persists adaptive throttle sliding-window timestamps across Hub restarts.
type ThrottleSnapshot struct {
	Attempts []time.Time `json:"attempts,omitempty"`
	Accepts  []time.Time `json:"accepts,omitempty"`
}

// BreakerSnapshot is the persistent form of a per-target circuit breaker.
type BreakerSnapshot struct {
	State     BreakerState `json:"state"`
	Failures  []time.Time  `json:"failures,omitempty"`
	OpenUntil time.Time    `json:"open_until,omitempty"`
}

// CooldownRecord is the persistent form of a per-target cooldown and backoff state.
type CooldownRecord struct {
	Until         time.Time `json:"until"`
	RollbackCount int       `json:"rollback_count"`
}

// RunbookLockRec is the persistent form of a single-runbook L3 lock.
type RunbookLockRec struct {
	Consecutive int         `json:"consecutive"`
	Rollbacks   []time.Time `json:"rollbacks,omitempty"`
	Locked      bool        `json:"locked"`
}

// GuardrailStore abstracts durable persistence of policy.Engine safety state.
type GuardrailStore interface {
	LoadGuardrailState(ctx context.Context) (GuardrailSnapshot, error)
	SaveGuardrailState(ctx context.Context, snap GuardrailSnapshot) error
}

// ActionRequest represents one strongly typed closed-catalog forward or rollback call.
// Arbitrary shell commands are impossible by construction.
type ActionRequest struct {
	StepKey        string            `json:"step_key"`
	IncidentID     string            `json:"incident_id"`
	RunbookID      string            `json:"runbook_id"`
	RunbookVersion string            `json:"runbook_version"`
	Plane          Plane             `json:"plane"`
	TargetRef      string            `json:"target_ref"`
	ActionKind     ActionKind        `json:"action_kind,omitempty"`
	RollbackKind   RollbackKind      `json:"rollback_kind,omitempty"`
	Risk           RiskTier          `json:"risk"`
	HubID          string            `json:"hub_id"`
	FencingToken   int64             `json:"fencing_token"`
	LeaseExpiresAt time.Time         `json:"lease_expires_at"`
	Idempotent     bool              `json:"idempotent"`
	Params         map[string]string `json:"params,omitempty"`
	AllowPrefixes  []string          `json:"allow_prefixes,omitempty"`
	DenyPrefixes   []string          `json:"deny_prefixes,omitempty"`
	MaxBytes       int64             `json:"max_bytes,omitempty"`
	MinAgeHours    int               `json:"min_age_hours,omitempty"`
	RequireLabel   string            `json:"require_label,omitempty"`
	Snapshot       *StateSnapshot    `json:"snapshot,omitempty"`
}

// DryRunResult captures the side-effect-free preview and canonical digest bound by L2 tickets.
type DryRunResult struct {
	ActionKind ActionKind        `json:"action_kind"`
	TargetRef  string            `json:"target_ref"`
	Summary    string            `json:"summary"`
	Digest     string            `json:"digest"` // sha256:<hex>
	Details    map[string]string `json:"details,omitempty"`
	WouldWrite bool              `json:"would_write"`
	CheckedAt  time.Time         `json:"checked_at"`
}

// StateSnapshot records pre-mutation target state and severity mu(s_pre).
type StateSnapshot struct {
	TargetRef  string            `json:"target_ref"`
	MuPre      float64           `json:"mu_pre"`
	Fields     map[string]string `json:"fields,omitempty"`
	CapturedAt time.Time         `json:"captured_at"`
}

// StepReceipt records the durable outcome of Execute, Rollback, or Reconcile.
type StepReceipt struct {
	StepKey     string            `json:"step_key"`
	Succeeded   bool              `json:"succeeded"`
	NoOp        bool              `json:"no_op,omitempty"`
	Rejected    bool              `json:"rejected,omitempty"`
	Ambiguous   bool              `json:"ambiguous,omitempty"`
	Summary     string            `json:"summary"`
	Details     map[string]string `json:"details,omitempty"`
	CompletedAt time.Time         `json:"completed_at"`
}

// TargetMutator is the write-side interface strictly separated from read-only TargetAdapter.
// SRE_AGENT_LOOP never receives a TargetMutator.
type TargetMutator interface {
	Plane() Plane
	DryRun(ctx context.Context, req ActionRequest) (DryRunResult, error)
	Snapshot(ctx context.Context, req ActionRequest) (StateSnapshot, error)
	Execute(ctx context.Context, req ActionRequest) (StepReceipt, error)
	Rollback(ctx context.Context, req ActionRequest) (StepReceipt, error)
	Reconcile(ctx context.Context, req ActionRequest) (StepReceipt, error)
}
