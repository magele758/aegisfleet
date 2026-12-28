package domain

import (
	"context"
	"time"
)

// RuntimeDefaults holds canonical operational defaults from docs/SPEC_CONTRACT.md §5.5.
type RuntimeDefaults struct {
	MaxInvestigationSteps      int
	MaxInvestigationDuration   time.Duration
	MaxInvestigationInputToks  int
	MaxInvestigationOutputToks int
	ApprovalTicketTTL          time.Duration
	ApprovalReminderInterval   time.Duration
	VerifyWindowR1             time.Duration
	VerifyWindowR2             time.Duration
	LeaseDuration              time.Duration
	LeaseRenewInterval         time.Duration
	GlobalMaxConcurrentWrites  int
	PerTargetCooldown          time.Duration
	RollbackMinSilence         time.Duration
	BackoffMax                 time.Duration
	HostBreakerWindow          time.Duration
	HostBreakerFailThreshold   int
	HostBreakerOpenDuration    time.Duration
	RunbookConsecutiveFailLock int
	Runbook24hRollbackLock     int
	ThrottleWindow             time.Duration
	ThrottleK                  float64
	ThrottleMinRequests        int
	DeadManConfirmTimeout      time.Duration
	CodingAgentPRTimeout       time.Duration
	PageBudgetWindow           time.Duration
	OutboxMaxAttempts          int
}

// DefaultRuntimeDefaults returns the single canonical set of defaults across all modules.
func DefaultRuntimeDefaults() RuntimeDefaults {
	return RuntimeDefaults{
		MaxInvestigationSteps:      10,
		MaxInvestigationDuration:   10 * time.Minute,
		MaxInvestigationInputToks:  80000,
		MaxInvestigationOutputToks: 4000,
		ApprovalTicketTTL:          1800 * time.Second,
		ApprovalReminderInterval:   900 * time.Second,
		VerifyWindowR1:             180 * time.Second,
		VerifyWindowR2:             300 * time.Second,
		LeaseDuration:              90 * time.Second,
		LeaseRenewInterval:         30 * time.Second,
		GlobalMaxConcurrentWrites:  1,
		PerTargetCooldown:          1800 * time.Second,
		RollbackMinSilence:         600 * time.Second,
		BackoffMax:                 3600 * time.Second,
		HostBreakerWindow:          900 * time.Second,
		HostBreakerFailThreshold:   2,
		HostBreakerOpenDuration:    1800 * time.Second,
		RunbookConsecutiveFailLock: 2,
		Runbook24hRollbackLock:     3,
		ThrottleWindow:             1800 * time.Second,
		ThrottleK:                  2.0,
		ThrottleMinRequests:        5,
		DeadManConfirmTimeout:      60 * time.Second,
		CodingAgentPRTimeout:       1800 * time.Second,
		PageBudgetWindow:           10 * time.Minute,
		OutboxMaxAttempts:          5,
	}
}

// SignalEnvelope is the normalized alert/probe payload produced by internal/ingest.
type SignalEnvelope struct {
	SignalID     string            `json:"signal_id"`
	Source       string            `json:"source"` // beszel | kuma | alertmanager | probe | k8s
	Plane        Plane             `json:"plane"`
	TargetRef    string            `json:"target_ref"`
	HostName     string            `json:"host_name,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Workload     string            `json:"workload,omitempty"`
	SymptomClass string            `json:"symptom_class"`
	Severity     string            `json:"severity"` // page | warn | info
	UserVisible  bool              `json:"user_visible"`
	Firing       bool              `json:"firing"`
	ObservedAt   time.Time         `json:"observed_at"`
	SourceTrust  SourceTrust       `json:"source_trust"`
	Labels       map[string]string `json:"labels,omitempty"`
	Metrics      map[string]any    `json:"metrics,omitempty"`
	RawSummary   string            `json:"raw_summary,omitempty"`
	RawPayload   []byte            `json:"raw_payload,omitempty"`
}

// Incident is the materialized projection of incident_events.
type Incident struct {
	IncidentID        string         `json:"incident_id"`
	State             IncidentState  `json:"state"`
	DedupKey          string         `json:"dedup_key"`
	Plane             Plane          `json:"plane"`
	PrimaryTargetRef  string         `json:"primary_target_ref"`
	AutonomyCeiling   AutonomyLevel  `json:"autonomy_ceiling"`
	Risk              RiskTier       `json:"risk,omitempty"`
	Confidence        float64        `json:"confidence,omitempty"`
	DispatchTarget    DispatchTarget `json:"dispatch_target,omitempty"`
	MuPre             *float64       `json:"mu_pre,omitempty"`
	MuPost            *float64       `json:"mu_post,omitempty"`
	RelatedIncidentID string         `json:"related_incident_id,omitempty"`
	UserVisible       bool           `json:"user_visible"`
	OpenedAt          time.Time      `json:"opened_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
}

// IncidentEvent is an immutable append-only state transition or observation record.
type IncidentEvent struct {
	EventID        int64          `json:"event_id,omitempty"`
	IncidentID     string         `json:"incident_id"`
	Seq            int            `json:"seq"`
	Timestamp      time.Time      `json:"ts"`
	FromState      IncidentState  `json:"from_state,omitempty"`
	ToState        IncidentState  `json:"to_state"`
	Actor          string         `json:"actor"`
	EventType      string         `json:"event_type"`
	DispatchTarget DispatchTarget `json:"dispatch_target,omitempty"`
	ReasonCodes    []ReasonCode   `json:"reason_codes,omitempty"`
	SnapshotRef    string         `json:"snapshot_ref,omitempty"`
	PayloadJSON    string         `json:"payload_json"`
}

// EvidenceFact is a single structured observation with explicit provenance.
type EvidenceFact struct {
	FactID      string      `json:"fact_id"`
	Field       string      `json:"field"`
	Value       any         `json:"value"`
	Unavailable bool        `json:"unavailable,omitempty"`
	SourceTrust SourceTrust `json:"source_trust"`
	Collector   string      `json:"collector"`
	TargetRef   string      `json:"target_ref"`
	ObservedAt  time.Time   `json:"observed_at"`
	SnapshotRef string      `json:"snapshot_ref,omitempty"`
}

// EvidenceBundle is the compact, sanitized input provided to Diagnoser and PEP.
// Raw logs are NEVER concatenated into prompts; they live in Untrusted Evidence Store via SnapshotRefs.
type EvidenceBundle struct {
	IncidentID    string         `json:"incident_id"`
	Plane         Plane          `json:"plane"`
	TargetRef     string         `json:"target_ref"`
	CollectedAt   time.Time      `json:"collected_at"`
	Facts         []EvidenceFact `json:"facts"`
	SnapshotRefs  []string       `json:"snapshot_refs,omitempty"`
	TruncatedKeys []string       `json:"truncated_keys,omitempty"`
}

// Hypothesis represents a competing root-cause hypothesis with explicit evidence status.
type Hypothesis struct {
	ID                 string   `json:"id"`
	Statement          string   `json:"statement"`
	Component          string   `json:"component"`
	Confidence         float64  `json:"confidence"`
	EvidenceIDs        []string `json:"evidence_ids"`
	ObservationQuality string   `json:"observation_quality"` // confirmed | negative_evidence | empty_observation
	Status             string   `json:"status"`              // open | rejected
	CounterCheck       string   `json:"counter_check,omitempty"`
}

// Proposal is the structured output of Hybrid Diagnoser (rule pre-check or bounded Advisor).
type Proposal struct {
	ProposalID        string         `json:"proposal_id"`
	IncidentID        string         `json:"incident_id"`
	Summary           string         `json:"summary"`
	Hypotheses        []Hypothesis   `json:"hypotheses"`
	Inconclusive      bool           `json:"inconclusive"`
	AbstainReason     string         `json:"abstain_reason,omitempty"`
	RecommendedAction ActionKind     `json:"recommended_action,omitempty"`
	RecommendedRisk   RiskTier       `json:"recommended_risk"`
	RecommendedLevel  AutonomyLevel  `json:"recommended_level"`
	DispatchTarget    DispatchTarget `json:"dispatch_target"`
	RunbookID         string         `json:"runbook_id,omitempty"`
	RollbackKind      RollbackKind   `json:"rollback_kind"`
	DryRunSummary     string         `json:"dry_run_summary,omitempty"`
	PostCheckPlan     string         `json:"post_check_plan,omitempty"`
	EvidenceHashes    []string       `json:"evidence_hashes,omitempty"`
	DiagnoserMode     string         `json:"diagnoser_mode"` // deterministic_rule | advisor_loop | abstained
	StepsUsed         int            `json:"steps_used"`
	InputTokensUsed   int            `json:"input_tokens_used"`
	OutputTokensUsed  int            `json:"output_tokens_used"`
	CreatedAt         time.Time      `json:"created_at"`
}

// IncidentCard is the single canonical view rendered across Feishu, Plannotator Inbox, and CLI.
type IncidentCard struct {
	IncidentID     string         `json:"incident_id"`
	State          IncidentState  `json:"state"`
	Plane          Plane          `json:"plane"`
	TargetRef      string         `json:"target_ref"`
	Trigger        string         `json:"trigger"`
	UserVisible    bool           `json:"user_visible"`
	Summary        string         `json:"summary"`
	Hypotheses     []Hypothesis   `json:"hypotheses"`
	EvidenceRefs   []string       `json:"evidence_refs"`
	Autonomy       AutonomyLevel  `json:"autonomy"`
	Risk           RiskTier       `json:"risk"`
	DispatchTarget DispatchTarget `json:"dispatch_target"`
	AbstainReason  string         `json:"abstain_reason,omitempty"`
	DryRunSummary  string                 `json:"dry_run_summary,omitempty"`
	PostCheckPlan  string                 `json:"post_check_plan,omitempty"`
	RunbookID      string                 `json:"runbook_id,omitempty"`
	RunbookVersion string                 `json:"runbook_version,omitempty"`
	Approval       *ApprovalTicketSummary `json:"approval,omitempty"`
	ConsoleURL     string                 `json:"console_url,omitempty"`
	Actions        []string               `json:"actions"`
	UpdatedAt      time.Time              `json:"updated_at"`
}

// PolicyRequest carries all PARC + guardrail context required by Cedar PEP.
type PolicyRequest struct {
	Principal          string          `json:"principal"`
	CedarAction        CedarAction     `json:"cedar_action"`
	ActionKind         ActionKind      `json:"action_kind"`
	TargetRef          string          `json:"target_ref"`
	Plane              Plane           `json:"plane"`
	Autonomy           AutonomyLevel   `json:"autonomy"`
	Risk               RiskTier        `json:"risk"`
	RollbackKind       RollbackKind    `json:"rollback_kind"`
	RollbackBound      bool            `json:"rollback_bound"`
	HasVerifyProbe     bool            `json:"has_verify_probe"`
	Whitelisted        bool            `json:"whitelisted"`
	HoldsLease         bool            `json:"holds_lease"`
	HalfOpenProbeSlot  bool            `json:"half_open_probe_slot"`
	Breaker            BreakerState    `json:"breaker"`
	KillSwitch         KillSwitchState `json:"kill_switch"`
	EvidenceTrust      SourceTrust     `json:"evidence_trust"`
	FaultActiveOnCheck bool            `json:"fault_active_on_check"`
	CooldownActive     bool            `json:"cooldown_active"`
	Confidence         float64         `json:"confidence"`
	Inconclusive       bool            `json:"inconclusive"`
	HumanApproved      bool            `json:"human_approved"`
}

// PolicyDecision is returned by Cedar PEP and recorded in incident events & audit.
type PolicyDecision struct {
	AllowExecute   bool           `json:"allow_execute"`
	DispatchTarget DispatchTarget `json:"dispatch_target"`
	NextState      IncidentState  `json:"next_state"`
	ReasonCodes    []ReasonCode   `json:"reason_codes"`
}

// OutboxEntry is a durable notification delivery job persisted in SQLite.
type OutboxEntry struct {
	OutboxKey     string    `json:"outbox_key"`
	IncidentID    string    `json:"incident_id"`
	Channel       string    `json:"channel"` // feishu | plannotator | cli
	PayloadJSON   string    `json:"payload_json"`
	DeliveryState string    `json:"delivery_state"` // pending | delivered | failed
	Attempts      int       `json:"attempts"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ProbeRequest specifies a read-only R0 observation call to a TargetAdapter.
type ProbeRequest struct {
	Plane     Plane             `json:"plane"`
	TargetRef string            `json:"target_ref"`
	ProbeKind string            `json:"probe_kind"` // e.g. disk, systemd, launchd, docker, tunnel, gpu, tailscale, win_service|win_proxy|win_update|win_nic|win_eventlog|wsl, k8s_pod, k8s_node
	Risk      RiskTier          `json:"risk"`       // MUST be RiskR0; adapters reject non-R0!
	Params    map[string]string `json:"params,omitempty"`
}

// ProbeResult is returned by TargetAdapter.Probe.
type ProbeResult struct {
	Facts       []EvidenceFact `json:"facts"`
	RawSnapshot []byte         `json:"raw_snapshot,omitempty"`
	Truncated   bool           `json:"truncated,omitempty"`
	ObservedAt  time.Time      `json:"observed_at"`
}

// ResourceNode represents an item in the lightweight SQLite resource graph.
type ResourceNode struct {
	Ref       string            `json:"ref"`
	Plane     Plane             `json:"plane"`
	Kind      string            `json:"kind"`
	Labels    map[string]string `json:"labels,omitempty"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ResourceEdge links two ResourceNodes (e.g. host -> container, node -> pod).
type ResourceEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

// ResourceGraph is returned by TargetAdapter.Discover.
type ResourceGraph struct {
	Nodes []ResourceNode `json:"nodes"`
	Edges []ResourceEdge `json:"edges"`
}

// TargetAdapter is the unified Phase 0 read-only interface for both Tailscale hosts and K8s clusters.
type TargetAdapter interface {
	Plane() Plane
	Discover(ctx context.Context) (ResourceGraph, error)
	Probe(ctx context.Context, req ProbeRequest) (ProbeResult, error)
}

// VerifyResult is returned by the independent Verifier (never produced by LLM).
type VerifyResult struct {
	Passed       bool         `json:"passed"`
	AlertCleared bool         `json:"alert_cleared"`
	ProbeHealthy bool         `json:"probe_healthy"`
	NoRegression bool         `json:"no_regression"`
	MuPre        float64      `json:"mu_pre"`
	MuPost       float64      `json:"mu_post"`
	MissingData  bool         `json:"missing_data"`
	ReasonCodes  []ReasonCode `json:"reason_codes,omitempty"`
	CheckedAt    time.Time    `json:"checked_at"`
}

// Dispatcher delivers IncidentCards to a human channel (Feishu, Plannotator Inbox, etc.).
type Dispatcher interface {
	Channel() string
	Send(ctx context.Context, card IncidentCard) error
}
