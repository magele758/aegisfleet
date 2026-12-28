// Package runbook loads, validates, digests, and matches versioned RunbookPolicy YAML files.
package runbook

import (
	"errors"

	"github.com/magele758/aegisfleet/internal/domain"
)

var (
	// ErrNotFound indicates a requested runbook or version is not registered.
	ErrNotFound = errors.New("runbook: not found")
	// ErrValidation indicates a RunbookPolicy failed fail-closed schema or safety validation.
	ErrValidation = errors.New("runbook: validation failed")
)

// Policy mirrors the canonical aegisfleet.io/v1 RunbookPolicy YAML document.
type Policy struct {
	APIVersion string     `yaml:"apiVersion" json:"apiVersion"`
	Kind       string     `yaml:"kind" json:"kind"`
	Metadata   Metadata   `yaml:"metadata" json:"metadata"`
	Spec       PolicySpec `yaml:"spec" json:"spec"`
	Digest     string     `yaml:"-" json:"digest"` // sha256:<hex> computed from canonical YAML bytes
}

// Metadata identifies a versioned RunbookPolicy bound to one control plane.
type Metadata struct {
	Name    string       `yaml:"name" json:"name"`
	Version string       `yaml:"version" json:"version"`
	Plane   domain.Plane `yaml:"plane" json:"plane"`
}

// PolicySpec declares autonomy ceiling, risk, predicates, gates, actions, post-checks, and rollback.
type PolicySpec struct {
	AutonomyCeiling domain.AutonomyLevel  `yaml:"autonomyCeiling" json:"autonomyCeiling"`
	Risk            domain.RiskTier       `yaml:"risk" json:"risk"`
	DispatchTarget  domain.DispatchTarget `yaml:"dispatchTarget" json:"dispatchTarget"`
	When            PredicateGroup        `yaml:"when" json:"when"`
	Gates           Gates                 `yaml:"gates" json:"gates"`
	Actions         []ActionSpec          `yaml:"actions" json:"actions"`
	PostCheck       PostCheckSpec         `yaml:"postCheck" json:"postCheck"`
	Rollback        RollbackSpec          `yaml:"rollback" json:"rollback"`
	DenyActions     []string              `yaml:"denyActions,omitempty" json:"denyActions,omitempty"`
}

// PredicateGroup holds an all-conjunction of deterministic authenticated_probe predicates.
type PredicateGroup struct {
	All []Predicate `yaml:"all" json:"all"`
}

// Predicate tests one structured fact field using closed operators.
type Predicate struct {
	Field       string             `yaml:"field" json:"field"`
	Op          string             `yaml:"op" json:"op"` // eq | ne | gt | gte | lt | lte | in | not-in | exists
	Value       any                `yaml:"value,omitempty" json:"value,omitempty"`
	SourceTrust domain.SourceTrust `yaml:"source_trust" json:"source_trust"`
}

// Gates specifies bounded execution parameters that cannot relax SPEC_CONTRACT defaults.
type Gates struct {
	LeaseDurationSeconds      int   `yaml:"leaseDurationSeconds,omitempty" json:"leaseDurationSeconds,omitempty"`
	RenewEverySeconds         int   `yaml:"renewEverySeconds,omitempty" json:"renewEverySeconds,omitempty"`
	MinSilenceSeconds         int   `yaml:"minSilenceSeconds,omitempty" json:"minSilenceSeconds,omitempty"`
	VerifyStableWindowSeconds int   `yaml:"verifyStableWindowSeconds,omitempty" json:"verifyStableWindowSeconds,omitempty"`
	ApprovalTimeoutSeconds    int   `yaml:"approvalTimeoutSeconds,omitempty" json:"approvalTimeoutSeconds,omitempty"`
	ApprovalReminderSeconds   int   `yaml:"approvalReminderSeconds,omitempty" json:"approvalReminderSeconds,omitempty"`
	MaxDeleteBytes            int64 `yaml:"maxDeleteBytes,omitempty" json:"maxDeleteBytes,omitempty"`
}

// ActionSpec defines one strongly typed closed-catalog forward action.
type ActionSpec struct {
	Kind          domain.ActionKind `yaml:"kind" json:"kind"`
	WhenKind      string            `yaml:"whenKind,omitempty" json:"whenKind,omitempty"`
	AllowNames    []string          `yaml:"allowNames,omitempty" json:"allowNames,omitempty"`
	DenyNames     []string          `yaml:"denyNames,omitempty" json:"denyNames,omitempty"`
	AllowPrefixes []string          `yaml:"allowPrefixes,omitempty" json:"allowPrefixes,omitempty"`
	DenyPrefixes  []string          `yaml:"denyPrefixes,omitempty" json:"denyPrefixes,omitempty"`
	MinAgeHours   int               `yaml:"minAgeHours,omitempty" json:"minAgeHours,omitempty"`
	MaxBytes      int64             `yaml:"maxBytes,omitempty" json:"maxBytes,omitempty"`
	RequireLabel  string            `yaml:"requireLabel,omitempty" json:"requireLabel,omitempty"`
	SkipOpenFiles bool              `yaml:"skipOpenFiles,omitempty" json:"skipOpenFiles,omitempty"`
	FollowSymlink bool              `yaml:"followSymlinks,omitempty" json:"followSymlinks,omitempty"`
}

// PostCheckSpec declares deterministic recovery verification requirements.
type PostCheckSpec struct {
	All           []Predicate `yaml:"all,omitempty" json:"all,omitempty"`
	WindowSeconds int         `yaml:"windowSeconds,omitempty" json:"windowSeconds,omitempty"`
}

// RollbackSpec declares the bound deterministic compensating operator.
type RollbackSpec struct {
	Kind           domain.RollbackKind `yaml:"kind" json:"kind"`
	Reason         string              `yaml:"reason,omitempty" json:"reason,omitempty"`
	OnFailureState string              `yaml:"onFailureState,omitempty" json:"onFailureState,omitempty"`
}
