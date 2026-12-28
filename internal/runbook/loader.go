package runbook

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/magele758/aegisfleet/internal/domain"
	"gopkg.in/yaml.v3"
)

// CoreDeniedUnits lists the services no runbook may ever act on.
var CoreDeniedUnits = []string{
	"sshd", "sshd.service",
	"tailscaled", "tailscaled.service",
	"docker", "docker.service",
	"kubelet", "kubelet.service",
	"containerd", "containerd.service",
	"aegisfleet-controller", "aegisfleet-controller.service",
	"aegisfleet", "aegisfleet.service",
}

const maxReclaimBytes = 5 << 30

var (
	allowNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$`)
	protectedPaths   = []string{"/etc", "/home", "/root", "/var/lib", "/var/log", "/boot"}

	// planeActions omits QueryReadonly: a runbook only declares mutating actions.
	planeActions = map[domain.Plane]map[domain.ActionKind]bool{
		domain.PlaneHost: {
			domain.ActionReclaimAllowlistedFiles:  true,
			domain.ActionRestartAllowlistedUnit:   true,
			domain.ActionRestartAllowlistedDocker: true,
			domain.ActionReconcileTunnel:          true,
			domain.ActionRecycleProcess:           true,
		},
		domain.PlaneK8s: {
			domain.ActionEvictPodOnce:  true,
			domain.ActionScaleWorkload: true,
			domain.ActionRolloutUndo:   true,
		},
	}
)

// Registry is an immutable set of validated policies ordered by name then version.
type Registry struct {
	entries []entry
}

// entry keeps the source bytes so every read can hand out an independent deep copy.
type entry struct {
	raw    []byte
	policy Policy
}

func (e entry) clone() Policy {
	p, _ := decode(e.raw) // cannot fail: these bytes already decoded at load time
	p.Digest = e.policy.Digest
	return p
}

// LoadDir loads every *.yaml and *.yml file in dir; any bad or duplicate policy fails the load.
func LoadDir(dir string) (*Registry, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("runbook: load dir: %w", err)
	}
	r := &Registry{}
	seen := map[[2]string]string{}
	for _, f := range files {
		ext := filepath.Ext(f.Name())
		if !f.Type().IsRegular() || (ext != ".yaml" && ext != ".yml") {
			continue
		}
		file := filepath.Join(dir, f.Name())
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("runbook: load: %w", err)
		}
		p, err := Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("runbook: load %s: %w", file, err)
		}
		key := [2]string{p.Metadata.Name, p.Metadata.Version}
		if first, ok := seen[key]; ok {
			return nil, fmt.Errorf("%w: %s duplicates %s@%s from %s", ErrValidation, file, key[0], key[1], first)
		}
		seen[key] = file
		r.entries = append(r.entries, entry{raw: raw, policy: p})
	}
	slices.SortFunc(r.entries, func(a, b entry) int {
		return cmp.Or(
			strings.Compare(a.policy.Metadata.Name, b.policy.Metadata.Name),
			strings.Compare(a.policy.Metadata.Version, b.policy.Metadata.Version),
		)
	})
	return r, nil
}

// Parse strictly decodes and validates a single policy document and computes its digest.
func Parse(raw []byte) (Policy, error) {
	p, err := decode(raw)
	if err != nil {
		return Policy{}, err
	}
	if err := Validate(p); err != nil {
		return Policy{}, err
	}
	canonical, err := json.Marshal(p)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: digest: %w", ErrValidation, err)
	}
	p.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	return p, nil
}

func decode(raw []byte) (p Policy, err error) {
	// yaml.v3 panics on some malformed merge keys; report those as invalid input.
	defer func() {
		if r := recover(); r != nil {
			p, err = Policy{}, invalidf("decode: %v", r)
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: decode: %w", ErrValidation, err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Policy{}, invalidf("expected exactly one YAML document")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Policy{}, fmt.Errorf("%w: decode: %w", ErrValidation, err)
	}
	return p, checkNodes(&doc)
}

// checkNodes rejects what the struct decoder silently accepts: !!binary strings
// (distinct non-UTF-8 names would share one digest) and fractional bounds (truncated to int).
func checkNodes(n *yaml.Node) error {
	if n.ShortTag() == "!!binary" {
		return invalidf("line %d: !!binary is not allowed", n.Line)
	}
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			key, value := deref(n.Content[i-1]), deref(child)
			isBound := strings.HasSuffix(key.Value, "Seconds") || strings.HasSuffix(key.Value, "Bytes") || strings.HasSuffix(key.Value, "Hours")
			if isBound && value.ShortTag() != "!!int" {
				return invalidf("line %d: %s must be an integer", value.Line, key.Value)
			}
		}
		if err := checkNodes(child); err != nil {
			return err
		}
	}
	return nil
}

func deref(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func (r *Registry) all() []entry {
	if r == nil {
		return nil
	}
	return r.entries
}

// Get returns the policy with exactly this name and version.
func (r *Registry) Get(id, version string) (Policy, error) {
	for _, e := range r.all() {
		if e.policy.Metadata.Name == id && e.policy.Metadata.Version == version {
			return e.clone(), nil
		}
	}
	return Policy{}, fmt.Errorf("%w: %s@%s", ErrNotFound, id, version)
}

// List returns all policies ordered by name then version.
func (r *Registry) List() []Policy {
	var out []Policy
	for _, e := range r.all() {
		out = append(out, e.clone())
	}
	return out
}

// Match returns the policies of the plane whose when-predicates hold for the facts.
func (r *Registry) Match(plane domain.Plane, facts []domain.EvidenceFact) []Policy {
	var out []Policy
	for _, e := range r.all() {
		if e.policy.Metadata.Plane == plane && EvaluatePredicates(e.policy.Spec.When, facts) {
			out = append(out, e.clone())
		}
	}
	return out
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrValidation}, args...)...)
}

// Validate applies the fail-closed schema and safety rules to a policy.
func Validate(p Policy) error {
	s := p.Spec
	switch {
	case p.APIVersion != "aegisfleet.io/v1":
		return invalidf("apiVersion %q", p.APIVersion)
	case p.Kind != "RunbookPolicy":
		return invalidf("kind %q", p.Kind)
	case strings.TrimSpace(p.Metadata.Name) == "" || strings.TrimSpace(p.Metadata.Version) == "":
		return invalidf("metadata name and version are required")
	case !p.Metadata.Plane.Valid():
		return invalidf("plane %q", p.Metadata.Plane)
	case !s.AutonomyCeiling.Valid():
		return invalidf("autonomyCeiling %q", s.AutonomyCeiling)
	case !s.Risk.Valid():
		return invalidf("risk %q", s.Risk)
	case !s.DispatchTarget.Valid():
		return invalidf("dispatchTarget %q", s.DispatchTarget)
	case len(s.Actions) == 0:
		return invalidf("actions must not be empty")
	case !s.Rollback.Kind.InClosedCatalog():
		return invalidf("rollback kind %q", s.Rollback.Kind)
	case len(s.When.All) == 0:
		return invalidf("when.all must not be empty")
	}

	auto := s.AutonomyCeiling.Rank() >= domain.AutonomyL3.Rank() || s.DispatchTarget == domain.DispatchRunbookAuto
	if auto && (s.Risk != domain.RiskR1 || s.Rollback.Kind == domain.RollbackNone || p.Metadata.Plane != domain.PlaneHost) {
		return invalidf("automatic execution requires risk R1, a rollback and the host plane")
	}
	for _, a := range s.Actions {
		if auto && a.Kind == domain.ActionReclaimAllowlistedFiles {
			return invalidf("%s cannot run automatically", a.Kind)
		}
		if err := validateAction(p.Metadata.Plane, s, a); err != nil {
			return err
		}
	}
	for _, pred := range s.When.All {
		if pred.SourceTrust != domain.TrustAuthenticatedProbe {
			return invalidf("when %q: source_trust must be authenticated_probe", pred.Field)
		}
		if err := validatePredicate(pred); err != nil {
			return err
		}
	}
	for _, pred := range s.PostCheck.All {
		if pred.SourceTrust != "" && pred.SourceTrust != domain.TrustAuthenticatedProbe {
			return invalidf("postCheck %q: source_trust %q", pred.Field, pred.SourceTrust)
		}
		if err := validatePredicate(pred); err != nil {
			return err
		}
	}
	return validateGates(s)
}

func validateAction(plane domain.Plane, s PolicySpec, a ActionSpec) error {
	if !planeActions[plane][a.Kind] {
		return invalidf("action %q is not allowed on plane %q", a.Kind, plane)
	}
	for _, name := range a.AllowNames {
		if !allowNamePattern.MatchString(name) || coreDenied(name) {
			return invalidf("allowNames entry %q is malformed or core denied", name)
		}
	}
	switch a.Kind {
	case domain.ActionReclaimAllowlistedFiles:
		if a.FollowSymlink || len(a.AllowPrefixes) == 0 || a.MinAgeHours < 0 || a.MaxBytes < 0 || a.MaxBytes > maxReclaimBytes {
			return invalidf("%s needs allowPrefixes, followSymlinks=false, minAgeHours>=0 and maxBytes within 0..%d", a.Kind, int64(maxReclaimBytes))
		}
		for _, prefix := range a.AllowPrefixes {
			if !safePrefix(prefix) {
				return invalidf("unsafe allowPrefix %q", prefix)
			}
		}
	case domain.ActionRestartAllowlistedDocker:
		if a.RequireLabel != "aegisfleet.io/heal=stateless" {
			return invalidf("%s requires the stateless heal label", a.Kind)
		}
	case domain.ActionRecycleProcess:
		if s.Risk != domain.RiskR2 || s.AutonomyCeiling.Rank() > domain.AutonomyL2.Rank() || s.DispatchTarget != domain.DispatchHumanTicket {
			return invalidf("%s requires risk R2, ceiling <= L2 and HUMAN_TICKET", a.Kind)
		}
	}
	return nil
}

// coreDenied also catches aliases of a core unit: sockets, template instances and Debian's ssh.
func coreDenied(name string) bool {
	unit, _, _ := strings.Cut(strings.ToLower(name), "@")
	unit = strings.TrimSuffix(strings.TrimSuffix(unit, ".service"), ".socket")
	return unit == "ssh" || slices.Contains(CoreDeniedUnits, unit)
}

// safePrefix rejects any prefix that is, contains, or sits inside a protected tree.
func safePrefix(p string) bool {
	within := func(child, parent string) bool { return child == parent || strings.HasPrefix(child, parent+"/") }
	return path.IsAbs(p) && path.Clean(p) == p && p != "/" &&
		!slices.ContainsFunc(protectedPaths, func(d string) bool { return within(p, d) || within(d, p) })
}

func validatePredicate(p Predicate) error {
	if strings.TrimSpace(p.Field) == "" || !closedOps[p.Op] {
		return invalidf("predicate field %q op %q", p.Field, p.Op)
	}
	var ok bool
	switch p.Op {
	case "exists":
		ok = p.Value == nil
	case "in", "not-in":
		list := reflect.ValueOf(p.Value)
		ok = list.Kind() == reflect.Slice && list.Len() > 0
		for i := 0; ok && i < list.Len(); i++ {
			ok = literalScalar(list.Index(i).Interface())
		}
	case "gt", "gte", "lt", "lte":
		ok = literalNumber(p.Value)
	default:
		ok = literalScalar(p.Value)
	}
	if !ok {
		return invalidf("predicate %q: bad value for op %q", p.Field, p.Op)
	}
	return nil
}

func literalScalar(v any) bool {
	kind := reflect.ValueOf(v).Kind()
	return kind == reflect.String || kind == reflect.Bool || literalNumber(v)
}

func literalNumber(v any) bool {
	if n, ok := v.(json.Number); ok {
		f, err := n.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	rv := reflect.ValueOf(v)
	switch {
	case rv.CanInt(), rv.CanUint():
		return true
	case rv.CanFloat():
		return !math.IsNaN(rv.Float()) && !math.IsInf(rv.Float(), 0)
	}
	return false
}

// maxApprovalReminderSeconds caps how long a custom runbook may defer the
// approval reminder.
const maxApprovalReminderSeconds int64 = 900

func validateGates(s PolicySpec) error {
	g := s.Gates
	minWindow := map[domain.RiskTier]int64{domain.RiskR1: 180, domain.RiskR2: 300}[s.Risk]
	lease := int64(cmp.Or(g.LeaseDurationSeconds, 90))
	approval := int64(cmp.Or(g.ApprovalTimeoutSeconds, 1800))
	// Zero means unset; every set value must sit inside [lo, hi].
	for _, b := range []struct {
		name      string
		v, lo, hi int64
	}{
		{"leaseDurationSeconds", int64(g.LeaseDurationSeconds), 30, 90},
		{"renewEverySeconds", int64(g.RenewEverySeconds), 1, min(30, lease-1)},
		{"minSilenceSeconds", int64(g.MinSilenceSeconds), 600, math.MaxInt64},
		{"verifyStableWindowSeconds", int64(g.VerifyStableWindowSeconds), minWindow, math.MaxInt64},
		{"postCheck.windowSeconds", int64(s.PostCheck.WindowSeconds), minWindow, math.MaxInt64},
		{"approvalTimeoutSeconds", int64(g.ApprovalTimeoutSeconds), 1, 1800},
		// Reminders must fire no later than 900s and strictly before the approval expires.
		{"approvalReminderSeconds", int64(g.ApprovalReminderSeconds), 1, min(maxApprovalReminderSeconds, approval-1)},
		{"maxDeleteBytes", g.MaxDeleteBytes, 1, maxReclaimBytes},
	} {
		if b.v != 0 && (b.v < b.lo || b.v > b.hi) {
			return invalidf("%s=%d out of range", b.name, b.v)
		}
	}
	return nil
}
