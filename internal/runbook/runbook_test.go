package runbook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	shippedDir = "../../runbooks"
	maxBytes   = int64(5368709120)
	authProbe  = domain.TrustAuthenticatedProbe
)

var coreNames = []string{
	"sshd", "sshd.service",
	"tailscaled", "tailscaled.service",
	"docker", "docker.service",
	"kubelet", "kubelet.service",
	"containerd", "containerd.service",
	"aegisfleet-controller", "aegisfleet-controller.service",
	"aegisfleet", "aegisfleet.service",
}

func pred(field, op string, value any) Predicate {
	return Predicate{Field: field, Op: op, Value: value, SourceTrust: authProbe}
}

func fact(field string, value any) domain.EvidenceFact {
	return domain.EvidenceFact{Field: field, Value: value, SourceTrust: authProbe}
}

func validPolicy() Policy {
	return Policy{
		APIVersion: "aegisfleet.io/v1",
		Kind:       "RunbookPolicy",
		Metadata:   Metadata{Name: "aegis-sample", Version: "1.0.0", Plane: domain.PlaneHost},
		Spec: PolicySpec{
			AutonomyCeiling: domain.AutonomyL2,
			Risk:            domain.RiskR1,
			DispatchTarget:  domain.DispatchHumanTicket,
			When:            PredicateGroup{All: []Predicate{pred("evidence.unit.activeState", "eq", "failed")}},
			Actions: []ActionSpec{{
				Kind:       domain.ActionRestartAllowlistedUnit,
				AllowNames: []string{"aegis-sample.service"},
			}},
			PostCheck: PostCheckSpec{All: []Predicate{pred("evidence.unit.activeState", "eq", "active")}},
			Rollback:  RollbackSpec{Kind: domain.RollbackStopUnit},
		},
	}
}

func policyYAML(name, version string) string {
	return fmt.Sprintf(`apiVersion: aegisfleet.io/v1
kind: RunbookPolicy
metadata:
  name: %s
  version: %q
  plane: host
spec:
  autonomyCeiling: L2
  risk: R1
  dispatchTarget: HUMAN_TICKET
  when:
    all:
      - field: evidence.unit.activeState
        op: in
        value: [failed, inactive]
        source_trust: authenticated_probe
  gates:
    minSilenceSeconds: 600
  actions:
    - kind: RestartAllowlistedUnit
      allowNames: [aegis-sample.service]
  postCheck:
    all:
      - field: evidence.unit.activeState
        op: eq
        value: active
        source_trust: authenticated_probe
  rollback:
    kind: StopAllowlistedUnit
`, name, version)
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mustLoad(t *testing.T, dir string) *Registry {
	t.Helper()
	r, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(%s): %v", dir, err)
	}
	return r
}

func names(ps []Policy) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Metadata.Name)
	}
	return out
}

func TestCoreDeniedUnits(t *testing.T) {
	got := slices.Clone(CoreDeniedUnits)
	want := slices.Clone(coreNames)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("CoreDeniedUnits = %v, want %v", got, want)
	}
}

type mutation struct {
	name   string
	mutate func(p *Policy)
}

func setAction(p *Policy, a ActionSpec) { p.Spec.Actions = []ActionSpec{a} }

func reclaim(p *Policy) {
	setAction(p, ActionSpec{Kind: domain.ActionReclaimAllowlistedFiles, AllowPrefixes: []string{"/tmp"}})
	p.Spec.Rollback = RollbackSpec{Kind: domain.RollbackNone}
}

func container(p *Policy) {
	setAction(p, ActionSpec{
		Kind:         domain.ActionRestartAllowlistedDocker,
		AllowNames:   []string{"aegis-sample"},
		RequireLabel: "aegisfleet.io/heal=stateless",
	})
	p.Spec.Rollback = RollbackSpec{Kind: domain.RollbackStopContainer}
}

func tunnel(p *Policy) {
	setAction(p, ActionSpec{Kind: domain.ActionReconcileTunnel, AllowNames: []string{"aegis-sample.service"}})
	p.Spec.Rollback = RollbackSpec{Kind: domain.RollbackRestoreUnit}
}

func recycle(p *Policy) {
	setAction(p, ActionSpec{Kind: domain.ActionRecycleProcess, AllowNames: []string{"aegis-sample"}})
	p.Spec.Risk = domain.RiskR2
	p.Spec.Rollback = RollbackSpec{Kind: domain.RollbackStopProcess}
}

func k8s(kind domain.ActionKind) func(*Policy) {
	return func(p *Policy) {
		p.Metadata.Plane = domain.PlaneK8s
		setAction(p, ActionSpec{Kind: kind})
		p.Spec.Rollback = RollbackSpec{Kind: domain.RollbackRolloutUndo}
	}
}

func auto(p *Policy) {
	p.Spec.AutonomyCeiling = domain.AutonomyL3
	p.Spec.DispatchTarget = domain.DispatchRunbookAuto
}

func both(fs ...func(*Policy)) func(*Policy) {
	return func(p *Policy) {
		for _, f := range fs {
			f(p)
		}
	}
}

func checkValid(t *testing.T, cases []mutation) {
	t.Helper()
	for _, tc := range cases {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			if err := Validate(p); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func checkInvalid(t *testing.T, cases []mutation) {
	t.Helper()
	for _, tc := range cases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			if err := Validate(p); !errors.Is(err, ErrValidation) {
				t.Fatalf("Validate = %v, want ErrValidation", err)
			}
		})
	}
}

func TestValidateHeaderAndEnums(t *testing.T) {
	checkValid(t, []mutation{{"base", func(*Policy) {}}})
	checkInvalid(t, []mutation{
		{"apiVersion", func(p *Policy) { p.APIVersion = "aegisfleet.io/v2" }},
		{"kind", func(p *Policy) { p.Kind = "Policy" }},
		{"empty name", func(p *Policy) { p.Metadata.Name = "" }},
		{"blank name", func(p *Policy) { p.Metadata.Name = "  " }},
		{"empty version", func(p *Policy) { p.Metadata.Version = "" }},
		{"blank version", func(p *Policy) { p.Metadata.Version = " \t" }},
		{"plane", func(p *Policy) { p.Metadata.Plane = "vm" }},
		{"autonomyCeiling", func(p *Policy) { p.Spec.AutonomyCeiling = "L9" }},
		{"risk", func(p *Policy) { p.Spec.Risk = "R9" }},
		{"dispatchTarget", func(p *Policy) { p.Spec.DispatchTarget = "NOBODY" }},
		{"no actions", func(p *Policy) { p.Spec.Actions = nil }},
	})
}

func TestValidateActionsAndRollback(t *testing.T) {
	checkValid(t, []mutation{
		{"host reclaim", reclaim},
		{"host unit", func(*Policy) {}},
		{"host container", container},
		{"host tunnel", tunnel},
		{"host recycle", recycle},
		{"k8s evict", k8s(domain.ActionEvictPodOnce)},
		{"k8s scale", k8s(domain.ActionScaleWorkload)},
		{"k8s undo", k8s(domain.ActionRolloutUndo)},
	})
	cases := []mutation{
		{"unknown action", func(p *Policy) { setAction(p, ActionSpec{Kind: "DeletePodOnce"}) }},
		{"query readonly", func(p *Policy) { setAction(p, ActionSpec{Kind: domain.ActionQueryReadonly}) }},
		{"second action bad", func(p *Policy) {
			p.Spec.Actions = append(p.Spec.Actions, ActionSpec{Kind: "DeletePodOnce"})
		}},
		{"empty rollback", func(p *Policy) { p.Spec.Rollback.Kind = "" }},
		{"unknown rollback", func(p *Policy) { p.Spec.Rollback.Kind = "Reboot" }},
	}
	for _, kind := range []domain.ActionKind{domain.ActionEvictPodOnce, domain.ActionScaleWorkload, domain.ActionRolloutUndo} {
		cases = append(cases, mutation{"host plane " + string(kind), func(p *Policy) { setAction(p, ActionSpec{Kind: kind}) }})
	}
	for name, host := range map[string]func(*Policy){
		"reclaim": reclaim, "unit": func(*Policy) {}, "container": container, "tunnel": tunnel, "recycle": recycle,
	} {
		cases = append(cases, mutation{"k8s plane " + name, both(host, func(p *Policy) { p.Metadata.Plane = domain.PlaneK8s })})
	}
	checkInvalid(t, cases)
}

func TestValidateAutoExecutionConstraints(t *testing.T) {
	checkValid(t, []mutation{
		{"L3 auto", auto},
		{"L2 human R2 without rollback", func(p *Policy) {
			p.Spec.Risk = domain.RiskR2
			p.Spec.Rollback.Kind = domain.RollbackNone
		}},
	})
	triggers := map[string]func(*Policy){
		"L3":   func(p *Policy) { p.Spec.AutonomyCeiling = domain.AutonomyL3 },
		"L4":   func(p *Policy) { p.Spec.AutonomyCeiling = domain.AutonomyL4 },
		"auto": func(p *Policy) { p.Spec.DispatchTarget = domain.DispatchRunbookAuto },
	}
	violations := map[string]func(*Policy){
		"R0":            func(p *Policy) { p.Spec.Risk = domain.RiskR0 },
		"R2":            func(p *Policy) { p.Spec.Risk = domain.RiskR2 },
		"R3":            func(p *Policy) { p.Spec.Risk = domain.RiskR3 },
		"rollback none": func(p *Policy) { p.Spec.Rollback.Kind = domain.RollbackNone },
		"reclaim": func(p *Policy) {
			reclaim(p)
			p.Spec.Rollback.Kind = domain.RollbackStopUnit
		},
		"k8s": k8s(domain.ActionEvictPodOnce),
	}
	var cases []mutation
	for tn, trigger := range triggers {
		for vn, violate := range violations {
			cases = append(cases, mutation{tn + " " + vn, both(violate, trigger)})
		}
	}
	checkInvalid(t, cases)
}

func TestValidatePredicates(t *testing.T) {
	when := func(q Predicate) func(*Policy) {
		return func(p *Policy) { p.Spec.When.All = append(p.Spec.When.All, q) }
	}
	post := func(q Predicate) func(*Policy) {
		return func(p *Policy) { p.Spec.PostCheck.All = append(p.Spec.PostCheck.All, q) }
	}
	good := map[string]Predicate{
		"eq bool":       pred("f", "eq", false),
		"ne string":     pred("f", "ne", "x"),
		"gt int":        pred("f", "gt", 1),
		"gte float":     pred("f", "gte", 1.5),
		"lt int":        pred("f", "lt", 1),
		"lte int":       pred("f", "lte", 1),
		"in":            pred("f", "in", []any{"a", "b"}),
		"not-in":        pred("f", "not-in", []any{"a"}),
		"exists no val": pred("f", "exists", nil),
	}
	bad := map[string]Predicate{
		"empty field":       pred("", "eq", "x"),
		"unknown op":        pred("f", "regex", "x"),
		"empty op":          pred("f", "", "x"),
		"untrusted":         {Field: "f", Op: "eq", Value: "x", SourceTrust: domain.TrustUntrustedText},
		"exists with value": pred("f", "exists", true),
		"in scalar":         pred("f", "in", "a"),
		"in empty":          pred("f", "in", []any{}),
		"in nil":            pred("f", "in", nil),
		"in nested":         pred("f", "in", []any{[]any{"a"}}),
		"not-in map":        pred("f", "not-in", map[string]any{"a": 1}),
		"not-in empty":      pred("f", "not-in", []any{}),
		"gt string":         pred("f", "gt", "1"),
		"gte bool":          pred("f", "gte", true),
		"lt nil":            pred("f", "lt", nil),
		"lte list":          pred("f", "lte", []any{1}),
		"eq nil":            pred("f", "eq", nil),
		"ne nil":            pred("f", "ne", nil),
		"eq list":           pred("f", "eq", []any{"a"}),
		"ne map":            pred("f", "ne", map[string]any{"a": 1}),
	}
	noTrust := Predicate{Field: "f", Op: "eq", Value: "x"}

	valid := []mutation{{"postCheck without source_trust", post(noTrust)}}
	invalid := []mutation{
		{"when empty", func(p *Policy) { p.Spec.When.All = nil }},
		{"when without source_trust", when(noTrust)},
	}
	for name, q := range good {
		valid = append(valid, mutation{"when " + name, when(q)}, mutation{"postCheck " + name, post(q)})
	}
	for name, q := range bad {
		invalid = append(invalid, mutation{"when " + name, when(q)}, mutation{"postCheck " + name, post(q)})
	}
	checkValid(t, valid)
	checkInvalid(t, invalid)
}

func TestValidateAllowNames(t *testing.T) {
	denied := []string{"", "*", "aegis-*", "aegis sample", " aegis-sample", "-aegis", ".aegis", "a/b", "aegis?", "SSHD", "Docker.Service"}
	denied = append(denied, coreNames...)
	kinds := map[string]func(*Policy){
		"reclaim": reclaim, "unit": func(*Policy) {}, "container": container,
		"tunnel": tunnel, "recycle": recycle, "evict": k8s(domain.ActionEvictPodOnce),
	}
	var invalid []mutation
	for kind, base := range kinds {
		for _, name := range denied {
			invalid = append(invalid, mutation{fmt.Sprintf("%s %q", kind, name), both(base, func(p *Policy) {
				p.Spec.Actions[0].AllowNames = []string{"aegis-sample", name}
			})})
		}
	}
	checkInvalid(t, invalid)
	checkValid(t, []mutation{{"punctuation", func(p *Policy) {
		p.Spec.Actions[0].AllowNames = []string{"aegis_sample@1:a.service", "_aegis", "9aegis"}
	}}})
}

func TestValidateActionSpecifics(t *testing.T) {
	prefix := func(v string) func(*Policy) {
		return both(reclaim, func(p *Policy) { p.Spec.Actions[0].AllowPrefixes = []string{"/tmp", v} })
	}
	size := func(n int64) func(*Policy) {
		return both(reclaim, func(p *Policy) { p.Spec.Actions[0].MaxBytes = n })
	}
	valid := []mutation{
		{"maxBytes zero", size(0)},
		{"maxBytes max", size(maxBytes)},
		{"recycle L1", both(recycle, func(p *Policy) { p.Spec.AutonomyCeiling = domain.AutonomyL1 })},
	}
	for _, v := range []string{"/var/tmp", "/var/cache/aegisfleet", "/etcetera", "/var/library"} {
		valid = append(valid, mutation{"prefix " + v, prefix(v)})
	}
	invalid := []mutation{
		{"followSymlinks", both(reclaim, func(p *Policy) { p.Spec.Actions[0].FollowSymlink = true })},
		{"negative minAgeHours", both(reclaim, func(p *Policy) { p.Spec.Actions[0].MinAgeHours = -1 })},
		{"no allowPrefixes", both(reclaim, func(p *Policy) { p.Spec.Actions[0].AllowPrefixes = nil })},
		{"maxBytes negative", size(-1)},
		{"maxBytes too big", size(maxBytes + 1)},
		{"no requireLabel", both(container, func(p *Policy) { p.Spec.Actions[0].RequireLabel = "" })},
		{"wrong requireLabel", both(container, func(p *Policy) { p.Spec.Actions[0].RequireLabel = "aegisfleet.io/heal=stateful" })},
		{"recycle R1", both(recycle, func(p *Policy) { p.Spec.Risk = domain.RiskR1 })},
		{"recycle R3", both(recycle, func(p *Policy) { p.Spec.Risk = domain.RiskR3 })},
		{"recycle L3", both(recycle, func(p *Policy) { p.Spec.AutonomyCeiling = domain.AutonomyL3 })},
		{"recycle auto", both(recycle, func(p *Policy) { p.Spec.DispatchTarget = domain.DispatchRunbookAuto })},
		{"recycle agent loop", both(recycle, func(p *Policy) { p.Spec.DispatchTarget = domain.DispatchSREAgentLoop })},
	}
	for _, v := range []string{
		"", "tmp", "/tmp/", "/tmp/../etc", "//tmp", "/", "/var",
		"/etc", "/etc/aegis-sample", "/home", "/home/aegis-sample", "/root", "/root/aegis-sample",
		"/var/lib", "/var/lib/aegis-sample", "/var/log", "/var/log/aegis-sample", "/boot", "/boot/aegis-sample",
	} {
		invalid = append(invalid, mutation{fmt.Sprintf("prefix %q", v), prefix(v)})
	}
	checkValid(t, valid)
	checkInvalid(t, invalid)
}

func TestValidateGates(t *testing.T) {
	gates := func(g Gates) func(*Policy) { return func(p *Policy) { p.Spec.Gates = g } }
	window := func(n int) func(*Policy) { return func(p *Policy) { p.Spec.PostCheck.WindowSeconds = n } }
	r2 := func(p *Policy) { p.Spec.Risk = domain.RiskR2 }

	checkValid(t, []mutation{
		{"R1 verify 180", gates(Gates{VerifyStableWindowSeconds: 180})},
		{"R2 verify 300", both(r2, gates(Gates{VerifyStableWindowSeconds: 300}))},
		{"R1 window 180", window(180)},
		{"R2 window 300", both(r2, window(300))},
		{"lease 30", gates(Gates{LeaseDurationSeconds: 30, RenewEverySeconds: 29})},
		{"lease 90", gates(Gates{LeaseDurationSeconds: 90, RenewEverySeconds: 30})},
		{"renew 1", gates(Gates{RenewEverySeconds: 1})},
		{"renew 30 default lease", gates(Gates{RenewEverySeconds: 30})},
		{"silence 600", gates(Gates{MinSilenceSeconds: 600})},
		{"approval 1800", gates(Gates{ApprovalTimeoutSeconds: 1800, ApprovalReminderSeconds: 900})},
		{"reminder default timeout", gates(Gates{ApprovalReminderSeconds: 900})},
		{"reminder 1", gates(Gates{ApprovalReminderSeconds: 1})},
		{"reminder below short timeout", gates(Gates{ApprovalTimeoutSeconds: 600, ApprovalReminderSeconds: 599})},
		{"reminder 900 below 901 timeout", gates(Gates{ApprovalTimeoutSeconds: 901, ApprovalReminderSeconds: 900})},
		{"delete max", gates(Gates{MaxDeleteBytes: maxBytes})},
	})
	checkInvalid(t, []mutation{
		{"negative lease", gates(Gates{LeaseDurationSeconds: -1})},
		{"negative renew", gates(Gates{RenewEverySeconds: -1})},
		{"negative silence", gates(Gates{MinSilenceSeconds: -1})},
		{"negative verify", gates(Gates{VerifyStableWindowSeconds: -1})},
		{"negative approval", gates(Gates{ApprovalTimeoutSeconds: -1})},
		{"negative reminder", gates(Gates{ApprovalReminderSeconds: -1})},
		{"negative delete", gates(Gates{MaxDeleteBytes: -1})},
		{"negative window", window(-1)},
		{"R1 verify 179", gates(Gates{VerifyStableWindowSeconds: 179})},
		{"R2 verify 299", both(r2, gates(Gates{VerifyStableWindowSeconds: 299}))},
		{"R1 window 179", window(179)},
		{"R2 window 299", both(r2, window(299))},
		{"lease 29", gates(Gates{LeaseDurationSeconds: 29, RenewEverySeconds: 10})},
		{"lease 91", gates(Gates{LeaseDurationSeconds: 91})},
		{"renew 31", gates(Gates{RenewEverySeconds: 31})},
		{"renew equals lease", gates(Gates{LeaseDurationSeconds: 30, RenewEverySeconds: 30})},
		{"silence 599", gates(Gates{MinSilenceSeconds: 599})},
		{"approval 1801", gates(Gates{ApprovalTimeoutSeconds: 1801})},
		{"reminder equals timeout", gates(Gates{ApprovalTimeoutSeconds: 600, ApprovalReminderSeconds: 600})},
		{"reminder equals default timeout", gates(Gates{ApprovalReminderSeconds: 1800})},
		{"reminder 901 default timeout", gates(Gates{ApprovalReminderSeconds: 901})},
		{"reminder 1799 default timeout", gates(Gates{ApprovalReminderSeconds: 1799})},
		{"reminder 901 with 1800 timeout", gates(Gates{ApprovalTimeoutSeconds: 1800, ApprovalReminderSeconds: 901})},
		{"reminder 900 equals 900 timeout", gates(Gates{ApprovalTimeoutSeconds: 900, ApprovalReminderSeconds: 900})},
		{"delete too big", gates(Gates{MaxDeleteBytes: maxBytes + 1})},
	})
}

func TestParse(t *testing.T) {
	base := policyYAML("aegis-sample", "1.0.0")

	p, err := Parse([]byte(base))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.Metadata.Name != "aegis-sample" || p.Spec.Actions[0].Kind != domain.ActionRestartAllowlistedUnit {
		t.Fatalf("Parse = %+v", p)
	}

	for name, raw := range map[string]string{
		"empty":          "",
		"blank":          " \n\n",
		"comment only":   "# nothing\n",
		"malformed":      "apiVersion: [",
		"unknown top":    base + "bogus: true\n",
		"unknown nested": strings.Replace(base, "  risk: R1\n", "  risk: R1\n  bogus: true\n", 1),
		"digest key":     base + "digest: sha256:00\n",
		"multi document": base + "---\n" + base,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatal("Parse succeeded, want error")
			}
		})
	}

	_, err = Parse([]byte(strings.Replace(base, "risk: R1", "risk: R9", 1)))
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("Parse invalid policy = %v, want ErrValidation", err)
	}
}

func TestParseDigest(t *testing.T) {
	base := policyYAML("aegis-sample", "1.0.0")
	digest := func(raw string) string {
		t.Helper()
		p, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		return p.Digest
	}

	p, err := Parse([]byte(base))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(p.Digest) {
		t.Fatalf("digest format: %q", p.Digest)
	}
	got := p.Digest
	p.Digest = ""
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if want := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("digest = %s, want %s", got, want)
	}
	if digest(base) != got {
		t.Fatal("digest not deterministic")
	}
	if digest("# comment\n"+base) != got {
		t.Fatal("digest changed by a comment")
	}
	for _, changed := range []string{
		policyYAML("aegis-sample", "1.0.1"),
		strings.Replace(base, "[failed, inactive]", "[failed]", 1),
		strings.Replace(base, "minSilenceSeconds: 600", "minSilenceSeconds: 601", 1),
		strings.Replace(base, "[aegis-sample.service]", "[aegis-sample]", 1),
	} {
		if digest(changed) == got {
			t.Fatalf("digest unchanged for:\n%s", changed)
		}
	}
}

func TestLoadDirFailures(t *testing.T) {
	good := policyYAML("aegis-sample", "1.0.0")

	t.Run("duplicate", func(t *testing.T) {
		if _, err := LoadDir(writeFiles(t, map[string]string{"a.yaml": good, "b.yml": good})); err == nil {
			t.Fatal("want duplicate error")
		}
	})
	t.Run("invalid file is named", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"a.yaml": good, "broken.yaml": "kind: nope\n"})
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
			t.Fatalf("err = %v, want error naming broken.yaml", err)
		}
	})
	t.Run("missing dir", func(t *testing.T) {
		if _, err := LoadDir(filepath.Join(t.TempDir(), "absent")); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("no yaml is empty", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"notes.txt": "not yaml: ["})
		if err := os.Mkdir(filepath.Join(dir, "nested.yaml"), 0o700); err != nil {
			t.Fatal(err)
		}
		if got := mustLoad(t, dir).List(); len(got) != 0 {
			t.Fatalf("List = %v", names(got))
		}
	})
}

func TestRegistryGetAndList(t *testing.T) {
	r := mustLoad(t, writeFiles(t, map[string]string{
		"1.yaml": policyYAML("zeta", "1.0.0"),
		"2.yml":  policyYAML("alpha", "2.0.0"),
		"3.yaml": policyYAML("alpha", "1.0.0"),
	}))

	var got []string
	for _, p := range r.List() {
		got = append(got, p.Metadata.Name+"@"+p.Metadata.Version)
	}
	if want := []string{"alpha@1.0.0", "alpha@2.0.0", "zeta@1.0.0"}; !slices.Equal(got, want) {
		t.Fatalf("List = %v, want %v", got, want)
	}

	matched := r.Match(domain.PlaneHost, []domain.EvidenceFact{fact("unit.activeState", "failed")})
	if want := []string{"alpha", "alpha", "zeta"}; !slices.Equal(names(matched), want) || matched[0].Metadata.Version != "1.0.0" {
		t.Fatalf("Match order = %+v", matched)
	}

	p, err := r.Get("alpha", "2.0.0")
	if err != nil || p.Metadata.Version != "2.0.0" || p.Digest == "" {
		t.Fatalf("Get = %+v, %v", p, err)
	}
	for _, miss := range [][2]string{{"alpha", "3.0.0"}, {"beta", "1.0.0"}, {"Alpha", "1.0.0"}, {"", ""}} {
		if _, err := r.Get(miss[0], miss[1]); !errors.Is(err, ErrNotFound) {
			t.Fatalf("Get(%q, %q) = %v, want ErrNotFound", miss[0], miss[1], err)
		}
	}
}

func TestNilRegistry(t *testing.T) {
	var r *Registry
	if _, err := r.Get("aegis-sample", "1.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get = %v", err)
	}
	if got := r.List(); len(got) != 0 {
		t.Fatalf("List = %v", got)
	}
	if got := r.Match(domain.PlaneHost, nil); len(got) != 0 {
		t.Fatalf("Match = %v", got)
	}
}

func TestRegistryReturnsCopies(t *testing.T) {
	r := mustLoad(t, writeFiles(t, map[string]string{"a.yaml": policyYAML("aegis-sample", "1.0.0")}))
	get := func() Policy {
		t.Helper()
		p, err := r.Get("aegis-sample", "1.0.0")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	facts := []domain.EvidenceFact{fact("unit.activeState", "failed")}
	want := get()

	for name, read := range map[string]func() Policy{
		"Get":   get,
		"List":  func() Policy { return r.List()[0] },
		"Match": func() Policy { return r.Match(domain.PlaneHost, facts)[0] },
	} {
		p := read()
		p.Metadata.Name = "changed"
		p.Spec.Actions[0].AllowNames[0] = "changed"
		p.Spec.When.All[0].Value.([]any)[0] = "changed"
		p.Spec.PostCheck.All[0].Field = "changed"
		if got := get(); !reflect.DeepEqual(got, want) {
			t.Fatalf("mutating %s result changed registry: %+v", name, got)
		}
	}
}

func TestShippedRunbooks(t *testing.T) {
	r := mustLoad(t, shippedDir)
	cases := []struct {
		name     string
		risk     domain.RiskTier
		ceiling  domain.AutonomyLevel
		dispatch domain.DispatchTarget
		action   domain.ActionKind
		allow    []string
		rollback domain.RollbackKind
	}{
		{"linux-disk-safe-reclaim", domain.RiskR1, domain.AutonomyL2, domain.DispatchHumanTicket, domain.ActionReclaimAllowlistedFiles, nil, domain.RollbackNone},
		{"registered-tunnel-reconcile", domain.RiskR1, domain.AutonomyL3, domain.DispatchRunbookAuto, domain.ActionReconcileTunnel, []string{"aegis-sample.service"}, domain.RollbackRestoreUnit},
		{"stateless-docker-restart", domain.RiskR1, domain.AutonomyL3, domain.DispatchRunbookAuto, domain.ActionRestartAllowlistedDocker, []string{"aegis-sample"}, domain.RollbackStopContainer},
		{"stateless-systemd-restart", domain.RiskR1, domain.AutonomyL3, domain.DispatchRunbookAuto, domain.ActionRestartAllowlistedUnit, []string{"aegis-sample.service"}, domain.RollbackStopUnit},
		{"wsl-gpu-inference-recover", domain.RiskR2, domain.AutonomyL2, domain.DispatchHumanTicket, domain.ActionRecycleProcess, []string{"vllm", "comfyui"}, domain.RollbackStopProcess},
	}

	var want []string
	for _, tc := range cases {
		want = append(want, tc.name)
	}
	if got := names(r.List()); !slices.Equal(got, want) {
		t.Fatalf("shipped runbooks = %v, want %v", got, want)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := r.Get(tc.name, "1.0.0")
			if err != nil {
				t.Fatal(err)
			}
			s := p.Spec
			if p.Metadata.Plane != domain.PlaneHost || s.Risk != tc.risk || s.AutonomyCeiling != tc.ceiling ||
				s.DispatchTarget != tc.dispatch || s.Rollback.Kind != tc.rollback {
				t.Fatalf("got plane=%s risk=%s ceiling=%s dispatch=%s rollback=%s",
					p.Metadata.Plane, s.Risk, s.AutonomyCeiling, s.DispatchTarget, s.Rollback.Kind)
			}
			if len(s.Actions) != 1 || s.Actions[0].Kind != tc.action || !slices.Equal(s.Actions[0].AllowNames, tc.allow) {
				t.Fatalf("actions = %+v", s.Actions)
			}
			for _, q := range slices.Concat(s.When.All, s.PostCheck.All) {
				if q.SourceTrust != authProbe {
					t.Fatalf("predicate %+v lacks authenticated_probe", q)
				}
			}
			window := 180
			if tc.risk == domain.RiskR2 {
				window = 300
			}
			g := s.Gates
			if g.LeaseDurationSeconds != 90 || g.RenewEverySeconds != 30 || g.MinSilenceSeconds != 600 ||
				g.VerifyStableWindowSeconds != window || g.ApprovalTimeoutSeconds != 1800 {
				t.Fatalf("gates = %+v", g)
			}
			if tc.ceiling == domain.AutonomyL2 && g.ApprovalReminderSeconds != 900 {
				t.Fatalf("approvalReminderSeconds = %d", g.ApprovalReminderSeconds)
			}
		})
	}
}

func TestShippedRunbookMatch(t *testing.T) {
	r := mustLoad(t, shippedDir)
	role := fact("target.role", "worker")
	cases := map[string][]domain.EvidenceFact{
		"linux-disk-safe-reclaim": {
			role,
			fact("evidence.os", "linux"),
			fact("evidence.disk.usedPercent", 95),
			fact("evidence.disk.inodeUsedPercent", 40.5),
		},
		"stateless-systemd-restart": {
			role,
			fact("evidence.unit.kind", "systemd"),
			fact("evidence.unit.activeState", "failed"),
			fact("evidence.unit.restartsIn600s", 0),
			fact("evidence.unit.name", "aegis-sample.service"),
		},
		"stateless-docker-restart": {
			role,
			fact("evidence.docker.state", "exited"),
			fact("evidence.docker.restartsIn600s", 2),
			fact("evidence.docker.statelessLabel", "aegisfleet.io/heal=stateless"),
			fact("evidence.docker.name", "aegis-sample"),
		},
		"registered-tunnel-reconcile": {
			role,
			fact("evidence.tailscale.selfOnline", true),
			fact("evidence.tunnel.portOpen", false),
		},
		"wsl-gpu-inference-recover": {
			role,
			fact("evidence.gpu.hardwareXid", false),
			fact("evidence.gpu.portOpen", false),
		},
	}
	// refuses asserts that changing one fact of a matching set stops the match.
	refuses := func(t *testing.T, facts []domain.EvidenceFact, i int, why string, change func(*domain.EvidenceFact)) {
		t.Helper()
		changed := slices.Clone(facts)
		change(&changed[i])
		if got := r.Match(domain.PlaneHost, changed); len(got) != 0 {
			t.Errorf("%s %s: matched %v", facts[i].Field, why, names(got))
		}
	}

	for name, facts := range cases {
		t.Run(name, func(t *testing.T) {
			if got := names(r.Match(domain.PlaneHost, facts)); !slices.Equal(got, []string{name}) {
				t.Fatalf("Match = %v, want [%s]", got, name)
			}
			if got := r.Match(domain.PlaneK8s, facts); len(got) != 0 {
				t.Fatalf("k8s Match = %v", names(got))
			}
			for i := range facts {
				refuses(t, facts, i, "untrusted", func(f *domain.EvidenceFact) { f.SourceTrust = domain.TrustUntrustedText })
				refuses(t, facts, i, "unavailable", func(f *domain.EvidenceFact) { f.Unavailable = true })
				refuses(t, facts, i, "nil", func(f *domain.EvidenceFact) { f.Value = nil })
				refuses(t, facts, i, "missing", func(f *domain.EvidenceFact) { f.Field = "evidence.unrelated" })
			}
			refuses(t, facts, 0, "control-plane-hub", func(f *domain.EvidenceFact) { f.Value = "control-plane-hub" })
		})
	}

	for _, name := range []string{"stateless-systemd-restart", "stateless-docker-restart"} {
		t.Run(name+"/core names", func(t *testing.T) {
			facts := cases[name]
			for _, core := range coreNames {
				refuses(t, facts, len(facts)-1, core, func(f *domain.EvidenceFact) { f.Value = core })
			}
		})
	}
	t.Run("running container", func(t *testing.T) {
		refuses(t, cases["stateless-docker-restart"], 1, "running", func(f *domain.EvidenceFact) { f.Value = "running" })
	})
}

func TestEvaluatePredicates(t *testing.T) {
	type facts = []domain.EvidenceFact
	type preds = []Predicate
	untrusted := func(v any) domain.EvidenceFact {
		return domain.EvidenceFact{Field: "f", Value: v, SourceTrust: domain.TrustUntrustedText}
	}
	unavailable := domain.EvidenceFact{Field: "f", Value: 1, Unavailable: true, SourceTrust: authProbe}

	// single evaluates one predicate on field "f" against one authenticated fact.
	single := []struct {
		op     string
		expect any
		actual any
		want   bool
	}{
		{"eq", "a", "a", true},
		{"eq", "a", "b", false},
		{"eq", "a", "A", false},
		{"eq", true, true, true},
		{"eq", true, false, false},
		{"eq", 1, 1.0, true},
		{"eq", 1.0, int64(1), true},
		{"eq", 5, uint8(5), true},
		{"eq", 1.5, float32(1.5), true},
		{"eq", 7, json.Number("7"), true},
		{"ne", "a", "b", true},
		{"ne", "a", "a", false},
		{"ne", 1, 2, true},
		{"ne", 1, 1.0, false},
		{"ne", true, false, true},
		{"gt", 90, 91, true},
		{"gt", 90, 90, false},
		{"gt", 90, 90.5, true},
		{"gte", 90, 90, true},
		{"gte", 90, 89, false},
		{"lt", 3, 2, true},
		{"lt", 3, 3, false},
		{"lte", 3, 3, true},
		{"lte", 3, 4, false},
		{"in", []any{"a", "b"}, "b", true},
		{"in", []string{"a", "b"}, "a", true},
		{"in", []any{1, 2}, 2.0, true},
		{"in", []any{"a"}, "c", false},
		{"in", []any{}, "a", false},
		{"in", "a", "a", false},
		{"not-in", []any{"a"}, "c", true},
		{"not-in", []string{"a"}, "c", true},
		{"not-in", []any{"a"}, "a", false},
		{"not-in", []any{}, "a", false},
		{"not-in", "a", "c", false},
		{"not-in", nil, "c", false},
		{"exists", nil, "a", true},
		{"exists", nil, false, true},
		{"exists", nil, 0, true},
		{"exists", nil, []any{"a"}, false},
		{"exists", nil, map[string]any{"a": 1}, false},

		// types are never coerced
		{"eq", 1, "1", false},
		{"eq", "1", 1, false},
		{"eq", "true", true, false},
		{"ne", 1, "2", false},
		{"ne", "a", 1, false},
		{"ne", true, "false", false},
		{"ne", "a", []any{"b"}, false},
		{"gt", 1, "2", false},
		{"lt", 1, false, false},
		{"gt", "1", 2, false},
		{"in", []any{"1"}, 1, false},
		{"not-in", []any{1}, "a", false},
		{"not-in", []any{"a", 1}, "c", false},

		// non-finite numbers
		{"eq", 1, math.NaN(), false},
		{"ne", 1, math.NaN(), false},
		{"gt", 1, math.Inf(1), false},
		{"lt", 1, math.Inf(-1), false},
		{"not-in", []any{1}, math.NaN(), false},

		{"regex", "a", "a", false},
	}
	for _, tc := range single {
		t.Run(fmt.Sprintf("%s %#v vs %#v", tc.op, tc.expect, tc.actual), func(t *testing.T) {
			got := EvaluatePredicates(PredicateGroup{All: preds{pred("f", tc.op, tc.expect)}}, facts{fact("f", tc.actual)})
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}

	eq1 := preds{pred("f", "eq", 1)}
	group := []struct {
		name  string
		preds preds
		facts facts
		want  bool
	}{
		{"empty group", nil, facts{fact("f", 1)}, false},
		{"all true", preds{pred("f", "eq", 1), pred("g", "eq", 2)}, facts{fact("f", 1), fact("g", 2)}, true},
		{"one false", preds{pred("f", "eq", 1), pred("g", "eq", 3)}, facts{fact("f", 1), fact("g", 2)}, false},

		{"missing eq", eq1, facts{fact("g", 1)}, false},
		{"missing ne", preds{pred("f", "ne", 1)}, facts{fact("g", 2)}, false},
		{"missing not-in", preds{pred("f", "not-in", []any{1})}, nil, false},
		{"missing exists", preds{pred("f", "exists", nil)}, nil, false},

		{"predicate untrusted", preds{{Field: "f", Op: "eq", Value: 1, SourceTrust: domain.TrustUntrustedText}}, facts{fact("f", 1)}, false},
		{"predicate trust empty", preds{{Field: "f", Op: "eq", Value: 1}}, facts{fact("f", 1)}, true},
		{"only untrusted fact", eq1, facts{untrusted(1)}, false},
		{"fact without trust", eq1, facts{{Field: "f", Value: 1}}, false},
		{"untrusted contradiction ignored", eq1, facts{fact("f", 1), untrusted(2), untrusted(nil)}, true},

		{"unavailable", eq1, facts{unavailable}, false},
		{"unavailable beside good", eq1, facts{fact("f", 1), unavailable}, false},
		{"nil value", preds{pred("f", "ne", 1)}, facts{fact("f", nil)}, false},
		{"nil beside good", preds{pred("f", "exists", nil)}, facts{fact("f", 1), fact("f", nil)}, false},
		{"untrusted unavailable ignored", eq1, facts{fact("f", 1), {Field: "f", Unavailable: true, SourceTrust: domain.TrustUntrustedText}}, true},

		{"multi all satisfy", preds{pred("f", "gt", 1)}, facts{fact("f", 2), fact("f", 3)}, true},
		{"multi one fails", preds{pred("f", "gt", 1)}, facts{fact("f", 2), fact("f", 1)}, false},
		{"multi one mismatched", preds{pred("f", "ne", 1)}, facts{fact("f", 2), fact("f", "x")}, false},

		{"prefix on predicate", preds{pred("evidence.disk.usedPercent", "eq", 1)}, facts{fact("disk.usedPercent", 1)}, true},
		{"prefix on fact", preds{pred("disk.usedPercent", "eq", 1)}, facts{fact("evidence.disk.usedPercent", 1)}, true},
		{"case and space", preds{pred(" Evidence.Disk.UsedPercent ", "eq", 1)}, facts{fact("\tEVIDENCE.disk.usedpercent", 1)}, true},
		{"one prefix stripped", preds{pred("f", "eq", 1)}, facts{fact("evidence.evidence.f", 1)}, false},
		{"no partial match", preds{pred("disk", "eq", 1)}, facts{fact("disk.usedPercent", 1)}, false},
	}
	for _, tc := range group {
		t.Run(tc.name, func(t *testing.T) {
			if got := EvaluatePredicates(PredicateGroup{All: tc.preds}, tc.facts); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseRejectsDecoderBypasses(t *testing.T) {
	raw, err := os.ReadFile("../../runbooks/stateless-systemd-restart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	replace := func(old, repl string) string {
		if !strings.Contains(doc, old) {
			t.Fatalf("fixture lost %q", old)
		}
		return strings.Replace(doc, old, repl, 1)
	}
	cases := map[string]string{
		"merge key panic": "? [a]\n: 1\n<<: {}\n",
		"negative float":  replace("leaseDurationSeconds: 90", "leaseDurationSeconds: -0.9"),
		"truncated float": replace("approvalTimeoutSeconds: 1800", "approvalTimeoutSeconds: 1800.9"),
		"binary name":     replace("name: stateless-systemd-restart", "name: !!binary /w=="),
	}
	for _, alias := range []string{"ssh.service", "sshd.socket", "docker.socket", "sshd@x.service"} {
		cases[alias] = replace("allowNames: [aegis-sample.service]", "allowNames: ["+alias+"]")
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); !errors.Is(err, ErrValidation) {
			t.Errorf("%s: got %v, want ErrValidation", name, err)
		}
	}
}
