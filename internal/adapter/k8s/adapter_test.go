package k8s

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

type fakeRunner struct {
	calls [][]string
	out   map[string][]byte
}

func (f *fakeRunner) Run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if len(args) == 0 {
		return nil, errors.New("missing args")
	}
	b, ok := f.out[args[0]+" "+args[1]]
	if !ok {
		return nil, nil
	}
	return b, nil
}

const podsFixture = `{"apiVersion":"v1","kind":"PodList","items":[
 {"metadata":{"name":"crash","namespace":"apps"},"status":{"phase":"Running","containerStatuses":[{"name":"web","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
 {"metadata":{"name":"oom","namespace":"apps"},"status":{"phase":"Running","containerStatuses":[{"name":"worker","lastState":{"terminated":{"reason":"OOMKilled"}}}]}},
 {"metadata":{"name":"pull","namespace":"apps"},"status":{"phase":"Pending","containerStatuses":[{"name":"web","state":{"waiting":{"reason":"ErrImagePull"}}}]}}
]}`
const nodesFixture = `{"apiVersion":"v1","kind":"NodeList","items":[{"metadata":{"name":"node-a"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`
const eventsFixture = `{"apiVersion":"v1","kind":"EventList","items":[{"metadata":{"namespace":"apps"},"involvedObject":{"name":"pull"},"reason":"FailedScheduling","message":"0/1 nodes are available"}]}`
const deploymentsFixture = `{"apiVersion":"apps/v1","kind":"DeploymentList","items":[{"metadata":{"name":"api","namespace":"apps"},"status":{"unavailableReplicas":2}}]}`

func TestProbeRejectsNonR0BeforeRunner(t *testing.T) {
	runner := &fakeRunner{}
	a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod"}}, runner)
	_, err := a.Probe(context.Background(), domain.ProbeRequest{TargetRef: "prod", ProbeKind: "k8s_pod", Risk: domain.RiskR1})
	if err == nil || len(runner.calls) != 0 {
		t.Fatalf("expected early R0 rejection, err=%v calls=%v", err, runner.calls)
	}
}

func TestProbeRejectsNamespacesOutsideAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name, kind, ref string
		params          map[string]string
	}{
		{"pod", "k8s_pod", "prod", map[string]string{"namespace": "other"}},
		{"deployment", "k8s_deployment", "prod", map[string]string{"namespace": "other"}},
		{"event", "k8s_event", "prod", map[string]string{"namespace": "other"}},
		{"node with namespace", "k8s_node", "prod", map[string]string{"namespace": "other"}},
		{"logs", "k8s_logs", "prod", map[string]string{"namespace": "other", "pod": "pod-a", "container": "web"}},
		{"resource reference", "k8s_pod", "k8s:pod/prod/other/pod-a", nil},
		{"inconsistent reference", "k8s_pod", "k8s:pod/prod/other/pod-a", map[string]string{"namespace": "apps"}},
		{"omitted namespace", "k8s_pod", "prod", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{}
			a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod", Namespaces: []string{"apps"}}}, runner)
			_, err := a.Probe(context.Background(), domain.ProbeRequest{
				TargetRef: tc.ref, ProbeKind: tc.kind, Risk: domain.RiskR0, Params: tc.params,
			})
			if err == nil || len(runner.calls) != 0 {
				t.Fatalf("expected namespace rejection before runner, err=%v calls=%v", err, runner.calls)
			}
		})
	}
}

func TestProbeUsesAllowedNamespaceAndPreservesClusterNodeRead(t *testing.T) {
	runner := &fakeRunner{out: map[string][]byte{"get pods": []byte(podsFixture), "get nodes": []byte(nodesFixture)}}
	a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod", Namespaces: []string{"apps"}}}, runner)
	for _, req := range []domain.ProbeRequest{
		{TargetRef: "prod", ProbeKind: "k8s_pod", Risk: domain.RiskR0, Params: map[string]string{"namespace": "apps"}},
		{TargetRef: "k8s:pod/prod/apps/api.v2", ProbeKind: "k8s_pod", Risk: domain.RiskR0},
		{TargetRef: "prod", ProbeKind: "k8s_node", Risk: domain.RiskR0},
	} {
		result, err := a.Probe(context.Background(), req)
		if err != nil || len(result.Facts) == 0 {
			t.Fatalf("expected facts from %s, result=%+v err=%v", req.TargetRef, result, err)
		}
	}
	want := [][]string{{"get", "pods", "-o", "json", "-n", "apps"}, {"get", "pods", "-o", "json", "-n", "apps"}, {"get", "nodes", "-o", "json"}}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("kubectl calls = %v, want %v", runner.calls, want)
	}
}

func TestProbeRejectsInvalidNamesBeforeRunner(t *testing.T) {
	for _, tc := range []struct{ kind, field, name string }{
		{"k8s_pod", "namespace", ""},
		{"k8s_pod", "namespace", "--all-namespaces"},
		{"k8s_logs", "pod", "--follow"},
		{"k8s_logs", "pod", "pod..name"},
		{"k8s_logs", "container", "web other"},
		{"k8s_deployment", "deployment", "../other"},
	} {
		t.Run(tc.field+"/"+tc.name, func(t *testing.T) {
			runner := &fakeRunner{}
			a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod"}}, runner)
			params := map[string]string{"namespace": "apps", "pod": "pod-a", "container": "web"}
			params[tc.field] = tc.name
			_, err := a.Probe(context.Background(), domain.ProbeRequest{
				TargetRef: "prod", ProbeKind: tc.kind, Risk: domain.RiskR0, Params: params,
			})
			if err == nil || len(runner.calls) != 0 {
				t.Fatalf("expected invalid %s rejection before runner, err=%v calls=%v", tc.field, err, runner.calls)
			}
		})
	}
}

func TestDefaultRunnerRejectsWriteSubcommands(t *testing.T) {
	for _, cmd := range []string{"exec", "apply", "delete", "patch", "scale", "rollout", "replace"} {
		if _, err := (commandRunner{}).Run(context.Background(), cmd, "pods"); err == nil {
			t.Errorf("%s unexpectedly allowed", cmd)
		}
	}
	for _, cmd := range []string{"get", "describe", "logs"} {
		if _, err := (commandRunner{}).Run(context.Background(), cmd, "--help"); err == nil { // kubectl may be absent; whitelist is validated before execution.
			continue
		} else if strings.Contains(err.Error(), "not allowed") {
			t.Errorf("%s unexpectedly blocked: %v", cmd, err)
		}
	}
}

func TestAnalyzeClusterJSONRecognizesKubernetesFaults(t *testing.T) {
	facts := AnalyzeClusterJSON([]byte(podsFixture), []byte(nodesFixture), []byte(eventsFixture), []byte(deploymentsFixture), "prod", time.Unix(1, 0))
	got := map[string]bool{}
	for _, f := range facts {
		got[f.Field] = true
		if f.SourceTrust != domain.TrustAuthenticatedProbe {
			t.Errorf("fact %s has trust %q", f.Field, f.SourceTrust)
		}
		if f.FactID == "" || f.TargetRef != "prod" {
			t.Errorf("incomplete provenance: %+v", f)
		}
	}
	for _, field := range []string{"k8s.pod.crash_loop_back_off", "k8s.pod.oom_killed", "k8s.pod.image_pull_back_off", "k8s.pod.pending", "k8s.pod.unschedulable", "k8s.node.not_ready", "k8s.deployment.unavailable_replicas"} {
		if !got[field] {
			t.Errorf("missing fact %s", field)
		}
	}
}

func TestFetchRedactedLogsBoundsAndRedacts(t *testing.T) {
	logs := []byte("Authorization: Bearer abc.def-ghi\npassword=hunter2 api_key=secret\naws=AKIA1234567890ABCDEF\n-----BEGIN RSA PRIVATE KEY-----\nprivate-material\n-----END RSA PRIVATE KEY-----\n")
	runner := &fakeRunner{out: map[string][]byte{"logs pod-a": logs}}
	a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod"}}, runner)
	got, err := a.FetchRedactedLogs(context.Background(), "prod", "apps", "pod-a", "web")
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, secret := range []string{"abc.def-ghi", "hunter2", "api_key=secret", "AKIA1234567890ABCDEF", "private-material"} {
		if strings.Contains(text, secret) {
			t.Errorf("secret %q was not redacted: %s", secret, text)
		}
	}
	if !strings.Contains(text, "Bearer [REDACTED]") || !strings.Contains(text, "password=[REDACTED]") {
		t.Errorf("expected redaction markers, got %q", text)
	}
	call := runner.calls[0]
	if !contains(call, "--tail=80") || !contains(call, "--limit-bytes=16384") {
		t.Fatalf("missing bounded log flags in %v", call)
	}
}

func TestFetchRedactedLogsRejectsInvalidScopeBeforeRunner(t *testing.T) {
	for _, tc := range []struct{ name, namespace, pod, container string }{
		{"unauthorized namespace", "other", "pod-a", "web"},
		{"injected pod flag", "apps", "--follow", "web"},
		{"invalid namespace", "apps/../other", "pod-a", "web"},
		{"invalid container", "apps", "pod-a", "web\nother"},
		{"empty namespace", "", "pod-a", "web"},
		{"empty pod", "apps", "", "web"},
		{"empty container", "apps", "pod-a", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{}
			a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod", Namespaces: []string{"apps"}}}, runner)
			_, err := a.FetchRedactedLogs(context.Background(), "prod", tc.namespace, tc.pod, tc.container)
			if err == nil || len(runner.calls) != 0 {
				t.Fatalf("expected rejection before runner, err=%v calls=%v", err, runner.calls)
			}
		})
	}
}

func TestDiscoverUsesOnlyConfiguredNamespaces(t *testing.T) {
	runner := &fakeRunner{out: map[string][]byte{
		"get nodes":       []byte(`{"items":[{"metadata":{"name":"node-a"}}]}`),
		"get deployments": []byte(`{"items":[{"metadata":{"name":"web","namespace":"apps"}}]}`),
		"get pods":        []byte(`{"items":[{"metadata":{"name":"a","namespace":"apps"}},{"metadata":{"name":"b","namespace":"jobs"}},{"metadata":{"name":"c","namespace":"other"}}]}`),
	}}
	a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod", Namespaces: []string{"apps", "jobs", "apps"}}}, runner)
	graph, err := a.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := [][]string{
		{"get", "nodes", "-o", "json"},
		{"get", "deployments", "-o", "json", "-n", "apps"},
		{"get", "deployments", "-o", "json", "-n", "jobs"},
		{"get", "pods", "-o", "json", "-n", "apps"},
		{"get", "pods", "-o", "json", "-n", "jobs"},
	}
	if !reflect.DeepEqual(runner.calls, wantCalls) {
		t.Fatalf("kubectl calls = %v, want %v", runner.calls, wantCalls)
	}
	var refs []string
	for _, node := range graph.Nodes {
		refs = append(refs, node.Ref)
	}
	wantRefs := []string{"k8s:cluster/prod", "k8s:node/prod/node-a", "k8s:deployment/prod/apps/web", "k8s:pod/prod/apps/a", "k8s:pod/prod/jobs/b"}
	if !reflect.DeepEqual(refs, wantRefs) {
		t.Fatalf("discovered refs = %v, want %v", refs, wantRefs)
	}
}

func TestDiscoverRejectsInvalidConfiguredNamespace(t *testing.T) {
	runner := &fakeRunner{}
	a := NewAdapter([]domain.K8sTargetCfg{{Name: "prod", Namespaces: []string{"apps", ""}}}, runner)
	_, err := a.Discover(context.Background())
	if err == nil || len(runner.calls) != 0 {
		t.Fatalf("expected invalid namespace rejection before runner, err=%v calls=%v", err, runner.calls)
	}
}

func TestDiscoverBuildsOwnerAndNodeEdges(t *testing.T) {
	runner := &fakeRunner{out: map[string][]byte{
		"get nodes":       []byte(`{"items":[{"metadata":{"name":"node-1"}}]}`),
		"get deployments": []byte(`{"items":[{"metadata":{"name":"web","namespace":"apps"}}]}`),
		"get pods":        []byte(`{"items":[{"metadata":{"name":"web-abc","namespace":"apps","ownerReferences":[{"kind":"ReplicaSet","name":"web-rs"}]},"spec":{"nodeName":"node-1"}}]}`),
	}}
	graph, err := NewAdapter([]domain.K8sTargetCfg{{Name: "prod"}}, runner).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantEdges := map[string]bool{
		"k8s:cluster/prod->k8s:node/prod/node-1:member_of":                true,
		"k8s:replicaset/prod/apps/web-rs->k8s:pod/prod/apps/web-abc:owns": true,
		"k8s:node/prod/node-1->k8s:pod/prod/apps/web-abc:runs_on":         true,
	}
	for _, e := range graph.Edges {
		delete(wantEdges, e.Src+"->"+e.Dst+":"+e.Rel)
	}
	for edge := range wantEdges {
		t.Errorf("missing graph edge %s", edge)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
