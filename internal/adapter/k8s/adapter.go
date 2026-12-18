package k8s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// KubectlRunner is the only command execution seam used by Adapter.
type KubectlRunner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

type commandRunner struct{}

const maxCommandStdout = 2 << 20

var errStdoutLimit = errors.New("kubectl stdout exceeds 2 MiB")

var readOnlyCommands = map[string]struct{}{"get": {}, "describe": {}, "logs": {}}

func (commandRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("kubectl command is required")
	}
	if _, ok := readOnlyCommands[args[0]]; !ok {
		return nil, fmt.Errorf("kubectl subcommand %q is not allowed", args[0])
	}
	cmd := exec.CommandContext(ctx, "kubectl", args...)
	// A descendant can keep stderr open after the command exits.
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr stderrPrefix
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()

	output, readErr := io.ReadAll(io.LimitReader(stdout, maxCommandStdout))
	if readErr == nil && len(output) == maxCommandStdout {
		// Check for overflow without retaining any bytes past the limit.
		var extra [1]byte
		_, readErr = io.ReadFull(stdout, extra[:])
		switch readErr {
		case io.EOF:
			readErr = nil
		case nil:
			readErr = errStdoutLimit
		}
	}
	if readErr != nil {
		_ = stdout.Close()
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if err := ctx.Err(); err != nil {
		return output, err
	}
	if readErr != nil {
		return output, readErr
	}
	if exitErr, ok := waitErr.(*exec.ExitError); ok {
		exitErr.Stderr = stderr
	}
	return output, waitErr
}

type stderrPrefix []byte

func (s *stderrPrefix) Write(p []byte) (int, error) {
	const maxStderr = 64 << 10
	*s = append(*s, p[:min(len(p), maxStderr-len(*s))]...)
	return len(p), nil
}

// Adapter provides strictly read-only Kubernetes discovery and probing.
type Adapter struct {
	clusters []domain.K8sTargetCfg
	runner   KubectlRunner
}

func NewAdapter(clusters []domain.K8sTargetCfg, runner KubectlRunner) *Adapter {
	if runner == nil {
		runner = commandRunner{}
	}
	clusters = slices.Clone(clusters)
	for i := range clusters {
		namespaces := slices.Clone(clusters[i].Namespaces)
		seen := make(map[string]struct{}, len(namespaces))
		unique := namespaces[:0]
		for _, namespace := range namespaces {
			if _, exists := seen[namespace]; exists {
				continue
			}
			seen[namespace] = struct{}{}
			unique = append(unique, namespace)
		}
		clusters[i].Namespaces = unique
	}
	return &Adapter{clusters: clusters, runner: runner}
}

func (a *Adapter) Plane() domain.Plane { return domain.PlaneK8s }

func (a *Adapter) kubectl(ctx context.Context, cluster domain.K8sTargetCfg, args ...string) ([]byte, error) {
	commandArgs := append([]string(nil), args...)
	if cluster.Kubeconfig != "" {
		commandArgs = append(commandArgs, "--kubeconfig", cluster.Kubeconfig)
	}
	if cluster.Context != "" {
		commandArgs = append(commandArgs, "--context", cluster.Context)
	}
	return a.runner.Run(ctx, commandArgs...)
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	dnsSubdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

func validateName(field, name string) error {
	pattern, maxLength := dnsSubdomain, 253
	if field == "namespace" || field == "container" {
		pattern, maxLength = dnsLabel, 63
	}
	if len(name) > maxLength || !pattern.MatchString(name) {
		return fmt.Errorf("invalid kubernetes %s %q", field, name)
	}
	return nil
}

func probeNamespace(cluster domain.K8sTargetCfg, ref, namespace string, namespaced bool) (string, error) {
	parts := strings.Split(strings.TrimPrefix(ref, "k8s:"), "/")
	if len(parts) > 1 && (parts[0] == "pod" || parts[0] == "deployment") && len(parts) != 4 {
		return "", fmt.Errorf("invalid kubernetes %s reference %q", parts[0], ref)
	}
	if len(parts) == 4 {
		refNamespace := parts[2]
		if err := validateName("namespace", refNamespace); err != nil {
			return "", err
		}
		if err := validateName(parts[0], parts[3]); err != nil {
			return "", err
		}
		if namespace != "" && namespace != refNamespace {
			return "", fmt.Errorf("requested kubernetes namespace %q does not match target namespace %q", namespace, refNamespace)
		}
		namespace = refNamespace
	}
	if len(cluster.Namespaces) != 0 {
		if namespaced && namespace == "" {
			return "", fmt.Errorf("kubernetes namespace is required for cluster %q", cluster.Name)
		}
		if namespace != "" && !slices.Contains(cluster.Namespaces, namespace) {
			return "", fmt.Errorf("kubernetes namespace %q is not allowed for cluster %q", namespace, cluster.Name)
		}
	}
	return namespace, nil
}

func (a *Adapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	if req.Risk != domain.RiskR0 {
		return domain.ProbeResult{}, fmt.Errorf("kubernetes probe risk must be R0, got %q", req.Risk)
	}
	if req.Plane != "" && req.Plane != domain.PlaneK8s {
		return domain.ProbeResult{}, fmt.Errorf("probe plane must be k8s, got %q", req.Plane)
	}
	for _, field := range []string{"namespace", "pod", "container", "deployment"} {
		if name, supplied := req.Params[field]; supplied {
			if err := validateName(field, name); err != nil {
				return domain.ProbeResult{}, err
			}
		}
	}
	if req.ProbeKind == "k8s_logs" {
		snapshot, err := a.FetchRedactedLogs(ctx, req.TargetRef, req.Params["namespace"], req.Params["pod"], req.Params["container"])
		if err != nil {
			return domain.ProbeResult{}, err
		}
		return domain.ProbeResult{RawSnapshot: snapshot, ObservedAt: time.Now().UTC()}, nil
	}
	resource := map[string]string{"k8s_pod": "pods", "k8s_node": "nodes", "k8s_deployment": "deployments", "k8s_event": "events"}[req.ProbeKind]
	if resource == "" {
		return domain.ProbeResult{}, fmt.Errorf("unsupported kubernetes probe kind %q", req.ProbeKind)
	}
	cluster, err := a.clusterFor(req.TargetRef)
	if err != nil {
		return domain.ProbeResult{}, err
	}
	namespace, err := probeNamespace(cluster, req.TargetRef, req.Params["namespace"], resource != "nodes")
	if err != nil {
		return domain.ProbeResult{}, err
	}
	args := []string{"get", resource, "-o", "json"}
	if namespace != "" && resource != "nodes" {
		args = append(args, "-n", namespace)
	}
	out, err := a.kubectl(ctx, cluster, args...)
	if err != nil {
		return domain.ProbeResult{}, err
	}
	now := time.Now().UTC()
	var pods, nodes, events, deployments []byte
	switch resource {
	case "pods":
		pods = out
	case "nodes":
		nodes = out
	case "events":
		events = out
	case "deployments":
		deployments = out
	}
	facts := AnalyzeClusterJSON(pods, nodes, events, deployments, req.TargetRef, now)
	return domain.ProbeResult{Facts: facts, RawSnapshot: out, ObservedAt: now}, nil
}

func (a *Adapter) clusterFor(ref string) (domain.K8sTargetCfg, error) {
	name := strings.TrimPrefix(ref, "k8s:")
	parts := strings.Split(name, "/")
	if len(parts) > 1 {
		// Resource references are k8s:{kind}/{cluster}/{namespace?}/{name}.
		name = parts[1]
	}
	for _, c := range a.clusters {
		if c.Name == name || ref == c.Name {
			return c, nil
		}
	}
	if len(a.clusters) == 1 && (ref == "" || ref == "k8s") {
		return a.clusters[0], nil
	}
	return domain.K8sTargetCfg{}, fmt.Errorf("unknown kubernetes target %q", ref)
}

func (a *Adapter) Discover(ctx context.Context) (domain.ResourceGraph, error) {
	g := domain.ResourceGraph{}
	now := time.Now().UTC()
	for _, cluster := range a.clusters {
		for _, namespace := range cluster.Namespaces {
			if err := validateName("namespace", namespace); err != nil {
				return domain.ResourceGraph{}, fmt.Errorf("discover cluster %q: %w", cluster.Name, err)
			}
		}
		clusterRef := "k8s:cluster/" + cluster.Name
		g.Nodes = append(g.Nodes, domain.ResourceNode{Ref: clusterRef, Plane: domain.PlaneK8s, Kind: "cluster", UpdatedAt: now})
		for _, spec := range []struct{ resource, kind string }{{"nodes", "node"}, {"deployments", "deployment"}, {"pods", "pod"}} {
			items, err := a.discoverObjects(ctx, cluster, spec.resource)
			if err != nil {
				return domain.ResourceGraph{}, err
			}
			for _, item := range items {
				ref := resourceRef(cluster.Name, spec.kind, item.Metadata.Namespace, item.Metadata.Name)
				labels := item.Metadata.Labels
				g.Nodes = append(g.Nodes, domain.ResourceNode{Ref: ref, Plane: domain.PlaneK8s, Kind: spec.kind, Labels: labels, UpdatedAt: now})
				if spec.kind == "node" {
					g.Edges = append(g.Edges, domain.ResourceEdge{Src: clusterRef, Dst: ref, Rel: "member_of"})
				}
				for _, owner := range item.Metadata.OwnerReferences {
					ownerKind := strings.ToLower(owner.Kind)
					ownerRef := resourceRef(cluster.Name, ownerKind, item.Metadata.Namespace, owner.Name)
					g.Edges = append(g.Edges, domain.ResourceEdge{Src: ownerRef, Dst: ref, Rel: "owns"})
				}
				if spec.kind == "pod" && item.Spec.NodeName != "" {
					nodeRef := resourceRef(cluster.Name, "node", "", item.Spec.NodeName)
					g.Edges = append(g.Edges, domain.ResourceEdge{Src: nodeRef, Dst: ref, Rel: "runs_on"})
				}
			}
		}
	}
	return g, nil
}

func (a *Adapter) discoverObjects(ctx context.Context, cluster domain.K8sTargetCfg, resource string) ([]kubeObject, error) {
	namespaces := cluster.Namespaces
	if resource == "nodes" || len(namespaces) == 0 {
		namespaces = []string{""}
	}
	var items []kubeObject
	for _, namespace := range namespaces {
		args := []string{"get", resource, "-o", "json"}
		if namespace != "" {
			args = append(args, "-n", namespace)
		}
		out, err := a.kubectl(ctx, cluster, args...)
		if err != nil {
			return nil, fmt.Errorf("discover %s in cluster %q namespace %q: %w", resource, cluster.Name, namespace, err)
		}
		var list objectList
		if err := json.Unmarshal(out, &list); err != nil {
			return nil, fmt.Errorf("decode %s in cluster %q namespace %q: %w", resource, cluster.Name, namespace, err)
		}
		for _, item := range list.Items {
			if namespace == "" || item.Metadata.Namespace == namespace {
				items = append(items, item)
			}
		}
	}
	return items, nil
}

func resourceRef(cluster, kind, namespace, name string) string {
	if namespace == "" {
		return fmt.Sprintf("k8s:%s/%s/%s", kind, cluster, name)
	}
	return fmt.Sprintf("k8s:%s/%s/%s/%s", kind, cluster, namespace, name)
}

type objectList struct {
	Items []kubeObject `json:"items"`
}
type kubeObject struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status json.RawMessage `json:"status"`
}

// AnalyzeClusterJSON converts Kubernetes API list JSON into stable, authenticated facts.
func AnalyzeClusterJSON(podsJSON, nodesJSON, eventsJSON, deploymentsJSON []byte, targetRef string, now time.Time) []domain.EvidenceFact {
	var facts []domain.EvidenceFact
	add := func(field, value, identity string) {
		h := sha256.Sum256([]byte(targetRef + "\x00" + identity + "\x00" + field + "\x00" + value))
		facts = append(facts, domain.EvidenceFact{FactID: hex.EncodeToString(h[:]), Field: field, Value: value, SourceTrust: domain.TrustAuthenticatedProbe, Collector: "kubernetes_analyzer", TargetRef: targetRef, ObservedAt: now})
	}
	var events struct {
		Items []struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			InvolvedObject struct {
				Name string `json:"name"`
			} `json:"involvedObject"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"items"`
	}
	_ = json.Unmarshal(eventsJSON, &events)
	unschedulable := map[string]bool{}
	for _, e := range events.Items {
		if e.Reason == "FailedScheduling" || strings.EqualFold(e.Reason, "Unschedulable") || strings.Contains(strings.ToLower(e.Message), "unschedulable") {
			unschedulable[e.Metadata.Namespace+"/"+e.InvolvedObject.Name] = true
		}
	}
	var pods objectList
	_ = json.Unmarshal(podsJSON, &pods)
	for _, p := range pods.Items {
		var status struct {
			Phase             string `json:"phase"`
			ContainerStatuses []struct {
				Name  string `json:"name"`
				State struct {
					Waiting struct {
						Reason string `json:"reason"`
					} `json:"waiting"`
					Terminated struct {
						Reason string `json:"reason"`
					} `json:"terminated"`
				} `json:"state"`
				LastState struct {
					Terminated struct {
						Reason string `json:"reason"`
					} `json:"terminated"`
				} `json:"lastState"`
			} `json:"containerStatuses"`
		}
		_ = json.Unmarshal(p.Status, &status)
		identity := p.Metadata.Namespace + "/" + p.Metadata.Name
		if status.Phase == "Pending" {
			add("k8s.pod.pending", identity, identity)
		}
		if unschedulable[identity] {
			add("k8s.pod.unschedulable", identity, identity)
		}
		for _, cs := range status.ContainerStatuses {
			reason := cs.State.Waiting.Reason
			if reason == "" {
				reason = cs.State.Terminated.Reason
			}
			if reason == "" {
				reason = cs.LastState.Terminated.Reason
			}
			switch reason {
			case "CrashLoopBackOff":
				add("k8s.pod.crash_loop_back_off", identity+"/"+cs.Name, identity+"/"+cs.Name)
			case "OOMKilled":
				add("k8s.pod.oom_killed", identity+"/"+cs.Name, identity+"/"+cs.Name)
			case "ImagePullBackOff", "ErrImagePull":
				add("k8s.pod.image_pull_back_off", identity+"/"+cs.Name, identity+"/"+cs.Name)
			}
		}
	}
	var nodes objectList
	_ = json.Unmarshal(nodesJSON, &nodes)
	for _, n := range nodes.Items {
		var s struct {
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		}
		_ = json.Unmarshal(n.Status, &s)
		for _, c := range s.Conditions {
			if c.Type == "Ready" && c.Status != "True" {
				add("k8s.node.not_ready", n.Metadata.Name, n.Metadata.Name)
				break
			}
		}
	}
	var deployments objectList
	_ = json.Unmarshal(deploymentsJSON, &deployments)
	for _, d := range deployments.Items {
		var s struct {
			UnavailableReplicas int `json:"unavailableReplicas"`
		}
		_ = json.Unmarshal(d.Status, &s)
		if s.UnavailableReplicas > 0 {
			add("k8s.deployment.unavailable_replicas", d.Metadata.Namespace+"/"+d.Metadata.Name, d.Metadata.Namespace+"/"+d.Metadata.Name)
		}
	}
	return facts
}

var redactionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(?i)(password\s*=\s*)[^\s,;]+`),
	regexp.MustCompile(`(?i)(api_key\s*=\s*)[^\s,;]+`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`),
}

// FetchRedactedLogs fetches bounded logs and redacts credential material before returning bytes.
func (a *Adapter) FetchRedactedLogs(ctx context.Context, targetRef, namespace, pod, container string) ([]byte, error) {
	for _, param := range []struct{ field, name string }{{"namespace", namespace}, {"pod", pod}, {"container", container}} {
		if err := validateName(param.field, param.name); err != nil {
			return nil, err
		}
	}
	cluster, err := a.clusterFor(targetRef)
	if err != nil {
		return nil, err
	}
	if _, err := probeNamespace(cluster, targetRef, namespace, true); err != nil {
		return nil, err
	}
	args := []string{"logs", pod, "--tail=80", "--limit-bytes=16384", "-n", namespace, "-c", container}
	out, err := a.kubectl(ctx, cluster, args...)
	if err != nil {
		return nil, err
	}
	for _, re := range redactionPatterns {
		switch re {
		case redactionPatterns[0]:
			out = re.ReplaceAll(out, []byte("${1}[REDACTED]"))
		case redactionPatterns[1], redactionPatterns[2]:
			out = re.ReplaceAll(out, []byte("${1}[REDACTED]"))
		default:
			out = re.ReplaceAll(out, []byte("[REDACTED]"))
		}
	}
	return out, nil
}

var _ domain.TargetAdapter = (*Adapter)(nil)
