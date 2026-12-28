package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/magele758/aegisfleet/internal/app"
	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
)

const (
	demoServiceHost        = "linux-node-a"
	demoStorageHost        = "linux-node-b"
	demoCluster            = "cluster-readonly"
	demoApprovalID         = "inc-demo-approval"
	demoApprovalTicket     = "tkt-demo-approval"
	demoRunbookID          = "stateless-systemd-restart"
	demoRunbookVersion     = "1.0.0"
	demoSampleUnit         = "aegis-sample.service"
	demoApprovalTTL        = 30 * time.Minute
	demoSystemdRunbookYAML = `apiVersion: aegisfleet.io/v1
kind: RunbookPolicy
metadata:
  name: stateless-systemd-restart
  version: "1.0.0"
  plane: host
spec:
  autonomyCeiling: L3
  risk: R1
  dispatchTarget: RUNBOOK_AUTO
  when:
    all:
      - { field: evidence.unit.kind, op: eq, value: systemd, source_trust: authenticated_probe }
      - { field: evidence.unit.activeState, op: in, value: [failed, inactive], source_trust: authenticated_probe }
      - { field: evidence.unit.restartsIn600s, op: lt, value: 3, source_trust: authenticated_probe }
      - field: evidence.unit.name
        op: not-in
        value: &coreDenied
          - sshd
          - sshd.service
          - tailscaled
          - tailscaled.service
          - docker
          - docker.service
          - kubelet
          - kubelet.service
          - containerd
          - containerd.service
          - aegisfleet-controller
          - aegisfleet-controller.service
          - aegisfleet
          - aegisfleet.service
        source_trust: authenticated_probe
      - { field: target.role, op: not-in, value: [control-plane-hub], source_trust: authenticated_probe }
  gates:
    leaseDurationSeconds: 90
    renewEverySeconds: 30
    minSilenceSeconds: 600
    verifyStableWindowSeconds: 180
    approvalTimeoutSeconds: 1800
  actions:
    - kind: RestartAllowlistedUnit
      allowNames: [aegis-sample.service]
      denyNames: *coreDenied
  postCheck:
    all:
      - { field: evidence.unit.activeState, op: eq, value: active, source_trust: authenticated_probe }
    windowSeconds: 180
  rollback:
    kind: StopAllowlistedUnit
`
)

func demo(ctx context.Context, listen string, stdout io.Writer) (err error) {
	if ctx.Err() != nil {
		return nil
	}
	host, port, err := net.SplitHostPort(listen)
	if host == "localhost" {
		host = "127.0.0.1"
	}
	if err != nil || port == "" || !net.ParseIP(host).IsLoopback() {
		return errors.New("--listen must use a loopback address and port, such as 127.0.0.1:8787")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("listen for demo: %w", err)
	}
	defer listener.Close()

	dir, err := os.MkdirTemp("", "aegisfleet-demo-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	runbooksDir := filepath.Join(dir, "runbooks")
	if err := os.Mkdir(runbooksDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(runbooksDir, demoRunbookID+".yaml"), []byte(demoSystemdRunbookYAML), 0o600); err != nil {
		return err
	}
	cfg := domain.AegisConfig{
		HubID: "hub-demo", DBPath: filepath.Join(dir, "demo.db"), PolicyPath: filepath.Join(dir, "demo.cedar"),
		Hosts: []domain.HostTargetCfg{
			{Name: demoServiceHost, SSHHost: demoServiceHost + ".invalid", Role: "tailscale-linux-nodes", SystemdUnits: []string{demoSampleUnit}},
			{Name: demoStorageHost, SSHHost: demoStorageHost + ".invalid", Role: "tailscale-linux-nodes", DockerNames: []string{"example-worker"}},
		},
		Clusters: []domain.K8sTargetCfg{{Name: demoCluster, Context: "readonly-ctx", Namespaces: []string{"default"}}},
		Remediation: domain.RemediationCfg{
			Enabled:     true,
			RunbooksDir: runbooksDir,
			Allowlists: []domain.TargetRunbookAllowlist{{
				TargetRef: demoServiceHost, RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion, MaxAutonomy: domain.AutonomyL2,
			}},
		},
	}
	// Embed a deny-all write policy so the preview works from any directory.
	if err := os.WriteFile(cfg.PolicyPath, []byte("forbid(principal, action, resource);\n"), 0o600); err != nil {
		return err
	}
	mutator := demoMutator{}
	plane, err := app.New(cfg, app.WithVersion(version),
		app.WithHostAdapter(demoAdapter(domain.PlaneHost)), app.WithK8sAdapter(demoAdapter(domain.PlaneK8s)),
		app.WithHostMutator(mutator),
		app.WithExecutorConfig(execute.Config{
			VerifyWindowR1: 20 * time.Millisecond, VerifyWindowR2: 30 * time.Millisecond, VerifyPollInterval: 10 * time.Millisecond,
		}),
		app.WithDispatchers(demoDispatcher(dispatch.ChannelFeishu), demoDispatcher(dispatch.ChannelPlannotator)),
	)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	if err := seedDemo(ctx, plane, mutator, time.Now().UTC()); err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return nil
		}
		return fmt.Errorf("seed demo: %w", err)
	}
	if _, err := fmt.Fprintf(stdout, "AegisFleet demo console: http://%s/\n", listener.Addr()); err != nil {
		return err
	}

	requestCtx, cancelRequests := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelRequests()
	server := &http.Server{
		Handler:           plane.Handler(),
		BaseContext:       func(net.Listener) context.Context { return requestCtx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	select {
	case err := <-served:
		return errors.Join(err, server.Close())
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			cancelRequests()
			return errors.Join(err, server.Close())
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

type demoFault struct {
	id, target, trigger, symptom, summary, component string
	cause, alternative, channel                      string
	plane                                            domain.Plane
	risk                                             domain.RiskTier
	state                                            domain.IncidentState
	age                                              time.Duration
}

func seedDemo(ctx context.Context, plane *app.ControlPlane, mutator demoMutator, now time.Time) error {
	faults := []demoFault{
		{
			id: "inc-demo-service", target: demoServiceHost, plane: domain.PlaneHost,
			trigger: "Service health alert", symptom: "systemd-failure", component: "example-app.service",
			summary: "Example API stopped serving requests after a restart.",
			cause:   "The service exited before it registered its health endpoint.", alternative: "The health check may be using a stale port.",
			risk: domain.RiskR1, state: domain.StateProposed, channel: dispatch.ChannelFeishu, age: 8 * time.Minute,
		},
		{
			id: "inc-demo-pod", target: demoCluster, plane: domain.PlaneK8s,
			trigger: "Cluster workload alert", symptom: "k8s-pod-crash-loop-back-off", component: "example-api",
			summary: "A pod entered CrashLoopBackOff and needs a workload owner.",
			cause:   "The latest rollout may be missing its runtime configuration.", alternative: "The pod may be exceeding its memory limit.",
			risk: domain.RiskR2, state: domain.StateEscalated, channel: dispatch.ChannelPlannotator, age: 27 * time.Minute,
		},
		{
			id: "inc-demo-storage", target: demoStorageHost, plane: domain.PlaneHost,
			trigger: "Disk usage alert", symptom: "disk", component: "example-worker",
			summary: "Disk usage returned below the warning threshold after a batch finished.",
			cause:   "Temporary batch files filled the volume while the job ran.", alternative: "An old log rotation might have contributed to storage pressure.",
			risk: domain.RiskR0, state: domain.StateResolved, age: 55 * time.Minute,
		},
	}
	for _, fault := range faults {
		if err := seedDemoFault(ctx, plane, fault, now.Add(-fault.age)); err != nil {
			return fmt.Errorf("%s: %w", fault.id, err)
		}
	}
	if err := seedDemoApproval(ctx, plane, mutator, now); err != nil {
		return fmt.Errorf("%s: %w", demoApprovalID, err)
	}
	return nil
}

func seedDemoApproval(ctx context.Context, plane *app.ControlPlane, mutator demoMutator, now time.Time) error {
	store := plane.Store()
	opened := now.Add(-3 * time.Minute)
	payload, err := json.Marshal(map[string]string{
		"trigger": "Service health alert", "symptom": "systemd-failure", "workload": demoSampleUnit,
	})
	if err != nil {
		return err
	}
	_, _, err = store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		IncidentID: demoApprovalID, DedupKey: demoApprovalID, Plane: domain.PlaneHost, PrimaryTargetRef: demoServiceHost,
		AutonomyCeiling: domain.AutonomyL2, Risk: domain.RiskR1, UserVisible: true, OpenedAt: opened,
	}, domain.IncidentEvent{Timestamp: opened, Actor: "ingest", EventType: "opened", PayloadJSON: string(payload)})
	if err != nil {
		return err
	}
	for _, step := range []struct {
		state domain.IncidentState
		actor string
	}{{domain.StateCorrelated, "correlator"}, {domain.StateInvestigating, "diagnoser"}} {
		if _, err := store.Transition(ctx, demoApprovalID, step.state, step.actor, "", "", nil, "", nil); err != nil {
			return err
		}
	}
	summary := "Synthetic systemd unit failed; a bound L2 restart plan is waiting for operator approval."
	ref, _, err := store.PutSnapshot(ctx, demoApprovalID, "demo", []byte(summary))
	if err != nil {
		return err
	}
	action := domain.ActionRequest{
		IncidentID: demoApprovalID, RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion,
		Plane: domain.PlaneHost, TargetRef: demoServiceHost, ActionKind: domain.ActionRestartAllowlistedUnit,
		RollbackKind: domain.RollbackStopUnit, Risk: domain.RiskR1, HubID: "hub-demo",
		Params: map[string]string{"unit": demoSampleUnit}, Idempotent: true,
	}
	plan, err := mutator.DryRun(ctx, action)
	if err != nil {
		return err
	}
	proposal := domain.Proposal{
		ProposalID: demoApprovalID + "-proposal", IncidentID: demoApprovalID, Summary: summary,
		RecommendedAction: domain.ActionRestartAllowlistedUnit, RecommendedRisk: domain.RiskR1,
		RecommendedLevel: domain.AutonomyL2, DispatchTarget: domain.DispatchHumanTicket,
		DiagnoserMode: diagnose.ModeDeterministicRule, RunbookID: demoRunbookID, RollbackKind: domain.RollbackStopUnit,
		DryRunSummary: plan.Summary, CreatedAt: now, EvidenceHashes: []string{ref},
		Hypotheses: []domain.Hypothesis{
			{ID: "observed", Component: demoSampleUnit, Statement: "The sample unit exited before becoming ready.", Confidence: 0.86, EvidenceIDs: []string{"demo-observation"}, ObservationQuality: "confirmed", Status: "open"},
			{ID: "alternative", Component: demoSampleUnit, Statement: "The health probe may be using a stale unit name.", Confidence: 0.24, EvidenceIDs: []string{}, ObservationQuality: "empty_observation", Status: "open"},
		},
	}
	decision := domain.PolicyDecision{
		AllowExecute: false, DispatchTarget: domain.DispatchHumanTicket, NextState: domain.StateAwaitingApproval,
		ReasonCodes: []domain.ReasonCode{domain.ReasonApprovalRequired},
	}
	rbRecord, err := store.GetRunbook(ctx, demoRunbookID)
	if err != nil {
		return err
	}
	if rbRecord.Digest == "" {
		return fmt.Errorf("missing digest for demo runbook %s", demoRunbookID)
	}
	ticket, err := store.CreateApprovalTicket(ctx, domain.ApprovalTicket{
		TicketID: demoApprovalTicket, IncidentID: demoApprovalID, ProposalID: proposal.ProposalID,
		RunbookID: demoRunbookID, RunbookVersion: demoRunbookVersion, RunbookDigest: rbRecord.Digest, DryRunDigest: plan.Digest,
		ActionKind: domain.ActionRestartAllowlistedUnit, TargetRef: demoServiceHost,
		ParamsJSON: `{"unit":"aegis-sample.service"}`, CreatedAt: now, ExpiresAt: now.Add(demoApprovalTTL),
	})
	if err != nil {
		return err
	}
	approval := ticket.Summary()
	proposed := map[string]any{
		"proposal": proposal, "decision": decision, "runbook_id": demoRunbookID, "runbook_version": demoRunbookVersion,
		"runbook_digest":  rbRecord.Digest,
		"dry_run_summary": plan.Summary, "approval": approval, "action": action, "user_visible": true,
	}
	if _, err := store.Transition(ctx, demoApprovalID, domain.StateProposed, "policy", "policy_evaluated",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, ref, proposed); err != nil {
		return err
	}
	awaiting := map[string]any{
		"proposal": proposal, "decision": decision, "runbook_id": demoRunbookID, "runbook_version": demoRunbookVersion,
		"runbook_digest":  rbRecord.Digest,
		"dry_run_summary": plan.Summary, "approval": approval, "action": action, "user_visible": true,
		"channels": []string{dispatch.ChannelFeishu},
	}
	incident, err := store.Transition(ctx, demoApprovalID, domain.StateAwaitingApproval, "policy", "approval_requested",
		domain.DispatchHumanTicket, []domain.ReasonCode{domain.ReasonApprovalRequired}, "", awaiting)
	if err != nil {
		return err
	}
	return seedDemoDelivery(ctx, plane, demoFault{
		id: demoApprovalID, target: demoServiceHost, plane: domain.PlaneHost, channel: dispatch.ChannelFeishu,
		state: domain.StateAwaitingApproval,
	}, incident)
}

func seedDemoFault(ctx context.Context, plane *app.ControlPlane, fault demoFault, opened time.Time) error {
	store := plane.Store()
	opening := map[string]string{"trigger": fault.trigger, "symptom": fault.symptom, "workload": fault.component}
	if fault.plane == domain.PlaneK8s {
		opening["namespace"] = "default"
	}
	payload, err := json.Marshal(opening)
	if err != nil {
		return err
	}
	_, _, err = store.CreateOrGetActiveByDedup(ctx, domain.Incident{
		IncidentID: fault.id, DedupKey: fault.id, Plane: fault.plane, PrimaryTargetRef: fault.target,
		AutonomyCeiling: domain.AutonomyL1, Risk: fault.risk, UserVisible: fault.risk != domain.RiskR0, OpenedAt: opened,
	}, domain.IncidentEvent{Timestamp: opened, Actor: "ingest", EventType: "opened", PayloadJSON: string(payload)})
	if err != nil {
		return err
	}
	steps := []struct {
		state domain.IncidentState
		actor string
	}{{domain.StateCorrelated, "correlator"}, {domain.StateInvestigating, "diagnoser"}}
	for _, step := range steps {
		if _, err := store.Transition(ctx, fault.id, step.state, step.actor, "", "", nil, "", nil); err != nil {
			return err
		}
	}
	ref, _, err := store.PutSnapshot(ctx, fault.id, "demo", []byte(fault.summary))
	if err != nil {
		return err
	}
	proposal := domain.Proposal{
		ProposalID: fault.id + "-proposal", IncidentID: fault.id, Summary: fault.summary,
		RecommendedRisk: fault.risk, RecommendedLevel: domain.AutonomyL1, DispatchTarget: domain.DispatchHumanTicket,
		DiagnoserMode: diagnose.ModeDeterministicRule, RollbackKind: domain.RollbackNone, CreatedAt: time.Now().UTC(),
		EvidenceHashes: []string{ref},
		Hypotheses: []domain.Hypothesis{
			{ID: "observed", Component: fault.component, Statement: fault.cause, Confidence: 0.86, EvidenceIDs: []string{"demo-observation"}, ObservationQuality: "confirmed", Status: "open"},
			{ID: "alternative", Component: fault.component, Statement: fault.alternative, Confidence: 0.24, EvidenceIDs: []string{}, ObservationQuality: "empty_observation", Status: "open"},
		},
	}
	next := domain.StateProposed
	reasons := []domain.ReasonCode{domain.ReasonAutonomyTooLow}
	if fault.state == domain.StateEscalated {
		next = domain.StateEscalated
		reasons = []domain.ReasonCode{domain.ReasonRiskForbidsAuto}
	}
	decision := map[string]any{"proposal": proposal}
	if fault.channel != "" {
		decision["page_at"] = time.Now().UTC()
	}
	incident, err := store.Transition(ctx, fault.id, next, "policy", "policy_evaluated", domain.DispatchHumanTicket,
		reasons, ref, decision)
	if err != nil {
		return err
	}
	if fault.state == domain.StateResolved {
		_, err := plane.DismissIncident(ctx, incident.IncidentID, "demo-operator")
		return err
	}
	return seedDemoDelivery(ctx, plane, fault, incident)
}

func seedDemoDelivery(ctx context.Context, plane *app.ControlPlane, fault demoFault, incident domain.Incident) error {
	store := plane.Store()
	events, err := store.ListEvents(ctx, incident.IncidentID)
	if err != nil {
		return err
	}
	card, err := plane.IncidentCard(ctx, incident.IncidentID)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(card)
	if err != nil {
		return err
	}
	key := fmt.Sprintf("%s:%012d:%s", incident.IncidentID, events[len(events)-1].Seq, fault.channel)
	state := "delivered"
	if fault.state == domain.StateEscalated {
		state = "sending"
	}
	_, err = store.EnqueueOutbox(ctx, domain.OutboxEntry{
		OutboxKey: key, IncidentID: incident.IncidentID, Channel: fault.channel,
		PayloadJSON: string(payload), DeliveryState: state, Attempts: 1, UpdatedAt: incident.UpdatedAt,
	})
	if err != nil {
		return err
	}
	if state == "sending" {
		return store.MarkOutboxAmbiguous(ctx, key, "Demo delivery interrupted before confirmation")
	}
	return nil
}

type demoAdapter domain.Plane

func (a demoAdapter) Plane() domain.Plane { return domain.Plane(a) }

func (demoAdapter) Discover(context.Context) (domain.ResourceGraph, error) {
	return domain.ResourceGraph{}, nil
}

func (a demoAdapter) Probe(ctx context.Context, req domain.ProbeRequest) (domain.ProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return domain.ProbeResult{}, err
	}
	if req.Risk != domain.RiskR0 || req.Plane != a.Plane() {
		return domain.ProbeResult{}, errors.New("invalid demo probe")
	}
	healthy := req.TargetRef != demoCluster || req.ProbeKind != "k8s_pod"
	now := time.Now().UTC()
	return domain.ProbeResult{ObservedAt: now, Facts: []domain.EvidenceFact{
		{
			FactID: "demo-health", Field: "probe_healthy", Value: healthy, SourceTrust: domain.TrustAuthenticatedProbe,
			Collector: "demo", TargetRef: req.TargetRef, ObservedAt: now,
		},
		{
			FactID: "demo-fault", Field: "fault_active", Value: !healthy, SourceTrust: domain.TrustAuthenticatedProbe,
			Collector: "demo", TargetRef: req.TargetRef, ObservedAt: now,
		},
	}}, nil
}

type demoDispatcher string

func (d demoDispatcher) Channel() string { return string(d) }

// Simulated deliveries are acknowledged locally and never access the network.
func (demoDispatcher) Send(context.Context, domain.IncidentCard) error { return nil }

// demoMutator simulates typed host remediation without touching the network or disk.
type demoMutator struct{}

func (demoMutator) Plane() domain.Plane { return domain.PlaneHost }

func (demoMutator) DryRun(ctx context.Context, req domain.ActionRequest) (domain.DryRunResult, error) {
	if err := ctx.Err(); err != nil {
		return domain.DryRunResult{}, err
	}
	digest, err := demoActionDigest(req)
	if err != nil {
		return domain.DryRunResult{}, err
	}
	return domain.DryRunResult{
		ActionKind: req.ActionKind, TargetRef: req.TargetRef, Digest: digest, WouldWrite: true,
		Summary:   fmt.Sprintf("simulated %s on %s", req.ActionKind, req.TargetRef),
		Details:   map[string]string{"unit": req.Params["unit"], "mode": "synthetic"},
		CheckedAt: time.Now().UTC(),
	}, nil
}

func (demoMutator) Snapshot(ctx context.Context, req domain.ActionRequest) (domain.StateSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return domain.StateSnapshot{}, err
	}
	return domain.StateSnapshot{
		TargetRef: req.TargetRef, MuPre: 1, CapturedAt: time.Now().UTC(),
		Fields: map[string]string{"activeState": "failed", "unit": req.Params["unit"]},
	}, nil
}

func (demoMutator) Execute(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return demoReceipt(ctx, req, "simulated execute")
}

func (demoMutator) Rollback(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return demoReceipt(ctx, req, "simulated rollback")
}

func (demoMutator) Reconcile(ctx context.Context, req domain.ActionRequest) (domain.StepReceipt, error) {
	return demoReceipt(ctx, req, "simulated reconcile")
}

func demoReceipt(ctx context.Context, req domain.ActionRequest, summary string) (domain.StepReceipt, error) {
	if err := ctx.Err(); err != nil {
		return domain.StepReceipt{}, err
	}
	return domain.StepReceipt{
		StepKey: req.StepKey, Succeeded: true, Summary: summary, CompletedAt: time.Now().UTC(),
		Details: map[string]string{"target": req.TargetRef, "mode": "synthetic"},
	}, nil
}

func demoActionDigest(req domain.ActionRequest) (string, error) {
	params := req.Params
	if params == nil {
		params = map[string]string{}
	}
	payload, err := json.Marshal(map[string]any{
		"actionKind": req.ActionKind, "targetRef": req.TargetRef, "params": params,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
