package main

import (
	"context"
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
)

const (
	demoServiceHost = "linux-node-a"
	demoStorageHost = "linux-node-b"
	demoCluster     = "cluster-readonly"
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
	cfg := domain.AegisConfig{
		HubID: "hub-demo", DBPath: filepath.Join(dir, "demo.db"), PolicyPath: filepath.Join(dir, "demo.cedar"),
		Hosts: []domain.HostTargetCfg{
			{Name: demoServiceHost, SSHHost: demoServiceHost + ".invalid", Role: "tailscale-linux-nodes", SystemdUnits: []string{"example-app.service"}},
			{Name: demoStorageHost, SSHHost: demoStorageHost + ".invalid", Role: "tailscale-linux-nodes", DockerNames: []string{"example-worker"}},
		},
		Clusters: []domain.K8sTargetCfg{{Name: demoCluster, Context: "readonly-ctx", Namespaces: []string{"default"}}},
	}
	// Embed a deny-all write policy so the preview works from any directory.
	if err := os.WriteFile(cfg.PolicyPath, []byte("forbid(principal, action, resource);\n"), 0o600); err != nil {
		return err
	}
	plane, err := app.New(cfg, app.WithVersion(version),
		app.WithHostAdapter(demoAdapter(domain.PlaneHost)), app.WithK8sAdapter(demoAdapter(domain.PlaneK8s)),
		app.WithDispatchers(demoDispatcher(dispatch.ChannelFeishu), demoDispatcher(dispatch.ChannelPlannotator)),
	)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, plane.Close()) }()
	if err := seedDemo(ctx, plane, time.Now().UTC()); err != nil {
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

func seedDemo(ctx context.Context, plane *app.ControlPlane, now time.Time) error {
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
	return nil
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
	return domain.ProbeResult{ObservedAt: now, Facts: []domain.EvidenceFact{{
		FactID: "demo-health", Field: "probe_healthy", Value: healthy, SourceTrust: domain.TrustAuthenticatedProbe,
		Collector: "demo", TargetRef: req.TargetRef, ObservedAt: now,
	}}}, nil
}

type demoDispatcher string

func (d demoDispatcher) Channel() string { return string(d) }

// Simulated deliveries are acknowledged locally and never access the network.
func (demoDispatcher) Send(context.Context, domain.IncidentCard) error { return nil }
