package app

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/magele758/aegisfleet/internal/adapter/host"
	"github.com/magele758/aegisfleet/internal/adapter/k8s"
	"github.com/magele758/aegisfleet/internal/correlate"
	"github.com/magele758/aegisfleet/internal/diagnose"
	"github.com/magele758/aegisfleet/internal/dispatch"
	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/policy"
	"github.com/magele758/aegisfleet/internal/runbook"
)

// ControlPlane coordinates Phase 0 incident triage and human handoff.
type ControlPlane struct {
	cfg         domain.AegisConfig
	store       *fsm.Store
	policy      *policy.Engine
	correlator  *correlate.Correlator
	diagnoser   *diagnose.Engine
	host, k8s   domain.TargetAdapter
	hostMutator domain.TargetMutator
	runbooks    *runbook.Registry
	executor    *execute.Engine
	outbox      *dispatch.OutboxWorker
	channels    []string
	now         func() time.Time
	defaults    domain.RuntimeDefaults
	startedAt   time.Time
	version     string
	lastPoll    atomic.Pointer[time.Time]

	// Serialize the incident lifecycle and page budget for each target.
	targetLocks [64]sync.Mutex
	pages       sync.Map // targetKey -> time.Time
	activeRuns  sync.WaitGroup
}

type options struct {
	host, k8s      domain.TargetAdapter
	hostMutator    domain.TargetMutator
	runbooks       *runbook.Registry
	execCfg        execute.Config
	advisor        diagnose.AdvisorClient
	dispatchers    []domain.Dispatcher
	hasDispatchers bool
	skipReplay     bool
	now            func() time.Time
	version        string
}

type Option func(*options)

func WithHostAdapter(adapter domain.TargetAdapter) Option {
	return func(o *options) { o.host = adapter }
}

func WithHostMutator(m domain.TargetMutator) Option {
	return func(o *options) { o.hostMutator = m }
}

func WithRunbookRegistry(r *runbook.Registry) Option {
	return func(o *options) { o.runbooks = r }
}

func WithExecutorConfig(cfg execute.Config) Option {
	return func(o *options) { o.execCfg = cfg }
}

func WithK8sAdapter(adapter domain.TargetAdapter) Option {
	return func(o *options) { o.k8s = adapter }
}

func WithAdvisor(advisor diagnose.AdvisorClient) Option {
	return func(o *options) { o.advisor = advisor }
}

// WithDispatchers replaces the configured channels. An empty list disables delivery.
func WithDispatchers(dispatchers ...domain.Dispatcher) Option {
	return func(o *options) { o.dispatchers, o.hasDispatchers = dispatchers, true }
}

func WithNow(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

// DefaultVersion is the canonical fallback version reported by the CLI,
// service, and web console when no build-time -ldflags version is injected.
const DefaultVersion = "phase1-host-remediation"

// WithVersion supplies the running binary's version for the web console.
func WithVersion(version string) Option {
	return func(o *options) {
		if v := strings.TrimSpace(version); v != "" {
			o.version = v
		}
	}
}

// WithStartupOutboxDisabled lets standalone inspection skip startup probes and delivery.
func WithStartupOutboxDisabled() Option {
	return func(o *options) { o.skipReplay = true }
}

// New opens the single-writer store, validates policy and recovers interrupted work.
func New(cfg domain.AegisConfig, opts ...Option) (*ControlPlane, error) {
	cfg.Hosts = slices.Clone(cfg.Hosts)
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	o := options{version: DefaultVersion}
	for _, option := range opts {
		option(&o)
	}
	if o.now == nil {
		o.now = time.Now
	}
	defaults := domain.DefaultRuntimeDefaults()
	store, err := fsm.Open(cfg.DBPath, cfg.HubID)
	if err != nil {
		return nil, err
	}
	pep, err := policy.NewEngine(cfg.PolicyPath, defaults, o.now)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	pep.SetHosts(cfg.Hosts)
	pep.AttachStore(store)
	if err := pep.LastPersistError(); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	var registry *runbook.Registry
	if o.runbooks != nil {
		registry = o.runbooks
	} else if cfg.Remediation.Enabled {
		registry, err = runbook.LoadDir(cfg.Remediation.RunbooksDir)
		if err != nil {
			return nil, errors.Join(err, store.Close())
		}
	}
	c := &ControlPlane{
		cfg: cfg, store: store, policy: pep, defaults: defaults, now: o.now,
		startedAt: time.Now(), version: o.version,
		correlator:  correlate.NewCorrelator(defaults),
		host:        o.host,
		k8s:         o.k8s,
		hostMutator: o.hostMutator,
		runbooks:    registry,
	}
	if c.host == nil {
		c.host = host.NewAdapter(cfg.Hosts, nil)
	}
	if c.hostMutator == nil {
		c.hostMutator = host.NewMutator(cfg.Hosts, nil)
	}
	if c.k8s == nil {
		c.k8s = k8s.NewAdapter(cfg.Clusters, nil)
	}
	execCfg := o.execCfg
	if execCfg.HubID == "" {
		execCfg.HubID = cfg.HubID
	}
	if execCfg.Now == nil {
		execCfg.Now = c.now
	}
	c.executor = execute.NewEngine(execCfg, execute.Dependencies{
		Store:   store,
		Policy:  pep,
		Adapter: c.host,
		Mutator: c.hostMutator,
	})
	if o.advisor == nil {
		o.advisor = diagnose.NewHTTPAdvisorClient(cfg.Advisor, nil)
	}
	c.diagnoser = diagnose.NewEngine(defaults, o.advisor, c.now)

	if !o.hasDispatchers {
		o.dispatchers, err = configuredDispatchers(cfg.Dispatch)
		if err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	for _, d := range o.dispatchers {
		if d != nil && d.Channel() != "" && !slices.Contains(c.channels, d.Channel()) {
			c.channels = append(c.channels, d.Channel())
		}
	}
	slices.Sort(c.channels)
	c.outbox = dispatch.NewOutboxWorker(outboxStore{store, c.channels, defaults.OutboxMaxAttempts}, o.dispatchers...)

	ctx := context.Background()
	if c.runbooks != nil {
		if err := upsertRegistryRunbooks(ctx, store, c.runbooks, c.now); err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	if !o.skipReplay {
		if err := c.recoverStartup(ctx); err != nil {
			return nil, errors.Join(err, c.Close())
		}
	}
	if err := c.recoverNotifications(ctx, !o.skipReplay); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	if !o.skipReplay {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if _, _, err := c.FlushOutbox(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.Join(err, c.Close())
		}
	}
	return c, nil
}

func (c *ControlPlane) recoverStartup(ctx context.Context) error {
	if err := c.store.ReconcileProjections(ctx); err != nil {
		return fmt.Errorf("startup reconcile projections: %w", err)
	}
	if err := c.outbox.RecoverInterrupted(ctx); err != nil {
		return fmt.Errorf("startup recover outbox: %w", err)
	}
	if c.executor != nil {
		openBefore, err := c.store.ListIncidents(ctx, true)
		if err != nil {
			return fmt.Errorf("startup list open incidents: %w", err)
		}
		_, reconcileErr := c.executor.ReconcileInterrupted(ctx)
		var notifyErrs []error
		for _, prev := range openBefore {
			current, err := c.store.GetIncident(ctx, prev.IncidentID)
			if err != nil {
				notifyErrs = append(notifyErrs, fmt.Errorf("startup load reconciled incident %s: %w", prev.IncidentID, err))
				continue
			}
			if current.State == domain.StateEscalated || current.State == domain.StateRolledBack {
				if err := c.enqueueOutcomeNotification(ctx, current, true); err != nil {
					notifyErrs = append(notifyErrs, fmt.Errorf("startup enqueue outcome notification %s: %w", current.IncidentID, err))
				}
			}
		}
		if reconcileErr != nil {
			err := fmt.Errorf("startup reconcile interrupted steps: %w", reconcileErr)
			if len(notifyErrs) > 0 {
				return errors.Join(err, errors.Join(notifyErrs...))
			}
			return err
		}
		if len(notifyErrs) > 0 {
			return errors.Join(notifyErrs...)
		}
	}
	if err := c.recoverApprovalFlows(ctx); err != nil {
		return fmt.Errorf("startup recover approval flows: %w", err)
	}
	return c.recoverVerifying(ctx)
}

func configuredDispatchers(cfg domain.DispatchCfg) ([]domain.Dispatcher, error) {
	var result []domain.Dispatcher
	env := strings.TrimSpace(cfg.FeishuWebhookEnv)
	if env == "" {
		env = dispatch.DefaultFeishuWebhookEnv
	}
	if strings.TrimSpace(cfg.FeishuWebhookURL) != "" || strings.TrimSpace(os.Getenv(env)) != "" {
		result = append(result, dispatch.NewFeishuDispatcher(cfg))
	}
	if strings.TrimSpace(cfg.PlannotatorEndpoint) != "" && strings.TrimSpace(cfg.PlannotatorDir) == "" {
		return nil, fmt.Errorf("plannotator_endpoint requires plannotator_dir")
	}
	if strings.TrimSpace(cfg.PlannotatorDir) != "" {
		result = append(result, dispatch.NewPlannotatorDispatcher(cfg))
	}
	return result, nil
}

func (c *ControlPlane) Close() error { return c.store.Close() }

func (c *ControlPlane) Store() *fsm.Store { return c.store }

func (c *ControlPlane) BackupTo(ctx context.Context, dest string) error {
	return c.store.BackupTo(ctx, dest)
}

func (c *ControlPlane) ListIncidents(ctx context.Context, openOnly bool) ([]domain.Incident, error) {
	return c.store.ListIncidents(ctx, openOnly)
}

func (c *ControlPlane) GetIncident(ctx context.Context, id string) (domain.Incident, error) {
	return c.store.GetIncident(ctx, id)
}

func (c *ControlPlane) adapter(plane domain.Plane) domain.TargetAdapter {
	if plane == domain.PlaneK8s {
		return c.k8s
	}
	return c.host
}

func (c *ControlPlane) lockTarget(plane domain.Plane, ref string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(targetKey(plane, ref)))
	lock := &c.targetLocks[h.Sum32()%uint32(len(c.targetLocks))]
	lock.Lock()
	return lock.Unlock
}

func targetKey(plane domain.Plane, ref string) string { return string(plane) + ":" + ref }
