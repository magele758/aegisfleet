package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/execute"
	"github.com/magele758/aegisfleet/internal/fsm"
	"github.com/magele758/aegisfleet/internal/ingest"
	"github.com/magele758/aegisfleet/internal/watchdog"
	"github.com/magele758/aegisfleet/internal/webui"
)

const (
	maxWebhookBody = 1 << 20
	maxCommandBody = 4096
	shutdownWait   = 10 * time.Second
)

// Handler exposes telemetry ingestion and the embedded operator console over HTTP.
func (c *ControlPlane) Handler() http.Handler {
	mux := http.NewServeMux()
	health := watchdog.HealthzHandler(c.cfg.HubID, func() error {
		return c.storageAndPolicyReady(context.Background())
	})
	mux.Handle("/healthz", health)
	mux.Handle("/readyz", health)
	webhooks := http.NewServeMux()
	webhooks.Handle("POST /webhooks/beszel", c.webhook(ingest.ParseBeszelWebhook, true))
	webhooks.Handle("POST /webhooks/kuma", c.webhook(ingest.ParseUptimeKumaWebhook, true))
	webhooks.Handle("POST /webhooks/alert", c.webhook(ingest.ParseGenericAlertWebhook, false))
	mux.Handle("/webhooks/", webhooks)
	api := http.NewServeMux()
	c.incidentQueries(api)
	c.consoleRoutes(api)
	mux.Handle("/api/v1/", c.consoleLoopbackHostGuard(api, true))
	mux.Handle("/", c.consoleLoopbackHostGuard(webui.Handler(), false))
	return mux
}

func (c *ControlPlane) webhook(parse func([]byte, time.Time) (domain.SignalEnvelope, error), nativeNotifications bool) http.Handler {
	return ingest.AuthMiddleware(c.cfg.WebhookToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "webhook body exceeds limit")
				return
			}
			writeError(w, http.StatusBadRequest, "cannot read webhook body")
			return
		}
		signal, err := parse(body, c.now())
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid webhook payload")
			return
		}
		if nativeNotifications {
			c.applyNativeWebhookDefaults(&signal, body)
		}
		if strings.Contains(signal.TargetRef, "://") {
			writeControlError(w, ErrInvalidSignal)
			return
		}
		if strings.Contains(signal.HostName, "://") {
			signal.HostName = sanitizeHostnameFromURL(signal.HostName)
		}
		if strings.Contains(signal.SymptomClass, "://") {
			signal.SymptomClass = "alert"
		}
		incident, err := c.HandleSignal(r.Context(), signal)
		if err != nil {
			writeControlError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sanitizeIncidentForAPI(incident))
	}))
}

func (c *ControlPlane) applyNativeWebhookDefaults(sig *domain.SignalEnvelope, body []byte) {
	var payload struct {
		Heartbeat *struct{ Status json.Number }
		Monitor   *struct {
			ID       json.Number
			Hostname string
			URL      string
		}
		Title    string
		Message  string
		Status   json.RawMessage
		Firing   json.RawMessage
		State    json.RawMessage
		Severity json.RawMessage
		Visible  json.RawMessage `json:"user_visible"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return
	}
	explicitPaging := len(payload.Severity) != 0 || len(payload.Visible) != 0 || sig.Labels["severity"] != "" || sig.Labels["priority"] != ""
	switch sig.Source {
	case "uptime_kuma":
		if payload.Heartbeat == nil || payload.Monitor == nil {
			if strings.Contains(sig.HostName, "://") {
				sig.HostName = sanitizeHostnameFromURL(sig.HostName)
			}
			return
		}
		if !targetPattern.MatchString(sig.TargetRef) || strings.Contains(sig.TargetRef, "://") {
			// A display name may contain spaces or punctuation that a target ID cannot use,
			// and monitor URLs may carry credentials or secret paths.
			hostname := strings.TrimSpace(payload.Monitor.Hostname)
			if hostname == "" || strings.Contains(hostname, "://") {
				rawMonitorHost := hostname
				hostname = sanitizeHostnameFromURL(payload.Monitor.URL)
				if hostname == "" {
					hostname = sanitizeHostnameFromURL(sig.TargetRef)
				}
				if hostname == "" && strings.Contains(rawMonitorHost, "://") {
					hostname = sanitizeHostnameFromURL(rawMonitorHost)
				}
			}
			if hostname != "" && targetPattern.MatchString(hostname) && !strings.Contains(hostname, "://") {
				sig.TargetRef, sig.HostName = hostname, hostname
			} else if id, err := payload.Monitor.ID.Int64(); err == nil && id > 0 {
				sig.TargetRef = "kuma-monitor-" + strconv.FormatInt(id, 10)
				if strings.Contains(sig.HostName, "://") {
					sig.HostName = ""
				}
			} else if strings.Contains(sig.TargetRef, "://") {
				sig.TargetRef, sig.HostName = "", ""
			}
		}
		if strings.Contains(sig.HostName, "://") {
			sig.HostName = sanitizeHostnameFromURL(sig.HostName)
		}
		if payload.Heartbeat.Status != "0" {
			return
		}
	case "beszel":
		title := strings.TrimSpace(payload.Title)
		if title == "" || strings.TrimSpace(payload.Message) == "" {
			return
		}
		// Aggregate service notifications list failed units only on the firing side.
		// Keep both crossings keyed to the host-wide service group.
		if strings.HasPrefix(title, "Failed services on ") || strings.HasPrefix(title, "Services recovered on ") {
			sig.SymptomClass, sig.Workload = "service", ""
		}
		name, alert, _ := strings.Cut(title, " ")
		if statusTitle, ok := strings.CutPrefix(title, "Connection to "); ok {
			if system, state, ok := strings.Cut(statusTitle, " is "); ok && (strings.HasPrefix(state, "up ") || strings.HasPrefix(state, "down ")) {
				name, sig.SymptomClass = system, "status"
			}
		}
		// Beszel's current titles carry the system name without brackets.
		if sig.TargetRef == "beszel" && sig.HostName == "" && targetPattern.MatchString(name) {
			if host := c.hostConfig(name); host != nil {
				sig.TargetRef, sig.HostName = name, host.Name
			}
		}
		// Beszel emits a threshold notification on either crossing. Battery
		// alerts fire on low values, while the other thresholds fire on high values.
		alert = strings.ToLower(alert)
		cleared := alert == "battery above threshold" || strings.HasSuffix(alert, " below threshold") && alert != "battery below threshold"
		explicitState := len(payload.Status) != 0 || len(payload.Firing) != 0 || len(payload.State) != 0
		if !explicitState && !explicitPaging && cleared {
			sig.Firing, sig.UserVisible, sig.Severity = false, false, "info"
		}
	default:
		return
	}
	if sig.Firing && !explicitPaging {
		sig.Severity, sig.UserVisible = "page", true
	}
}

func (c *ControlPlane) storageAndPolicyReady(ctx context.Context) error {
	if c.policy == nil {
		return errors.New("Cedar policy is unavailable")
	}
	if err := c.policy.LastPersistError(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Every real lease key has a plane prefix and colon. A write against this
	// impossible key exercises SQLite's write path without changing any row.
	if err := c.store.ReleaseLease(ctx, "hub-readiness", "watchdog", 1); !errors.Is(err, fsm.ErrLeaseLost) {
		return err
	}
	return ctx.Err()
}

func (c *ControlPlane) snitchReady(ctx context.Context) error {
	if err := c.storageAndPolicyReady(ctx); err != nil {
		return err
	}
	last := c.lastPoll.Load()
	interval := c.cfg.PollInterval()
	if last == nil || time.Now().After(last.Add(interval).Add(interval)) {
		return errors.New("fleet poll heartbeat is missing or stale")
	}
	return nil
}

func sanitizeHostnameFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	hostname := strings.TrimSpace(u.Hostname())
	if hostname == "" || !targetPattern.MatchString(hostname) || strings.Contains(hostname, "://") {
		return ""
	}
	return hostname
}

func sanitizeIncidentForAPI(inc domain.Incident) domain.Incident {
	inc.PrimaryTargetRef = redactConsoleURLs(inc.PrimaryTargetRef)
	inc.DedupKey = redactConsoleURLs(inc.DedupKey)
	return inc
}

func (c *ControlPlane) incidentQueries(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		openOnly := false
		if value := r.URL.Query().Get("open-only"); value != "" {
			var err error
			openOnly, err = strconv.ParseBool(value)
			if err != nil {
				writeError(w, http.StatusBadRequest, "open-only must be a boolean")
				return
			}
		}
		incidents, err := c.ListIncidents(r.Context(), openOnly)
		if err != nil {
			writeControlError(w, err)
			return
		}
		sanitized := make([]domain.Incident, len(incidents))
		for i, inc := range incidents {
			sanitized[i] = sanitizeIncidentForAPI(inc)
		}
		writeJSON(w, http.StatusOK, sanitized)
	})
	mux.HandleFunc("GET /api/v1/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		incident, err := c.GetIncident(r.Context(), r.PathValue("id"))
		if err != nil {
			writeControlError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sanitizeIncidentForAPI(incident))
	})
}

func (c *ControlPlane) controlHandler() http.Handler {
	mux := http.NewServeMux()
	c.incidentQueries(mux)
	mux.HandleFunc("GET /api/v1/incidents/{id}/card", c.serveIncidentCard)
	mux.HandleFunc("POST /api/v1/incidents/{id}/ack", humanHandler(c.AckIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/dismiss", humanHandler(c.DismissIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/takeover", humanHandler(c.TakeoverIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/approve", c.serveApproveIncident)
	mux.HandleFunc("POST /api/v1/incidents/{id}/reject", c.serveRejectIncident)
	mux.HandleFunc("GET /api/v1/guardrails", c.serveGuardrails)
	mux.HandleFunc("POST /api/v1/kill-switch", c.serveKillSwitch)
	mux.HandleFunc("GET /api/v1/runbooks", c.serveRunbooks)
	mux.HandleFunc("POST /api/v1/runbooks/{id}/unlock", c.serveUnlockRunbook)
	mux.HandleFunc("POST /api/v1/backup", c.serveBackup)
	return mux
}

func (c *ControlPlane) serveIncidentCard(w http.ResponseWriter, r *http.Request) {
	card, err := c.IncidentCard(r.Context(), r.PathValue("id"))
	if err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, card)
}

func humanHandler(apply func(context.Context, string, string) (domain.Incident, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var command struct {
			Actor string `json:"actor"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCommandBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&command); err != nil {
			writeError(w, http.StatusBadRequest, "invalid incident command")
			return
		}
		actor := strings.TrimSpace(command.Actor)
		if actor == "" || dec.Decode(new(any)) != io.EOF {
			writeError(w, http.StatusBadRequest, "incident command requires one actor")
			return
		}
		incident, err := apply(r.Context(), r.PathValue("id"), actor)
		if errors.Is(err, ErrDismissUnverified) {
			writeJSON(w, http.StatusConflict, sanitizeIncidentForAPI(incident))
			return
		}
		if err != nil {
			writeControlError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, sanitizeIncidentForAPI(incident))
	}
}

func (c *ControlPlane) serveBackup(w http.ResponseWriter, r *http.Request) {
	dir, err := os.MkdirTemp("", "aegisfleet-backup-")
	if err != nil {
		writeControlError(w, err)
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "backup.sqlite")
	if err := c.BackupTo(r.Context(), path); err != nil {
		writeControlError(w, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeControlError(w, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeControlError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}

func writeControlError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidSignal):
		writeError(w, http.StatusBadRequest, "invalid signal plane or target")
	case errors.Is(err, ErrInvalidCommand):
		writeError(w, http.StatusBadRequest, "invalid remediation command")
	case errors.Is(err, fsm.ErrTicketExpired):
		writeError(w, http.StatusConflict, "approval ticket has expired")
	case errors.Is(err, fsm.ErrTicketAlreadyDecided):
		writeError(w, http.StatusConflict, "approval ticket was already decided")
	case errors.Is(err, ErrTicketMismatch):
		writeError(w, http.StatusConflict, "approval ticket does not match incident")
	case errors.Is(err, ErrTicketNotFound):
		writeError(w, http.StatusConflict, "no open approval ticket for incident")
	case errors.Is(err, ErrRemediationDisabled):
		writeError(w, http.StatusConflict, "host remediation is disabled")
	case errors.Is(err, execute.ErrPolicyDenied):
		writeError(w, http.StatusConflict, "remediation denied by policy or guardrail")
	case errors.Is(err, fsm.ErrLeaseConflict):
		writeError(w, http.StatusConflict, "target lease is currently held")
	case errors.Is(err, execute.ErrResampleFailed):
		writeError(w, http.StatusConflict, "target health resample failed")
	case errors.Is(err, execute.ErrAmbiguous):
		writeError(w, http.StatusConflict, "execution outcome is ambiguous")
	case errors.Is(err, fsm.ErrInvalidTransition):
		writeError(w, http.StatusConflict, "incident state does not allow this action")
	case errors.Is(err, fsm.ErrNotFound):
		writeError(w, http.StatusNotFound, "resource not found")
	default:
		writeError(w, http.StatusInternalServerError, "control-plane operation failed")
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// ControlSocketPath returns the owner-only control socket associated with a database.
// In-memory databases have no cross-process control socket.
func ControlSocketPath(dbPath string) (string, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return "", errors.New("empty database path")
	}
	if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") || strings.Contains(dbPath, "mode=memory") {
		return "", nil
	}
	absolute, err := filepath.Abs(dbPath)
	if err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if errors.Is(err, os.ErrNotExist) {
		// Offline CLI commands can resolve a database that has yet to be created.
		parent, parentErr := filepath.EvalSymlinks(filepath.Dir(absolute))
		if parentErr == nil {
			canonical = filepath.Join(parent, filepath.Base(absolute))
		} else if errors.Is(parentErr, os.ErrNotExist) {
			canonical = absolute
		} else {
			return "", parentErr
		}
	} else if err != nil {
		return "", err
	}

	// Prefer the state directory so a systemd service with PrivateTmp can share
	// the socket with the CLI. Fall back to a short path for long development paths.
	name := fmt.Sprintf("aegisfleet-%d", os.Geteuid())
	hash := sha256.Sum256([]byte(canonical))
	file := fmt.Sprintf("%x.sock", hash[:12])
	dir := filepath.Join(filepath.Dir(canonical), "."+name)
	if len(filepath.Join(dir, file)) >= 104 {
		dir = filepath.Join("/tmp", name)
	}
	if err := checkControlDirectory(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	path := filepath.Join(dir, file)
	if err := checkControlSocket(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return path, nil
}

func checkControlDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ownedByCurrentUser(info) {
		return fmt.Errorf("unsafe control directory %s", path)
	}
	return nil
}

func checkControlSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || !ownedByCurrentUser(info) {
		return fmt.Errorf("unsafe control socket %s", path)
	}
	return nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}

// listenControl runs with the fsm writer lock held for the lifetime of c.store.
func (c *ControlPlane) listenControl() (*net.UnixListener, error) {
	path, err := ControlSocketPath(c.store.DBPath())
	if err != nil || path == "" {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := checkControlDirectory(dir); err != nil {
		return nil, err
	}
	if err := checkControlSocket(path); err == nil {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			_ = conn.Close()
			return nil, errors.New("database control socket is already serving")
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("check existing control socket: %w", err)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale control socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

// Serve runs HTTP ingestion, the local control socket, read-only polling, and heartbeats.
// Cancel ctx to stop background work and gracefully drain both listeners.
func (c *ControlPlane) Serve(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}
	interval := c.cfg.PollInterval()
	if interval <= 0 {
		return errors.New("poll interval is out of range")
	}
	network, err := net.Listen("tcp", c.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen for HTTP: %w", err)
	}
	defer network.Close()
	control, err := c.listenControl()
	if err != nil {
		return fmt.Errorf("listen for local CLI: %w", err)
	}

	type endpoint struct {
		server   *http.Server
		listener net.Listener
	}
	requestsCtx, stopRequests := context.WithCancel(context.WithoutCancel(ctx))
	defer stopRequests()
	servers := []endpoint{{newHTTPServer(requestsCtx, c.Handler()), network}}
	if control != nil {
		defer control.Close()
		servers = append(servers, endpoint{newHTTPServer(requestsCtx, c.controlHandler()), control})
	}
	serveErrors := make(chan error, len(servers))
	for _, entry := range servers {
		go func() { serveErrors <- entry.server.Serve(entry.listener) }()
	}
	slog.Info("AegisFleet Web console listening", "console_url", (&url.URL{
		Scheme: "http", Host: network.Addr().String(), Path: "/",
	}).String())

	workCtx, stopWork := context.WithCancel(ctx)
	var workers sync.WaitGroup
	workers.Go(func() {
		defer c.lastPoll.Store(nil)
		runPeriodically(workCtx, interval, "fleet polling", true, func(ctx context.Context) error {
			err := c.pollOnce(ctx)
			if err == nil && ctx.Err() == nil {
				now := time.Now()
				c.lastPoll.Store(&now)
			}
			return err
		})
	})
	workers.Go(func() {
		watchdog.NewSnitchClient(c.cfg.Watchdog, nil).WithReadyCheck(c.snitchReady).Run(workCtx)
	})
	workers.Go(func() {
		runPeriodically(workCtx, interval, "outbox flush", false, func(ctx context.Context) error {
			_, _, err := c.FlushOutbox(ctx)
			return err
		})
	})
	sweepInterval := min(interval, 15*time.Second)
	workers.Go(func() {
		runPeriodically(workCtx, sweepInterval, "approval ticket sweep", true, c.SweepApprovalTickets)
	})

	select {
	case <-ctx.Done():
	case err = <-serveErrors:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	stopWork()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownWait)
	defer cancel()
	shutdownErrors := make(chan error, len(servers))
	for _, entry := range servers {
		go func() {
			shutdownErr := entry.server.Shutdown(shutdownCtx)
			if shutdownErr != nil {
				stopRequests()
				shutdownErr = errors.Join(shutdownErr, entry.server.Close())
			}
			shutdownErrors <- shutdownErr
		}()
	}
	for range servers {
		err = errors.Join(err, <-shutdownErrors)
	}
	workers.Wait()
	c.activeRuns.Wait()
	return err
}

func newHTTPServer(ctx context.Context, handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func runPeriodically(ctx context.Context, interval time.Duration, name string, immediately bool, run func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if immediately && ctx.Err() == nil {
		if err := run(ctx); err != nil && ctx.Err() == nil {
			slog.Warn(name+" failed", "error", redactConsoleURLs(err.Error()))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := run(ctx); err != nil && ctx.Err() == nil {
				slog.Warn(name+" failed", "error", redactConsoleURLs(err.Error()))
			}
		}
	}
}
