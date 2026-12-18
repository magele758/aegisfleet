package app

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func (c *ControlPlane) consoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/overview", c.serveOverview)
	mux.HandleFunc("GET /api/v1/incidents/{id}/card", c.serveIncidentCard)
	mux.HandleFunc("GET /api/v1/incidents/{id}/events", c.serveIncidentEvents)
	mux.HandleFunc("GET /api/v1/outbox", c.serveConsoleOutbox)
	mux.HandleFunc("POST /api/v1/incidents/{id}/ack", c.consoleMutationGuard(humanHandler(c.AckIncident)))
	mux.HandleFunc("POST /api/v1/incidents/{id}/takeover", c.consoleMutationGuard(humanHandler(c.TakeoverIncident)))
	mux.HandleFunc("POST /api/v1/incidents/{id}/dismiss", c.consoleMutationGuard(humanHandler(c.DismissIncident)))
	mux.HandleFunc("POST /api/v1/probe", c.consoleMutationGuard(c.serveConsoleProbe))
}

type consoleOverview struct {
	HubID            string               `json:"hub_id"`
	Version          string               `json:"version"`
	Ready            bool                 `json:"ready"`
	AutonomyCeiling  domain.AutonomyLevel `json:"autonomy_ceiling"`
	PollIntervalSec  int                  `json:"poll_interval_sec"`
	LastPollAt       *time.Time           `json:"last_poll_at"`
	UptimeSeconds    int64                `json:"uptime_seconds"`
	AuthRequired     bool                 `json:"auth_required"`
	Advisor          consoleAdvisor       `json:"advisor"`
	DispatchChannels []string             `json:"dispatch_channels"`
	Watchdog         consoleWatchdog      `json:"watchdog"`
	IncidentCounts   consoleIncidentCount `json:"incident_counts"`
	OutboxCounts     consoleOutboxCount   `json:"outbox_counts"`
	Hosts            []consoleHost        `json:"hosts"`
	Clusters         []consoleCluster     `json:"clusters"`
}

type consoleAdvisor struct {
	Enabled bool   `json:"enabled"`
	Model   string `json:"model"`
}

type consoleWatchdog struct {
	SnitchConfigured bool `json:"snitch_configured"`
	IntervalSec      int  `json:"interval_sec"`
}

type consoleIncidentCount struct {
	Total   int                          `json:"total"`
	Open    int                          `json:"open"`
	ByState map[domain.IncidentState]int `json:"by_state"`
	ByRisk  map[domain.RiskTier]int      `json:"by_risk"`
}

type consoleOutboxCount struct {
	Total         int `json:"total"`
	Pending       int `json:"pending"`
	Sending       int `json:"sending"`
	Delivered     int `json:"delivered"`
	Failed        int `json:"failed"`
	AmbiguousSent int `json:"ambiguous_sent"`
}

// Keep these projections independent of the configuration types so newly added
// connection details and credentials cannot become part of the response.
type consoleHost struct {
	Name            string   `json:"name"`
	Role            string   `json:"role"`
	OS              string   `json:"os"`
	HasGPU          bool     `json:"has_gpu"`
	SystemdUnits    []string `json:"systemd_units"`
	DockerNames     []string `json:"docker_names"`
	LaunchdLabels   []string `json:"launchd_labels"`
	DiskWarnPercent float64  `json:"disk_warn_percent"`
}

type consoleCluster struct {
	Name       string   `json:"name"`
	Context    string   `json:"context"`
	Namespaces []string `json:"namespaces"`
}

func (c *ControlPlane) serveOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	incidents, err := c.ListIncidents(ctx, false)
	if err != nil {
		writeControlError(w, err)
		return
	}
	counts, err := c.store.OutboxCountsByState(ctx)
	if err != nil {
		writeControlError(w, err)
		return
	}

	incidentCounts := consoleIncidentCount{
		Total: len(incidents), ByState: make(map[domain.IncidentState]int), ByRisk: make(map[domain.RiskTier]int),
	}
	for _, incident := range incidents {
		incidentCounts.ByState[incident.State]++
		if incident.Risk != "" {
			incidentCounts.ByRisk[incident.Risk]++
		}
		if !incident.State.IsTerminal() {
			incidentCounts.Open++
		}
	}
	outboxCounts := consoleOutboxCount{
		Pending: counts["pending"], Sending: counts["sending"], Delivered: counts["delivered"],
		Failed: counts["failed"], AmbiguousSent: counts["ambiguous_sent"],
	}
	for _, count := range counts {
		outboxCounts.Total += count
	}
	hosts := make([]consoleHost, 0, len(c.cfg.Hosts))
	for _, h := range c.cfg.Hosts {
		hosts = append(hosts, consoleHost{
			Name: h.Name, Role: h.Role, OS: h.OS, HasGPU: h.HasGPU,
			SystemdUnits: append([]string{}, h.SystemdUnits...), DockerNames: append([]string{}, h.DockerNames...),
			LaunchdLabels: append([]string{}, h.LaunchdLabels...), DiskWarnPercent: h.DiskWarnPercent,
		})
	}
	clusters := make([]consoleCluster, 0, len(c.cfg.Clusters))
	for _, cluster := range c.cfg.Clusters {
		clusters = append(clusters, consoleCluster{
			Name: cluster.Name, Context: cluster.Context, Namespaces: append([]string{}, cluster.Namespaces...),
		})
	}
	advisor := consoleAdvisor{
		Enabled: c.cfg.Advisor.Enabled && strings.TrimSpace(c.cfg.Advisor.Endpoint) != "",
		Model:   redactConsoleURLs(c.cfg.Advisor.Model),
	}
	watchdog := consoleWatchdog{
		SnitchConfigured: c.cfg.Watchdog.SnitchURL != "", IntervalSec: c.cfg.Watchdog.IntervalSec,
	}
	writeJSON(w, http.StatusOK, consoleOverview{
		HubID: c.cfg.HubID, Version: c.version, Ready: c.storageAndPolicyReady(ctx) == nil,
		AutonomyCeiling: phaseZeroCeiling(c.cfg.AutonomyCeiling), PollIntervalSec: c.cfg.PollIntervalSec,
		LastPollAt: c.lastPoll.Load(), UptimeSeconds: int64(time.Since(c.startedAt) / time.Second),
		AuthRequired: c.cfg.WebhookToken != "", Advisor: advisor, Watchdog: watchdog,
		DispatchChannels: append([]string{}, c.channels...),
		IncidentCounts:   incidentCounts, OutboxCounts: outboxCounts, Hosts: hosts, Clusters: clusters,
	})
}

type consoleEvent struct {
	Seq            int                   `json:"seq"`
	Timestamp      time.Time             `json:"ts"`
	FromState      domain.IncidentState  `json:"from_state"`
	ToState        domain.IncidentState  `json:"to_state"`
	Actor          string                `json:"actor"`
	EventType      string                `json:"event_type"`
	DispatchTarget domain.DispatchTarget `json:"dispatch_target"`
	ReasonCodes    []domain.ReasonCode   `json:"reason_codes"`
	SnapshotRef    string                `json:"snapshot_ref"`
}

func (c *ControlPlane) serveIncidentEvents(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	if _, err := c.GetIncident(ctx, id); err != nil {
		writeControlError(w, err)
		return
	}
	events, err := c.store.ListEvents(ctx, id)
	if err != nil {
		writeControlError(w, err)
		return
	}
	timeline := make([]consoleEvent, 0, len(events))
	for _, event := range events {
		reasons := make([]domain.ReasonCode, 0, len(event.ReasonCodes))
		for _, reason := range event.ReasonCodes {
			reasons = append(reasons, domain.ReasonCode(redactConsoleURLs(string(reason))))
		}
		timeline = append(timeline, consoleEvent{
			Seq: event.Seq, Timestamp: event.Timestamp, FromState: event.FromState, ToState: event.ToState,
			Actor: redactConsoleURLs(event.Actor), EventType: redactConsoleURLs(event.EventType),
			DispatchTarget: event.DispatchTarget, ReasonCodes: reasons, SnapshotRef: redactConsoleURLs(event.SnapshotRef),
		})
	}
	writeJSON(w, http.StatusOK, timeline)
}

// Error diagnostics can contain credential-bearing webhook URLs from HTTP clients.
var consoleURLPattern = regexp.MustCompile(`(?i)https?://[^\s<>"']+`)

func redactConsoleURLs(value string) string {
	return consoleURLPattern.ReplaceAllString(value, "[redacted URL]")
}

func (c *ControlPlane) consoleMutationGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Aegis-Console") != "1" && r.Header.Get("X-Aegis-Token") == "" && r.Header.Get("Authorization") == "" {
			writeError(w, http.StatusForbidden, "console actions require a console or authorization header")
			return
		}
		for _, contentType := range r.Header.Values("Content-Type") {
			mediaType, _, _ := strings.Cut(contentType, ";")
			switch strings.ToLower(strings.TrimSpace(mediaType)) {
			case "application/x-www-form-urlencoded", "multipart/form-data", "text/plain":
				writeError(w, http.StatusForbidden, "form content types are forbidden for console actions")
				return
			}
		}
		if token := c.cfg.WebhookToken; token != "" {
			auth := strings.Fields(r.Header.Get("Authorization"))
			bearer := len(auth) == 2 && strings.EqualFold(auth[0], "Bearer") &&
				subtle.ConstantTimeCompare([]byte(auth[1]), []byte(token)) == 1
			headerToken := subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Aegis-Token")), []byte(token)) == 1
			if !bearer && !headerToken {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, http.StatusUnauthorized, "invalid operator token")
				return
			}
		} else if !isConsoleLoopback(r.RemoteAddr) {
			writeError(w, http.StatusForbidden, "console actions without a token require a loopback connection")
			return
		}
		next.ServeHTTP(w, r)
	}
}

func isConsoleLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	return net.ParseIP(host).IsLoopback()
}

type consoleProbeTarget struct {
	Plane      domain.Plane `json:"plane"`
	TargetRef  string       `json:"target_ref"`
	Health     string       `json:"health"`
	FactsCount int          `json:"facts_count"`
	Error      string       `json:"error"`
}

func (c *ControlPlane) serveConsoleProbe(w http.ResponseWriter, r *http.Request) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCommandBody))
	dec.DisallowUnknownFields()
	var command *struct{}
	if err := dec.Decode(&command); !errors.Is(err, io.EOF) &&
		(err != nil || command == nil || dec.Decode(new(any)) != io.EOF) {
		writeError(w, http.StatusBadRequest, "probe accepts an empty body or an empty JSON object")
		return
	}

	summary, err := c.ProbeOnce(r.Context())
	if err != nil {
		writeControlError(w, err)
		return
	}
	targets := make([]consoleProbeTarget, 0, len(summary.Targets))
	for _, sample := range summary.Targets {
		target := consoleProbeTarget{
			Plane: sample.Plane, TargetRef: targetKey(sample.Plane, sample.TargetRef),
			Health: sample.Status, FactsCount: sample.factsCount,
		}
		if sample.probeFailed {
			target.Error = "target probe failed"
		}
		targets = append(targets, target)
	}
	writeJSON(w, http.StatusOK, struct {
		CheckedAt time.Time            `json:"checked_at"`
		Targets   []consoleProbeTarget `json:"targets"`
	}{summary.CheckedAt, targets})
}
