package app

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

func (c *ControlPlane) consoleRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/overview", c.serveOverview)
	mux.HandleFunc("GET /api/v1/guardrails", c.serveGuardrails)
	mux.HandleFunc("GET /api/v1/runbooks", c.serveRunbooks)
	mux.HandleFunc("GET /api/v1/incidents/{id}/card", c.serveIncidentCard)
	mux.HandleFunc("GET /api/v1/incidents/{id}/events", c.serveIncidentEvents)
	mux.HandleFunc("GET /api/v1/outbox", c.serveConsoleOutbox)
	mux.HandleFunc("POST /api/v1/incidents/{id}/ack", c.consoleMutationGuard(humanHandler(c.AckIncident)))
	mux.HandleFunc("POST /api/v1/incidents/{id}/takeover", c.consoleMutationGuard(humanHandler(c.TakeoverIncident)))
	mux.HandleFunc("POST /api/v1/incidents/{id}/dismiss", c.consoleMutationGuard(humanHandler(c.DismissIncident)))
	mux.HandleFunc("POST /api/v1/incidents/{id}/approve", c.consoleMutationGuard(c.serveApproveIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/reject", c.consoleMutationGuard(c.serveRejectIncident))
	mux.HandleFunc("POST /api/v1/kill-switch", c.consoleMutationGuard(c.serveKillSwitch))
	mux.HandleFunc("POST /api/v1/runbooks/{id}/unlock", c.consoleMutationGuard(c.serveUnlockRunbook))
	mux.HandleFunc("POST /api/v1/probe", c.consoleMutationGuard(c.serveConsoleProbe))
}

type consoleOverview struct {
	HubID              string               `json:"hub_id"`
	Version            string               `json:"version"`
	Ready              bool                 `json:"ready"`
	AutonomyCeiling    domain.AutonomyLevel `json:"autonomy_ceiling"`
	RemediationEnabled bool                 `json:"remediation_enabled"`
	KillSwitchActive   bool                 `json:"kill_switch_active"`
	PollIntervalSec    int                  `json:"poll_interval_sec"`
	LastPollAt         *time.Time           `json:"last_poll_at"`
	UptimeSeconds      int64                `json:"uptime_seconds"`
	AuthRequired       bool                 `json:"auth_required"`
	Advisor            consoleAdvisor       `json:"advisor"`
	DispatchChannels   []string             `json:"dispatch_channels"`
	Watchdog           consoleWatchdog      `json:"watchdog"`
	IncidentCounts     consoleIncidentCount `json:"incident_counts"`
	OutboxCounts       consoleOutboxCount   `json:"outbox_counts"`
	Hosts              []consoleHost        `json:"hosts"`
	Clusters           []consoleCluster     `json:"clusters"`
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
		AutonomyCeiling:    c.effectiveOverviewAutonomy(),
		RemediationEnabled: c.cfg.Remediation.Enabled,
		KillSwitchActive:   c.killSwitchActive(),
		PollIntervalSec:    c.cfg.PollIntervalSec,
		LastPollAt:         c.lastPoll.Load(), UptimeSeconds: int64(time.Since(c.startedAt) / time.Second),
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

// Error diagnostics can contain credential-bearing URLs or connection strings.
const canonicalSnapshotPrefix = "snap://sha256/"

var (
	consoleURLPattern        = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s<>"']+`)
	consoleEscapedURLPattern = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*:\\/\\/[^\s<>"']+`)
)

func isCanonicalSnapshotRef(value string) bool {
	if !strings.HasPrefix(value, canonicalSnapshotPrefix) || len(value) != len(canonicalSnapshotPrefix)+64 {
		return false
	}
	for i := len(canonicalSnapshotPrefix); i < len(value); i++ {
		ch := value[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func redactConsoleURLs(value string) string {
	redacted := consoleURLPattern.ReplaceAllStringFunc(value, func(match string) string {
		if isCanonicalSnapshotRef(match) {
			return match
		}
		return "[redacted URL]"
	})
	return consoleEscapedURLPattern.ReplaceAllString(redacted, "[redacted URL]")
}

func parseHostPortNumber(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 5 || raw[0] == '0' {
		return "", false
	}
	value := 0
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < '0' || b > '9' {
			return "", false
		}
		value = value*10 + int(b-'0')
	}
	if value < 1 || value > 65535 {
		return "", false
	}
	return strconv.Itoa(value), true
}

func parseRequestHost(rawHost string) (canonHost string, port string, hasPort bool, ok bool) {
	if rawHost == "" {
		return "", "", false, false
	}
	for i := 0; i < len(rawHost); i++ {
		b := rawHost[i]
		if b <= 0x20 || b >= 0x7f {
			return "", "", false, false
		}
		switch b {
		case '/', '\\', '@', '?', '#':
			return "", "", false, false
		}
	}
	if strings.HasPrefix(rawHost, "[") {
		end := strings.IndexByte(rawHost, ']')
		if end <= 1 {
			return "", "", false, false
		}
		inner := rawHost[1:end]
		if strings.ContainsRune(inner, '%') {
			return "", "", false, false
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return "", "", false, false
		}
		rest := rawHost[end+1:]
		if rest == "" {
			return addr.String(), "", false, true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", false, false
		}
		parsedPort, validPort := parseHostPortNumber(rest[1:])
		if !validPort {
			return "", "", false, false
		}
		return addr.String(), parsedPort, true, true
	}

	colonCount := strings.Count(rawHost, ":")
	if colonCount > 1 {
		return "", "", false, false
	}
	hostPart := rawHost
	if colonCount == 1 {
		var portPart string
		hostPart, portPart, _ = strings.Cut(rawHost, ":")
		parsedPort, validPort := parseHostPortNumber(portPart)
		if !validPort {
			return "", "", false, false
		}
		port, hasPort = parsedPort, true
	}
	if hostPart == "" {
		return "", "", false, false
	}
	if addr, err := netip.ParseAddr(hostPart); err == nil {
		if !addr.Is4() {
			return "", "", false, false
		}
		return addr.String(), port, hasPort, true
	}
	if strings.HasPrefix(hostPart, ".") || strings.HasSuffix(hostPart, ".") || strings.Contains(hostPart, "..") {
		return "", "", false, false
	}
	for i := 0; i < len(hostPart); i++ {
		b := hostPart[i]
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-') {
			return "", "", false, false
		}
	}
	return strings.ToLower(hostPart), port, hasPort, true
}

func isLoopbackHost(rawHost string) bool {
	canonHost, _, _, ok := parseRequestHost(rawHost)
	if !ok {
		return false
	}
	if canonHost == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(canonHost); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func isSameOriginAsRequest(rawValue, reqHost string, allowPath bool) bool {
	reqCanonHost, reqPort, reqHasPort, ok := parseRequestHost(reqHost)
	if !ok {
		return false
	}
	rawValue = strings.TrimSpace(rawValue)
	if rawValue == "" || strings.EqualFold(rawValue, "null") {
		return false
	}
	u, err := url.Parse(rawValue)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.User != nil || u.Host == "" {
		return false
	}
	if !allowPath {
		if u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(rawValue, "?#") {
			return false
		}
	}
	origHost, origPort, origHasPort, ok := parseRequestHost(u.Host)
	if !ok {
		return false
	}
	if origHost != reqCanonHost {
		return false
	}
	defaultPort := "80"
	if u.Scheme == "https" {
		defaultPort = "443"
	}
	effOrigPort := origPort
	if !origHasPort {
		effOrigPort = defaultPort
	}
	effReqPort := reqPort
	if !reqHasPort {
		effReqPort = defaultPort
	}
	return effOrigPort == effReqPort
}

func (c *ControlPlane) consoleLoopbackHostGuard(next http.Handler, jsonError bool) http.Handler {
	deny := func(w http.ResponseWriter, message string) {
		if jsonError {
			writeError(w, http.StatusForbidden, message)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, message, http.StatusForbidden)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Host")) > 1 {
			deny(w, "duplicate Host header is forbidden")
			return
		}
		if c.cfg.WebhookToken == "" {
			if !isLoopbackHost(r.Host) {
				deny(w, "loopback Host header required")
				return
			}
			if origins := r.Header.Values("Origin"); len(origins) > 0 {
				if len(origins) != 1 || !isSameOriginAsRequest(origins[0], r.Host, false) {
					deny(w, "cross-origin request is forbidden")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (c *ControlPlane) consoleMutationGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for _, contentType := range r.Header.Values("Content-Type") {
			mediaType, _, _ := strings.Cut(contentType, ";")
			switch strings.ToLower(strings.TrimSpace(mediaType)) {
			case "application/x-www-form-urlencoded", "multipart/form-data", "text/plain":
				writeError(w, http.StatusForbidden, "form content types are forbidden for console actions")
				return
			}
		}
		if c.cfg.WebhookToken == "" {
			vals := r.Header.Values("X-Aegis-Console")
			if len(vals) != 1 || vals[0] != "1" {
				writeError(w, http.StatusForbidden, "console actions without a token require X-Aegis-Console header")
				return
			}
		} else if r.Header.Get("X-Aegis-Console") != "1" && r.Header.Get("X-Aegis-Token") == "" && r.Header.Get("Authorization") == "" {
			writeError(w, http.StatusForbidden, "console actions require a console or authorization header")
			return
		}
		if len(r.Header.Values("Host")) > 1 {
			writeError(w, http.StatusForbidden, "duplicate Host header is forbidden")
			return
		}
		if sfs := r.Header.Values("Sec-Fetch-Site"); len(sfs) > 0 {
			if len(sfs) != 1 || sfs[0] != "same-origin" {
				writeError(w, http.StatusForbidden, "cross-site console actions are forbidden")
				return
			}
		}
		if origins := r.Header.Values("Origin"); len(origins) > 0 {
			if len(origins) != 1 || !isSameOriginAsRequest(origins[0], r.Host, false) {
				writeError(w, http.StatusForbidden, "cross-origin console actions are forbidden")
				return
			}
		}
		if referers := r.Header.Values("Referer"); len(referers) > 0 {
			if len(referers) != 1 || !isSameOriginAsRequest(referers[0], r.Host, true) {
				writeError(w, http.StatusForbidden, "cross-origin referer is forbidden for console actions")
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
		} else {
			if !isConsoleLoopback(r.RemoteAddr) {
				writeError(w, http.StatusForbidden, "console actions without a token require a loopback connection")
				return
			}
			if !isLoopbackHost(r.Host) {
				writeError(w, http.StatusForbidden, "console actions without a token require a loopback Host header")
				return
			}
		}
		next.ServeHTTP(w, r)
	}
}

func isConsoleLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.WithZone("").Unmap().IsLoopback()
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

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCommandBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON token")
		}
		return err
	}
	return nil
}

func (c *ControlPlane) serveGuardrails(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, c.GetGuardrailsStatus(r.Context()))
}

func (c *ControlPlane) serveRunbooks(w http.ResponseWriter, r *http.Request) {
	runbooks, err := c.ListRunbooks(r.Context())
	if err != nil {
		writeControlError(w, err)
		return
	}
	if runbooks == nil {
		runbooks = []RunbookStatus{}
	}
	writeJSON(w, http.StatusOK, runbooks)
}

func (c *ControlPlane) serveApproveIncident(w http.ResponseWriter, r *http.Request) {
	var cmd struct {
		Actor    string `json:"actor"`
		TicketID string `json:"ticket_id"`
	}
	if err := decodeStrictJSON(w, r, &cmd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid approve command")
		return
	}
	actor := strings.TrimSpace(cmd.Actor)
	if actor == "" {
		writeError(w, http.StatusBadRequest, "approve command requires actor")
		return
	}
	incident, err := c.ApproveIncident(r.Context(), r.PathValue("id"), strings.TrimSpace(cmd.TicketID), actor)
	if err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sanitizeIncidentForAPI(incident))
}

func (c *ControlPlane) serveRejectIncident(w http.ResponseWriter, r *http.Request) {
	var cmd struct {
		Actor    string `json:"actor"`
		TicketID string `json:"ticket_id"`
		Reason   string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, &cmd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid reject command")
		return
	}
	actor := strings.TrimSpace(cmd.Actor)
	if actor == "" {
		writeError(w, http.StatusBadRequest, "reject command requires actor")
		return
	}
	incident, err := c.RejectIncident(r.Context(), r.PathValue("id"), strings.TrimSpace(cmd.TicketID), actor, strings.TrimSpace(cmd.Reason))
	if err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sanitizeIncidentForAPI(incident))
}

func (c *ControlPlane) serveKillSwitch(w http.ResponseWriter, r *http.Request) {
	var cmd struct {
		Scope  string                 `json:"scope"`
		Target string                 `json:"target"`
		State  domain.KillSwitchState `json:"state"`
		Actor  string                 `json:"actor"`
	}
	if err := decodeStrictJSON(w, r, &cmd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid kill-switch command")
		return
	}
	actor := strings.TrimSpace(cmd.Actor)
	if actor == "" {
		writeError(w, http.StatusBadRequest, "kill-switch command requires actor")
		return
	}
	if err := c.SetKillSwitch(r.Context(), cmd.Scope, cmd.Target, cmd.State, actor); err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.GetGuardrailsStatus(r.Context()))
}

func (c *ControlPlane) serveUnlockRunbook(w http.ResponseWriter, r *http.Request) {
	var cmd struct {
		Actor string `json:"actor"`
	}
	if err := decodeStrictJSON(w, r, &cmd); err != nil {
		writeError(w, http.StatusBadRequest, "invalid unlock command")
		return
	}
	actor := strings.TrimSpace(cmd.Actor)
	if actor == "" {
		writeError(w, http.StatusBadRequest, "unlock command requires actor")
		return
	}
	if err := c.UnlockRunbookL3(r.Context(), r.PathValue("id"), actor); err != nil {
		writeControlError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c.GetGuardrailsStatus(r.Context()))
}
