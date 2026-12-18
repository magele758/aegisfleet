// Package ingest normalizes external telemetry webhooks and authenticated probes.
package ingest

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/magele758/aegisfleet/internal/domain"
)

// ParseBeszelWebhook parses a Beszel alert or event webhook into a signal.
func ParseBeszelWebhook(body []byte, now time.Time) (domain.SignalEnvelope, error) {
	var raw map[string]any
	if err := decodeObject(body, &raw); err != nil {
		return domain.SignalEnvelope{}, fmt.Errorf("parse beszel webhook: %w", err)
	}
	if title, message := stringValue(raw, "title"), stringValue(raw, "message"); title != "" || message != "" {
		text := strings.TrimSpace(title + " " + message)
		host := beszelSystemName(title, message)
		symptom := beszelSymptom(text)
		status := ""
		systemdUnit := beszelSystemdUnit(title, message)
		if systemdUnit != "" || strings.Contains(strings.ToLower(text), "systemd") {
			symptom = "service"
			status = beszelSystemdStatus(title, message, host)
		} else {
			hostless := stripBeszelHost(title, message, host)
			symptom = beszelSymptom(hostless)
			status = beszelStatus(hostless)
		}
		normalized := map[string]any{
			"target_ref":    host,
			"host_name":     host,
			"symptom_class": symptom,
			"raw_summary":   firstNonEmpty(message, title),
		}
		if systemdUnit != "" {
			normalized["workload"] = systemdUnit
		}
		// Structured state is authoritative; title/message inference is only for
		// notification payloads that do not carry an explicit state.
		if _, hasStatus := raw["status"]; !hasStatus {
			if _, firing := raw["firing"]; !firing {
				if _, state := raw["state"]; !state {
					if status != "" {
						normalized["status"] = status
					} else {
						normalized["status"] = beszelStatus(stripBeszelHost(title, message, host))
					}
				}
			}
		}
		raw = mergeAlert(raw, normalized)
	}
	return parseWebhook(raw, body, now, "beszel"), nil
}

func beszelSystemName(title, message string) string {
	texts := []string{title, message}
	for _, text := range texts {
		if unit := beszelSystemdUnit(text, ""); unit != "" {
			if on := indexASCIIFold(text, " on ", true); on >= 0 {
				fields := strings.Fields(text[on+4:])
				if len(fields) > 0 {
					return strings.Trim(fields[0], ",;:()[]")
				}
			}
		}
	}

	for _, text := range texts {
		if unit := beszelSystemdUnit(text, ""); unit != "" {
			unitPos := indexASCIIFold(text, unit, false)
			if colon := strings.IndexByte(text, ':'); colon > 0 && unitPos >= 0 && colon < unitPos {
				candidate := strings.TrimSpace(text[:colon])
				if candidate != "" && !strings.ContainsAny(candidate, " \t") {
					return candidate
				}
			}
		}
	}
	for _, text := range texts {
		start := strings.IndexByte(text, '[')
		if start >= 0 {
			if end := strings.IndexByte(text[start+1:], ']'); end >= 0 {
				if host := strings.TrimSpace(text[start+1 : start+1+end]); host != "" {
					return host
				}
			}
		}
	}
	for _, text := range texts {
		if on := indexASCIIFold(text, " on ", false); on >= 0 {
			fields := strings.Fields(text[on+4:])
			if len(fields) > 0 {
				if host := strings.Trim(fields[0], ",;:()[]"); host != "" {
					return host
				}
			}
		}
	}
	for _, text := range texts {
		if unit := beszelSystemdUnit(text, ""); unit != "" {
			continue
		}
		if colon := strings.IndexByte(text, ':'); colon > 0 {
			candidate := strings.TrimSpace(text[:colon])
			if candidate != "" && !strings.ContainsAny(candidate, " \t") && !strings.HasSuffix(candidate, ".service") && !strings.HasSuffix(candidate, ".target") {
				return candidate
			}
		}
	}
	return ""
}

// indexASCIIFold finds an ASCII needle in s using ASCII case-folding and returns
// an exact byte offset into s, avoiding index drift from UTF-8 case expansion.
func indexASCIIFold(s, needle string, last bool) int {
	n := len(needle)
	if n == 0 || len(s) < n {
		return -1
	}
	matchAt := func(i int) bool {
		for j := 0; j < n; j++ {
			a, b := s[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				return false
			}
		}
		return true
	}
	if last {
		for i := len(s) - n; i >= 0; i-- {
			if matchAt(i) {
				return i
			}
		}
		return -1
	}
	for i := 0; i <= len(s)-n; i++ {
		if matchAt(i) {
			return i
		}
	}
	return -1
}

func beszelSystemdUnit(title, message string) string {
	for _, text := range []string{title, message} {
		for _, field := range strings.FieldsFunc(text, func(r rune) bool {
			return !(r == '.' || r == '-' || r == '_' || r == '@' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z')
		}) {
			trimmed := strings.TrimRight(field, ".")
			lower := strings.ToLower(trimmed)
			for _, suffix := range []string{".service", ".socket", ".timer", ".target"} {
				if strings.HasSuffix(lower, suffix) && len(trimmed) > len(suffix) {
					base := trimmed[:len(trimmed)-len(suffix)]
					if strings.Trim(base, ".") != "" {
						return trimmed
					}
				}
			}
		}
	}
	return ""
}

func beszelSystemdStatus(title, message, host string) string {
	unit := beszelSystemdUnit(title, message)
	unitLower := strings.ToLower(unit)
	for _, text := range []string{title, message} {
		if unitLower == "" {
			continue
		}
		lower := strings.ToLower(text)
		at := strings.Index(lower, unitLower)
		if at < 0 {
			continue
		}
		after := strings.TrimSpace(lower[at+len(unitLower):])
		after = strings.TrimLeft(after, ".:;,")
		after = strings.TrimSpace(after)
		if rest, ok := strings.CutPrefix(after, "is "); ok {
			after = strings.TrimSpace(rest)
		}
		if on := strings.Index(after, " on "); on >= 0 {
			after = strings.TrimSpace(after[:on])
		}
		if status := systemdStatusToken(after); status != "" {
			return status
		}
	}
	for _, text := range []string{title, message} {
		if token := systemdStatusToken(strings.TrimSpace(text)); token != "" {
			return token
		}
	}
	if unitLower != "" {
		for _, candidate := range []string{title, message} {
			lower := strings.ToLower(candidate)
			if at := strings.Index(lower, unitLower); at >= 0 {
				return beszelStatus(stripBeszelHostLine(lower[at+len(unitLower):], host, false))
			}
		}
	}
	return beszelStatus(stripBeszelHost(title, message, host))
}

func systemdStatusToken(text string) string {
	fields := strings.Fields(strings.ToLower(strings.Trim(text, " \t.,;:()[]{}'\"")))
	if len(fields) == 0 {
		return ""
	}
	if len(fields) > 1 && fields[0] == "is" {
		fields = fields[1:]
	}
	switch fields[0] {
	case "failed", "failure", "inactive", "deactivating", "dead", "exited", "stopped":
		return "firing"
	case "active", "running", "started", "listening", "mounted":
		return "resolved"
	default:
		return ""
	}
}

func stripBeszelHost(title, message, host string) string {
	parts := make([]string, 0, 2)
	if cleaned := stripBeszelHostLine(title, host, true); cleaned != "" {
		parts = append(parts, cleaned)
	}
	if cleaned := stripBeszelHostLine(message, host, false); cleaned != "" {
		parts = append(parts, cleaned)
	}
	return strings.Join(parts, " ")
}

func stripBeszelHostLine(line, host string, isTitle bool) string {
	lower := strings.ToLower(strings.TrimSpace(line))
	if lower == "" {
		return ""
	}
	explicitHostStripped := false
	if strings.HasPrefix(lower, "[") {
		if end := strings.IndexByte(lower, ']'); end >= 0 {
			lower = strings.TrimSpace(lower[end+1:])
			explicitHostStripped = true
		}
	}
	if rest, ok := strings.CutPrefix(lower, "connection to "); ok {
		if _, afterIs, hasIs := strings.Cut(rest, " is "); hasIs {
			lower = "connection is " + strings.TrimSpace(afterIs)
			explicitHostStripped = true
		}
	}
	if on := strings.Index(lower, " on "); on >= 0 {
		lower = strings.TrimSpace(lower[:on])
		explicitHostStripped = true
	}
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		for _, prefix := range []string{h + ":", h + " "} {
			if rest, ok := strings.CutPrefix(lower, prefix); ok {
				lower = strings.TrimSpace(rest)
				explicitHostStripped = true
			}
		}
	}
	// Beszel native threshold titles lead with an unbracketed system name, e.g.
	// "recovered-node CPU above threshold" or "up-host Disk below threshold".
	// Only apply on title lines that have not already had an explicit host form
	// stripped, and never strip status/recovery keywords as a putative hostname.
	if isTitle && !explicitHostStripped {
		if first, rest, ok := strings.Cut(lower, " "); ok {
			rest = strings.TrimSpace(rest)
			if first != "" && !strings.Contains(first, ":") && !isBeszelStatusLeadWord(first) && startsWithBeszelAlertMetric(rest) {
				lower = rest
			}
		}
	}
	return lower
}

func isBeszelStatusLeadWord(word string) bool {
	switch word {
	case "resolved", "recovered", "active", "running", "up", "ok", "normal",
		"failed", "failure", "inactive", "down", "offline",
		"alert", "warning", "critical", "error", "high", "low":
		return true
	default:
		return false
	}
}

func startsWithBeszelAlertMetric(s string) bool {
	for _, prefix := range []string{
		"cpu ", "memory ", "disk ", "bandwidth ", "temperature ",
		"battery ", "load ", "gpu ", "status ", "swap ", "network ",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func beszelSymptom(text string) string {
	lower := strings.ToLower(text)
	for _, symptom := range []string{"temperature", "bandwidth", "memory", "status", "disk", "cpu", "gpu"} {
		if strings.Contains(lower, symptom) {
			return symptom
		}
	}
	return firstNonEmpty(text, "unknown")
}

func beszelStatus(text string) string {
	lower := strings.ToLower(text)
	for _, recovery := range []string{"resolved", "recovered", "back up", "is up"} {
		if strings.Contains(lower, recovery) {
			return "resolved"
		}
	}
	for _, alert := range []string{"failed", "inactive", "down", "offline", "above", "exceeded"} {
		if strings.Contains(lower, alert) {
			return "firing"
		}
	}
	if strings.Contains(lower, "active") || strings.Contains(lower, "running") || strings.Contains(lower, " up") {
		return "resolved"
	}
	return "firing"
}

// ParseUptimeKumaWebhook parses an Uptime Kuma notification webhook into a signal.
func ParseUptimeKumaWebhook(body []byte, now time.Time) (domain.SignalEnvelope, error) {
	var raw map[string]any
	if err := decodeObject(body, &raw); err != nil {
		return domain.SignalEnvelope{}, fmt.Errorf("parse uptime kuma webhook: %w", err)
	}
	if heartbeat, monitor := firstMap(raw, "heartbeat"), firstMap(raw, "monitor"); heartbeat != nil {
		normalized := map[string]any{
			"target_ref":    firstNonEmpty(stringValue(monitor, "name"), stringValue(monitor, "url")),
			"host_name":     stringValue(monitor, "url"),
			"symptom_class": firstNonEmpty(stringValue(monitor, "name"), "uptime_kuma"),
			"raw_summary":   firstNonEmpty(stringValue(heartbeat, "msg"), stringValue(raw, "msg")),
			"timestamp":     stringValue(heartbeat, "time"),
		}
		switch stringValue(heartbeat, "status") {
		case "0":
			normalized["status"] = "down"
		case "1":
			normalized["status"] = "up"
		case "2":
			normalized["status"] = "pending"
		}
		raw = mergeAlert(raw, normalized)
	}
	return parseWebhook(raw, body, now, "uptime_kuma"), nil
}

// ParseGenericAlertWebhook parses conventional Alertmanager-compatible alert JSON.
// For a batch, the first alert supplies the primary target while all batch labels and
// annotations remain in the raw payload for later inspection.
func ParseGenericAlertWebhook(body []byte, now time.Time) (domain.SignalEnvelope, error) {
	var raw map[string]any
	if err := decodeObject(body, &raw); err != nil {
		return domain.SignalEnvelope{}, fmt.Errorf("parse generic alert webhook: %w", err)
	}
	return parseWebhook(raw, body, now, genericSource(raw)), nil
}

func decodeObject(body []byte, out *map[string]any) error {
	if len(body) == 0 {
		return errors.New("empty body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if *out == nil {
		return errors.New("expected JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON values")
		}
		return fmt.Errorf("trailing JSON: %w", err)
	}
	return nil
}

func genericSource(raw map[string]any) string {
	if strings.EqualFold(stringValue(raw, "source"), "alertmanager") || raw["alerts"] != nil || raw["commonLabels"] != nil {
		return "alertmanager"
	}
	return firstNonEmpty(stringValue(raw, "source"), "generic")
}

func parseWebhook(raw map[string]any, body []byte, now time.Time, source string) domain.SignalEnvelope {
	now = utcOrNow(now)
	item := raw
	if alerts, ok := raw["alerts"].([]any); ok && len(alerts) > 0 {
		if first, ok := alerts[0].(map[string]any); ok {
			item = mergeAlert(raw, first)
		}
	}
	labels := stringMap(firstMap(item, "labels"))
	if len(labels) == 0 {
		labels = stringMap(firstMap(raw, "labels"))
	}
	annotations := stringMap(firstMap(item, "annotations"))
	for k, v := range annotations {
		if _, exists := labels[k]; !exists {
			labels["annotation."+k] = v
		}
	}
	// Alertmanager's commonLabels are useful even when an individual alert is sparse.
	for k, v := range stringMap(firstMap(raw, "commonLabels")) {
		if _, exists := labels[k]; !exists {
			labels[k] = v
		}
	}

	status := strings.ToLower(firstNonEmpty(stringValue(item, "status"), stringValue(raw, "status"), stringValue(raw, "state")))
	firing := boolValue(item, "firing")
	if _, exists := item["firing"]; !exists {
		firing = status == "firing" || status == "down" || status == "error" || status == "failed" || status == "critical" || status == "alerting"
	}
	if status == "resolved" || status == "up" || status == "ok" || status == "normal" {
		firing = false
	}

	severity := normalizeSeverity(firstNonEmpty(stringValue(item, "severity"), labels["severity"], labels["priority"], stringValue(raw, "severity")), firing)
	userVisible := boolValue(item, "user_visible")
	if _, exists := item["user_visible"]; !exists {
		userVisible = boolValue(raw, "user_visible")
	}
	if !userVisible {
		// Critical/page alerts are visible by convention; informational recovery is not.
		userVisible = severity == "page" && firing
	}

	observed := timestamp(item, now)
	if observed.Equal(now) {
		observed = timestamp(raw, now)
	}
	plane := inferPlane(item, raw, labels)
	target := firstNonEmpty(stringValue(item, "target_ref"), stringValue(item, "target"), stringValue(item, "instance"), stringValue(item, "host"), stringValue(item, "hostname"), stringValue(item, "monitor_name"), labels["target_ref"], labels["instance"], labels["host"], labels["hostname"], labels["job"])
	host := firstNonEmpty(stringValue(item, "host_name"), stringValue(item, "hostname"), stringValue(item, "host"), labels["host"], labels["hostname"])
	namespace := firstNonEmpty(stringValue(item, "namespace"), labels["namespace"])
	workload := firstNonEmpty(stringValue(item, "workload"), stringValue(item, "service"), labels["workload"], labels["deployment"], labels["pod"])
	if target == "" {
		target = firstNonEmpty(workload, host, namespace, source)
	}
	symptom := firstNonEmpty(stringValue(item, "symptom_class"), stringValue(item, "alertname"), stringValue(item, "alert"), stringValue(item, "name"), labels["alertname"], stringValue(raw, "title"), stringValue(raw, "monitor_name"), stringValue(raw, "monitor"), "unknown")
	summary := firstNonEmpty(stringValue(item, "raw_summary"), stringValue(item, "summary"), stringValue(item, "alert"), annotations["summary"], stringValue(raw, "message"), stringValue(raw, "msg"), symptom)
	metrics := numberMap(firstMap(item, "metrics"))
	if len(metrics) == 0 {
		metrics = numberMap(firstMap(item, "values"))
	}
	if len(metrics) == 0 {
		metrics = numberMap(firstMap(raw, "metrics"))
	}

	return domain.SignalEnvelope{
		SignalID: uuid.NewString(), Source: source, Plane: plane, TargetRef: target,
		HostName: host, Namespace: namespace, Workload: workload, SymptomClass: symptom,
		Severity: severity, UserVisible: userVisible, Firing: firing, ObservedAt: observed.UTC(),
		SourceTrust: domain.TrustUntrustedText, Labels: labels, Metrics: metrics,
		RawSummary: summary, RawPayload: append([]byte(nil), body...),
	}
}

func mergeAlert(root, alert map[string]any) map[string]any {
	merged := make(map[string]any, len(root)+len(alert))
	for k, v := range root {
		merged[k] = v
	}
	for k, v := range alert {
		merged[k] = v
	}
	return merged
}

func inferPlane(item, raw map[string]any, labels map[string]string) domain.Plane {
	p := strings.ToLower(firstNonEmpty(stringValue(item, "plane"), stringValue(raw, "plane"), labels["plane"], labels["cluster"], labels["namespace"]))
	if p == "k8s" || p == "kubernetes" || labels["namespace"] != "" || labels["pod"] != "" || labels["deployment"] != "" {
		return domain.PlaneK8s
	}
	return domain.PlaneHost
}

func timestamp(m map[string]any, fallback time.Time) time.Time {
	for _, key := range []string{"observed_at", "observedAt", "timestamp", "time", "startsAt", "start_at", "created_at", "createdAt", "last_changed"} {
		if v, ok := m[key]; ok {
			if t := parseTime(v); !t.IsZero() {
				return t.UTC()
			}
		}
	}
	return fallback.UTC()
}

func parseTime(v any) time.Time {
	switch x := v.(type) {
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, x); err == nil {
				return t
			}
		}
		if n, err := strconv.ParseFloat(x, 64); err == nil {
			return unixTime(n)
		}
	case float64:
		return unixTime(x)
	case json.Number:
		if n, err := x.Float64(); err == nil {
			return unixTime(n)
		}
	}
	return time.Time{}
}

func unixTime(n float64) time.Time {
	if n > 1e12 {
		n /= 1000
	}
	sec := int64(n)
	nano := int64((n - float64(sec)) * 1e9)
	return time.Unix(sec, nano).UTC()
}

func normalizeSeverity(v string, firing bool) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "critical", "crit", "fatal", "emergency", "high", "page", "p0", "p1":
		return "page"
	case "warning", "warn", "medium", "p2":
		return "warn"
	case "info", "informational", "low", "p3":
		return "info"
	default:
		if firing {
			return "warn"
		}
		return "info"
	}
}

func boolValue(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(x))
		return b
	case float64:
		return x != 0
	case json.Number:
		n, _ := x.Float64()
		return n != 0
	}
	return false
}

func stringValue(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		switch x := v.(type) {
		case string:
			return strings.TrimSpace(x)
		case json.Number:
			return x.String()
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		}
	}
	return ""
}
func firstMap(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}
func stringMap(m map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if s := stringValue(map[string]any{"v": v}, "v"); s != "" {
			out[k] = s
		}
	}
	return out
}
func numberMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		switch v.(type) {
		case float64, float32, int, int64, json.Number:
			out[k] = v
		}
	}
	return out
}
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
func utcOrNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

// FromProbeSignal marks a deterministic authenticated probe as trusted. The input
// envelope is copied, receives a fresh ID, and has its timestamp normalized to UTC.
func FromProbeSignal(signal domain.SignalEnvelope) domain.SignalEnvelope {
	signal.SignalID = uuid.NewString()
	signal.SourceTrust = domain.TrustAuthenticatedProbe
	signal.ObservedAt = utcOrNow(signal.ObservedAt)
	if signal.Source == "" {
		signal.Source = "probe"
	}
	return signal
}

// AuthMiddleware protects webhook handlers using a bearer token or X-Aegis-Token.
func AuthMiddleware(token string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := ""
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[len("Bearer "):])
		}
		if provided == "" {
			provided = r.Header.Get("X-Aegis-Token")
		}
		ok := token != "" && len(provided) == len(token) && subtle.ConstantTimeCompare([]byte(provided), []byte(token)) == 1
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
