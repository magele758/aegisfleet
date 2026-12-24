// Package correlate deduplicates normalized signals and applies paging budgets.
package correlate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const defaultFlapWindow = 5 * time.Minute

// Decision is the deterministic result of correlating one signal.
// DedupKey is stable for the signal's target and symptom family. A true
// ShouldCreateOrAttach means the signal belongs to an incident (new or open).
// ShouldPage is independently budgeted and only applies to user-visible
// firing signals.
type Decision struct {
	DedupKey             string
	ShouldCreateOrAttach bool
	ShouldPage           bool
	SuppressedReason     string
	CrossLayerMerged     bool
}

type observation struct {
	last   time.Time
	family string
}

// Correlator is a concurrency-safe in-memory correlator. It intentionally
// stores only the small amount of temporal state needed for flap suppression
// and the per-target page budget; durable incident state remains the caller's
// responsibility.
type Correlator struct {
	mu       sync.Mutex
	defaults domain.RuntimeDefaults
	groups   map[string]observation
	pages    map[string]time.Time
}

// NewCorrelator creates a correlator using the supplied runtime defaults. A
// zero PageBudgetWindow uses the contract's ten-minute page budget.
func NewCorrelator(defaults domain.RuntimeDefaults) *Correlator {
	if defaults.PageBudgetWindow <= 0 {
		defaults.PageBudgetWindow = 10 * time.Minute
	}
	return &Correlator{
		defaults: defaults,
		groups:   make(map[string]observation),
		pages:    make(map[string]time.Time),
	}
}

// Decide deduplicates and budgets one normalized signal. Signals in a flap
// window attach to the existing incident but do not page again. Reason signals
// are retained for correlation and never page. All timestamps used for state
// are UTC; a missing observation timestamp uses the current UTC instant.
func (c *Correlator) Decide(signal domain.SignalEnvelope) Decision {
	when := signal.ObservedAt
	if when.IsZero() {
		when = time.Now().UTC()
	} else {
		when = when.UTC()
	}
	key, originalFamily := dedupKey(signal)
	target := targetKey(signal)

	c.mu.Lock()
	defer c.mu.Unlock()

	previous, seen := c.groups[key]
	c.groups[key] = observation{last: when, family: originalFamily}
	decision := Decision{
		DedupKey:             key,
		ShouldCreateOrAttach: true,
	}
	if seen && withinWindow(previous.last, when, defaultFlapWindow) {
		decision.SuppressedReason = "flap_window"
		// Since both layer-specific families deliberately hash to the same key,
		// a family change on a Windows GPU host is the cross-layer merge signal.
		if previous.family != originalFamily && windowsHost(signal) {
			decision.CrossLayerMerged = true
		}
	}
	if isReason(signal) {
		decision.ShouldPage = false
		decision.SuppressedReason = "reason_signal"
		return decision
	}
	if !signal.UserVisible || !signal.Firing {
		decision.ShouldPage = false
		if decision.SuppressedReason == "" {
			decision.SuppressedReason = "not_user_visible_or_not_firing"
		}
		return decision
	}
	if seen && withinWindow(previous.last, when, defaultFlapWindow) {
		decision.ShouldPage = false
		return decision
	}
	if lastPage, ok := c.pages[target]; ok && withinWindow(lastPage, when, c.defaults.PageBudgetWindow) {
		decision.ShouldPage = false
		decision.SuppressedReason = "page_budget"
		return decision
	}
	c.pages[target] = when
	decision.ShouldPage = true
	return decision
}

func withinWindow(previous, current time.Time, window time.Duration) bool {
	if window <= 0 || previous.IsZero() || current.Before(previous) {
		return false
	}
	return current.Sub(previous) < window
}

func targetKey(signal domain.SignalEnvelope) string {
	// HostName is authoritative for the Windows+WSL2 cross-layer case: the
	// memory probe and service/port probe may use different target_ref values.
	if windowsHost(signal) && signal.HostName != "" {
		return signal.HostName
	}
	if signal.TargetRef != "" {
		return signal.TargetRef
	}
	if signal.HostName != "" {
		return signal.HostName
	}
	if signal.Namespace != "" || signal.Workload != "" {
		return signal.Namespace + "/" + signal.Workload
	}
	return "unknown"
}

func normalized(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastSep := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastSep = false
		} else if !lastSep {
			b.WriteByte('-')
			lastSep = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func hasAny(s string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(s, term) {
			return true
		}
	}
	return false
}

func windowsHost(signal domain.SignalEnvelope) bool {
	parts := []string{signal.HostName, signal.TargetRef, signal.Labels["os"], signal.Labels["role"], signal.Labels["platform"]}
	s := strings.ToLower(strings.Join(parts, " "))
	return hasAny(s, "windows", "win-gpu", "windows-wsl", "wsl2")
}

func stripHostPrefixLower(summary string, hosts ...string) string {
	lower := strings.ToLower(strings.TrimSpace(summary))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		for _, prefix := range []string{"[" + host + "]", host + ":"} {
			if rest, ok := strings.CutPrefix(lower, prefix); ok {
				lower = strings.TrimSpace(rest)
			}
		}
	}
	return lower
}

func hasSystemdWorkload(workload string) bool {
	workload = strings.TrimRight(strings.ToLower(strings.TrimSpace(workload)), ".")
	for _, suffix := range []string{".service", ".socket", ".timer", ".target"} {
		if strings.HasSuffix(workload, suffix) {
			base := strings.TrimSuffix(workload, suffix)
			if base != "" && strings.Trim(base, ".") != "" {
				return true
			}
		}
	}
	return false
}

func symptomFamily(signal domain.SignalEnvelope) string {
	s := normalized(signal.SymptomClass)
	// Non-paging drift and warning symptoms must keep their own dedup key so
	// they cannot flap-suppress a later paging failure on the same host.
	switch s {
	case "win-service-config-drift", "win-service-warn", "win-proxy-session-drift",
		"win-update-policy-drift", "win-reboot-pending", "win-nic-power-drift",
		"win-planned-reboot", "win-nic-reset", "wsl-memory-high":
		return s
	}
	// Notification summaries often mention a host before describing its state.
	// Remove that prefix before matching state words (e.g. a host named "active").
	lower := strings.Join([]string{
		strings.ToLower(signal.SymptomClass),
		strings.ToLower(signal.Source),
		stripHostPrefixLower(signal.RawSummary, signal.HostName, signal.TargetRef),
	}, " ")
	if hasAny(lower, "heartbeat", "heart-beat", "deadman", "dead-man", "tailscale heartbeat") {
		return "heartbeat"
	}
	if s == "service" || s == "systemd" || hasSystemdWorkload(signal.Workload) || hasSystemdWorkload(signal.SymptomClass) {
		return "service"
	}
	// These are the two layers of the Windows+WSL2 GPU failure mode. Keep a
	// common family so either signal can attach to the already-open incident.
	if hasAny(lower, "wsl", "wsl2", "oom", "memory", "ram") && windowsHost(signal) {
		return "windows-gpu-memory"
	}
	if hasAny(lower, "inference", "vllm", "comfy", "port", "gpu", "nvml", "nvidia", "xid") && windowsHost(signal) {
		return "windows-gpu-inference"
	}
	if hasAny(lower, "reason", "cause", "context") {
		return "reason"
	}
	if hasAny(lower, "service", "systemd", "container", "workload") {
		return "service"
	}
	if hasAny(lower, "disk", "storage", "inode") {
		return "disk"
	}
	if hasAny(lower, "network", "tunnel", "reachable", "connectivity") {
		return "network"
	}
	if hasAny(lower, "latency", "timeout", "availability", "slo") {
		return "availability"
	}
	if s == "" {
		return "unknown"
	}
	return s
}

func dedupKey(signal domain.SignalEnvelope) (string, string) {
	family := symptomFamily(signal)
	keyFamily := family
	// WSL memory and inference/GPU probe failures intentionally share a
	// cross-layer key on a Windows GPU host.
	if windowsHost(signal) && (family == "windows-gpu-memory" || family == "windows-gpu-inference") {
		keyFamily = "windows-gpu-failure"
	}
	// Cross-layer Windows GPU failures intentionally use only the canonical host
	// target: WSL memory and inference probes may carry different workload or
	// namespace metadata but still belong to one incident.
	var material string
	if keyFamily == "windows-gpu-failure" {
		material = fmt.Sprintf("%s|%s|%s", signal.Plane, targetKey(signal), keyFamily)
	} else {
		// Include namespace/workload where available for ordinary same-node
		// grouping while keeping distinct workloads separate.
		material = fmt.Sprintf("%s|%s|%s|%s|%s", signal.Plane, targetKey(signal), signal.Namespace, signal.Workload, keyFamily)
	}
	h := sha256.Sum256([]byte(material))
	return hex.EncodeToString(h[:]), family
}

func isReason(signal domain.SignalEnvelope) bool {
	role := strings.ToLower(strings.TrimSpace(signal.Labels["signal_role"]))
	if role == "reason" || role == "cause" || strings.EqualFold(signal.Severity, "reason") {
		return true
	}
	return symptomFamily(signal) == "reason"
}

// ComputeSeverityMu returns the equal-weight arithmetic mean of alert count,
// failed-probe count, and capacity-loss count. A zero input tuple safely
// returns zero.
func ComputeSeverityMu(alerts, failedProbes, capacityLosses int) float64 {
	return (float64(alerts) + float64(failedProbes) + float64(capacityLosses)) / 3
}
