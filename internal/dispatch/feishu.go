package dispatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// ErrDeliveryAmbiguous indicates the remote may have accepted a non-idempotent
// delivery, but the response could not be validated. Retrying could duplicate it.
var ErrDeliveryAmbiguous = errors.New("delivery outcome is ambiguous")

const (
	// ChannelFeishu is the outbox channel name for the Feishu interactive card.
	ChannelFeishu = "feishu"
	// DefaultFeishuWebhookEnv is used when DispatchCfg.FeishuWebhookEnv is empty.
	DefaultFeishuWebhookEnv = "AEGISFLEET_FEISHU_WEBHOOK_URL"

	maxWebhookBody = 1 << 20
)

// FeishuDispatcher posts an interactive card to a Feishu/Lark custom bot webhook.
// The webhook URL is read from WebhookURL, or from the environment variable named
// by WebhookEnv (default AEGISFLEET_FEISHU_WEBHOOK_URL). URLs are redacted in errors and logs.
type FeishuDispatcher struct {
	WebhookURL string
	WebhookEnv string
	HTTPClient *http.Client
	// Logf, when set, receives diagnostics. The webhook URL is always redacted.
	Logf func(format string, args ...any)
}

var _ domain.Dispatcher = (*FeishuDispatcher)(nil)

// NewFeishuDispatcher builds a dispatcher from the shared dispatch config.
func NewFeishuDispatcher(cfg domain.DispatchCfg) *FeishuDispatcher {
	return &FeishuDispatcher{
		WebhookURL: cfg.FeishuWebhookURL,
		WebhookEnv: cfg.FeishuWebhookEnv,
	}
}

// Channel implements domain.Dispatcher.
func (d *FeishuDispatcher) Channel() string { return ChannelFeishu }

// Send posts the card and requires HTTP 2xx plus a Feishu body with code == 0.
func (d *FeishuDispatcher) Send(ctx context.Context, card domain.IncidentCard) error {
	if d == nil {
		return fmt.Errorf("feishu dispatcher is nil")
	}
	webhook := d.resolveWebhookURL()
	if webhook == "" {
		return fmt.Errorf("feishu webhook url is not configured")
	}
	payload, err := BuildFeishuPayload(card)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("feishu webhook %s: %s", redactWebhook(webhook), sanitizeNetErr(err, webhook))
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "aegisfleet-dispatch")

	resp, err := d.client().Do(req)
	if err != nil {
		d.logf("feishu dispatch failed webhook=%s err=%s", redactWebhook(webhook), sanitizeNetErr(err, webhook))
		return fmt.Errorf("feishu webhook %s: %s", redactWebhook(webhook), sanitizeNetErr(err, webhook))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWebhookBody))
	if err != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return fmt.Errorf("%w: feishu webhook %s: read body: %s", ErrDeliveryAmbiguous, redactWebhook(webhook), sanitizeNetErr(err, webhook))
		}
		return fmt.Errorf("feishu webhook %s: read body: %s", redactWebhook(webhook), sanitizeNetErr(err, webhook))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		d.logf("feishu dispatch rejected webhook=%s http=%d", redactWebhook(webhook), resp.StatusCode)
		return fmt.Errorf("feishu webhook %s: http %d", redactWebhook(webhook), resp.StatusCode)
	}
	var parsed struct {
		Code *int   `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Errorf("%w: feishu webhook %s: decode response: %s", ErrDeliveryAmbiguous, redactWebhook(webhook), sanitizeNetErr(err, webhook))
	}
	code, msg, ok := 0, parsed.Msg, parsed.Code != nil
	if ok {
		code = *parsed.Code
	}
	if !ok || code != 0 {
		sanitizedMsg := oneLine(sanitizeNetErr(errors.New(msg), webhook), 120)
		d.logf("feishu dispatch rejected webhook=%s code=%d msg=%s", redactWebhook(webhook), code, sanitizedMsg)
		if !ok {
			return fmt.Errorf("%w: feishu webhook %s: missing code", ErrDeliveryAmbiguous, redactWebhook(webhook))
		}
		return fmt.Errorf("feishu webhook %s: code %d", redactWebhook(webhook), code)
	}
	return nil
}

func (d *FeishuDispatcher) resolveWebhookURL() string {
	if strings.TrimSpace(d.WebhookURL) != "" {
		return strings.TrimSpace(d.WebhookURL)
	}
	name := strings.TrimSpace(d.WebhookEnv)
	if name == "" {
		name = DefaultFeishuWebhookEnv
	}
	return strings.TrimSpace(os.Getenv(name))
}

func (d *FeishuDispatcher) client() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (d *FeishuDispatcher) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// BuildFeishuPayload builds the interactive-card JSON body (msg_type=interactive).
func BuildFeishuPayload(card domain.IncidentCard) ([]byte, error) {
	elements := []any{
		mdDiv(feishuOverview(card)),
		mdDiv(feishuHypotheses(card)),
		mdDiv(feishuEvidence(card)),
		mdDiv(feishuCLI(card)),
	}
	if buttons := feishuButtons(card); len(buttons) > 0 {
		elements = append(elements, map[string]any{
			"tag":     "action",
			"actions": buttons,
		})
	}
	payload := map[string]any{
		"msg_type": "interactive",
		"card": map[string]any{
			"config": map[string]any{
				"wide_screen_mode": true,
			},
			"header": map[string]any{
				"title": map[string]any{
					"tag":     "plain_text",
					"content": fmt.Sprintf("[%s] %s", card.State, card.IncidentID),
				},
				"template": headerTemplate(card),
			},
			"elements": elements,
		},
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal feishu card: %w", err)
	}
	return buf, nil
}

// mdDiv strips backticks: custom-bot lark_md renders them literally, and card
// fields such as summaries or hypotheses may carry them.
func mdDiv(content string) map[string]any {
	return map[string]any{
		"tag": "div",
		"text": map[string]any{
			"tag":     "lark_md",
			"content": strings.ReplaceAll(content, "`", ""),
		},
	}
}

func feishuOverview(card domain.IncidentCard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**状态** %s\n", card.State)
	fmt.Fprintf(&b, "**目标** %s（%s）\n", card.TargetRef, card.Plane)
	fmt.Fprintf(&b, "**触发** %s\n", inlineOrDash(card.Trigger))
	fmt.Fprintf(&b, "**摘要** %s\n", inlineOrDash(card.Summary))
	fmt.Fprintf(&b, "**建议** %s / %s / %s", card.Autonomy, card.Risk, card.DispatchTarget)
	if card.RunbookID != "" {
		fmt.Fprintf(&b, "\n**Runbook** %s@%s", card.RunbookID, card.RunbookVersion)
	}
	if card.Approval != nil {
		fmt.Fprintf(&b, "\n**审批票据** %s（过期 %s）", card.Approval.TicketID, formatTime(card.Approval.ExpiresAt))
	}
	if card.ConsoleURL != "" {
		fmt.Fprintf(&b, "\n**控制台** %s", card.ConsoleURL)
	}
	if card.AbstainReason != "" {
		fmt.Fprintf(&b, "\n**弃权** %s", card.AbstainReason)
	}
	if card.DryRunSummary != "" {
		fmt.Fprintf(&b, "\n**Dry-Run** %s", card.DryRunSummary)
	}
	if card.PostCheckPlan != "" {
		fmt.Fprintf(&b, "\n**Post-Check** %s", card.PostCheckPlan)
	}
	return b.String()
}

func feishuHypotheses(card domain.IncidentCard) string {
	var b strings.Builder
	b.WriteString("**Top-2 竞争假设**\n")
	if len(card.Hypotheses) == 0 {
		b.WriteString("（无）")
		return b.String()
	}
	for i, h := range card.Hypotheses {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d. %s", i+1, formatHypothesis(h))
	}
	return b.String()
}

func feishuEvidence(card domain.IncidentCard) string {
	var b strings.Builder
	b.WriteString("**证据快照哈希**\n")
	if len(card.EvidenceRefs) == 0 {
		b.WriteString("（无）")
		return b.String()
	}
	for i, ref := range card.EvidenceRefs {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "- %s", ref)
	}
	return b.String()
}

func feishuCLI(card domain.IncidentCard) string {
	var b strings.Builder
	// The label carries the lowercase custom-bot keyword on every card.
	b.WriteString("**aegisfleet CLI**\n")
	cmds := cliCommands(card)
	for i, cmd := range cmds {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(cmd)
	}
	return b.String()
}

func feishuButtons(card domain.IncidentCard) []any {
	var buttons []any
	for _, action := range card.Actions {
		if action == ActionShow {
			continue
		}
		if isExecuteAction(action) && (!allowsApprove(card.Autonomy, card.Risk) || card.Risk == domain.RiskR3) {
			continue
		}
		buttons = append(buttons, map[string]any{
			"tag": "button",
			"text": map[string]any{
				"tag":     "plain_text",
				"content": actionLabel(action),
			},
			"type": buttonType(action),
			"value": map[string]any{
				"incident_id": card.IncidentID,
				"action":      action,
			},
		})
	}
	return buttons
}

func actionLabel(action string) string {
	switch action {
	case ActionAck:
		return "已知悉"
	case ActionDismiss:
		return "无需动作"
	case ActionApprove:
		return "批准方案"
	case ActionReject:
		return "驳回"
	case ActionTakeover:
		return "我来接管"
	case ActionEscalate:
		return "升级人工"
	default:
		return action
	}
}

func buttonType(action string) string {
	switch action {
	case ActionApprove, ActionAck:
		return "primary"
	case ActionReject, ActionEscalate:
		return "danger"
	default:
		return "default"
	}
}

func headerTemplate(card domain.IncidentCard) string {
	switch card.State {
	case domain.StateResolved:
		return "green"
	case domain.StateEscalated, domain.StateRolledBack:
		return "red"
	case domain.StateAwaitingApproval:
		return "orange"
	case domain.StateExecuting, domain.StateVerifying:
		return "turquoise"
	default:
		if card.UserVisible {
			return "red"
		}
		return "blue"
	}
}

func parseFeishuCode(body []byte) (code int, msg string, ok bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return 0, "", false
	}
	var parsed struct {
		Code *int   `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, "", false
	}
	if parsed.Code == nil {
		return 0, parsed.Msg, false
	}
	return *parsed.Code, parsed.Msg, true
}

// redactWebhook keeps scheme and host and drops the path, query, and userinfo.
func redactWebhook(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "[redacted-webhook]"
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "https"
	}
	return scheme + "://" + u.Host + "/***"
}

type redactRule struct {
	old  string
	repl string
}

func sanitizeNetErr(err error, rawURL string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if rawURL != "" {
		msg = strings.ReplaceAll(msg, rawURL, redactWebhook(rawURL))
	}

	var rules []redactRule
	seen := make(map[string]struct{})
	addRule := func(old, repl string) {
		if old == "" {
			return
		}
		if _, ok := seen[old]; ok {
			return
		}
		seen[old] = struct{}{}
		rules = append(rules, redactRule{old: old, repl: repl})
	}
	addSecret := func(s string) {
		if len(s) >= 8 {
			addRule(s, "***")
		}
	}
	addSecretVariants := func(v string) {
		if len(v) < 8 {
			return
		}
		addRule(v, "***")
		addRule(url.QueryEscape(v), "***")
		addRule(url.PathEscape(v), "***")
	}

	var queryVals url.Values
	rawQuery := ""
	if u, parseErr := url.Parse(rawURL); parseErr == nil {
		for _, p := range []string{
			u.Path,
			u.EscapedPath(),
			strings.TrimRight(u.Path, "/"),
			strings.TrimRight(u.EscapedPath(), "/"),
		} {
			if p != "" && p != "/" {
				addRule(p, "/***")
			}
		}
		for _, seg := range []string{lastPathSegment(u.Path), lastPathSegment(u.EscapedPath())} {
			addSecret(seg)
		}
		rawQuery = u.RawQuery
		if rawQuery != "" {
			queryVals = u.Query()
		}
		if u.User != nil {
			if pwd, ok := u.User.Password(); ok {
				addSecretVariants(pwd)
			}
		}
	} else if idx := strings.IndexByte(rawURL, '?'); idx >= 0 {
		q := rawURL[idx+1:]
		if frag := strings.IndexByte(q, '#'); frag >= 0 {
			q = q[:frag]
		}
		rawQuery = q
		if rawQuery != "" {
			queryVals, _ = url.ParseQuery(rawQuery)
		}
	}

	if rawQuery != "" {
		addRule("?"+rawQuery, "")
		addSecret(rawQuery)
		for _, values := range queryVals {
			for _, v := range values {
				addSecretVariants(v)
			}
		}
		for _, part := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			if _, rawVal, hasEq := strings.Cut(part, "="); hasEq {
				if rawVal != "" {
					if len(part) >= 8 {
						addRule("&"+part, "***")
						addRule(part, "***")
					}
					addSecret(rawVal)
					if unescaped, unescErr := url.QueryUnescape(rawVal); unescErr == nil {
						addSecretVariants(unescaped)
					}
				}
			} else {
				addSecret(part)
				if unescaped, unescErr := url.QueryUnescape(part); unescErr == nil {
					addSecretVariants(unescaped)
				}
			}
		}
	}

	sort.Slice(rules, func(i, j int) bool {
		if len(rules[i].old) != len(rules[j].old) {
			return len(rules[i].old) > len(rules[j].old)
		}
		return rules[i].old < rules[j].old
	})
	for _, r := range rules {
		msg = strings.ReplaceAll(msg, r.old, r.repl)
	}
	return msg
}

func lastPathSegment(p string) string {
	trimmed := strings.TrimRight(p, "/")
	if trimmed == "" {
		return ""
	}
	if idx := strings.LastIndexByte(trimmed, '/'); idx >= 0 {
		return trimmed[idx+1:]
	}
	return trimmed
}
