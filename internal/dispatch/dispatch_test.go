package dispatch

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
	"github.com/magele758/aegisfleet/internal/fsm"
)

const rawLogSentinel = "RAWLOG_SENTINEL_DO_NOT_PASTE"

func TestBuildIncidentCardL1OmitsR3ExecuteAndDropsRawLogs(t *testing.T) {
	inc := sampleIncident()
	inc.AutonomyCeiling = domain.AutonomyL1
	inc.Risk = domain.RiskR0
	prop := &domain.Proposal{
		ProposalID:       "prop-1",
		IncidentID:       inc.IncidentID,
		Summary:          "disk pressure on linux-node-a\n" + rawLogSentinel + " kernel backtrace",
		Hypotheses:       sampleHypotheses(),
		Inconclusive:     true,
		AbstainReason:    "证据不足，建议升级",
		RecommendedRisk:  domain.RiskR3,
		RecommendedLevel: domain.AutonomyL3,
		DispatchTarget:   domain.DispatchRunbookAuto,
		DryRunSummary:    "ReclaimAllowlistedFiles path=/var/cache\nrm -rf /",
		PostCheckPlan:    "probe healthy\nfull journal follows",
		EvidenceHashes: []string{
			"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			"Dec 18 11:15:01 linux-node-a kernel " + rawLogSentinel,
			"sha256:deadbeef",
			"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	}

	card := BuildIncidentCard(inc, prop, "kuma probe down\n"+rawLogSentinel)

	if card.Autonomy != domain.AutonomyL1 {
		t.Fatalf("autonomy ceiling must clamp recommendation, got %s", card.Autonomy)
	}
	if card.Risk != domain.RiskR3 {
		t.Fatalf("risk = %s", card.Risk)
	}
	if card.DispatchTarget != domain.DispatchHumanTicket {
		t.Fatalf("L1 must clamp auto-execute dispatch, got %s", card.DispatchTarget)
	}
	if strings.Contains(card.Summary, rawLogSentinel) || strings.Contains(card.Trigger, rawLogSentinel) {
		t.Fatalf("raw log body leaked into summary/trigger: %+v", card)
	}
	if strings.Contains(card.DryRunSummary, "rm -rf") || strings.Contains(card.PostCheckPlan, "journal") {
		t.Fatalf("multiline body leaked: dry=%q post=%q", card.DryRunSummary, card.PostCheckPlan)
	}
	if len(card.Hypotheses) != 2 {
		t.Fatalf("want top-2 open hypotheses, got %d", len(card.Hypotheses))
	}
	if card.Hypotheses[0].ID != "h-top" || card.Hypotheses[1].ID != "h-mid" {
		t.Fatalf("hypothesis order = %#v", card.Hypotheses)
	}
	for _, h := range card.Hypotheses {
		if h.ID == "h-rejected" || h.ID == "h-low" {
			t.Fatalf("non-competing hypothesis included: %+v", h)
		}
		if h.ObservationQuality == "empty_observation" && strings.Contains(strings.ToLower(h.Statement), "negative") {
			t.Fatalf("empty observation rewritten: %+v", h)
		}
		if strings.Contains(h.Statement, rawLogSentinel) {
			t.Fatalf("raw log in hypothesis: %+v", h)
		}
	}
	if card.Hypotheses[1].ObservationQuality != "empty_observation" {
		t.Fatalf("quality = %s", card.Hypotheses[1].ObservationQuality)
	}
	if len(card.EvidenceRefs) != 2 || card.EvidenceRefs[0] == "" || strings.Contains(strings.Join(card.EvidenceRefs, " "), rawLogSentinel) {
		t.Fatalf("evidence refs = %#v", card.EvidenceRefs)
	}
	for _, action := range card.Actions {
		if isExecuteAction(action) {
			t.Fatalf("L1/R3 card must not include execute action %q in %#v", action, card.Actions)
		}
	}
	blob, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), rawLogSentinel) {
		t.Fatalf("card JSON contains raw log: %s", blob)
	}
}

func TestBuildIncidentCardNilProposalAndL2Approve(t *testing.T) {
	inc := sampleIncident()
	inc.State = domain.StateDetected
	card := BuildIncidentCard(inc, nil, "beszel")
	if len(card.Hypotheses) != 0 || len(card.EvidenceRefs) != 0 {
		t.Fatalf("nil proposal should not invent evidence: %+v", card)
	}
	if len(card.Actions) != 1 || card.Actions[0] != ActionShow {
		t.Fatalf("detected actions = %#v", card.Actions)
	}
	if card.Summary == "" || strings.Contains(card.Summary, "\n") {
		t.Fatalf("summary = %q", card.Summary)
	}

	inc.State = domain.StateAwaitingApproval
	inc.AutonomyCeiling = domain.AutonomyL2
	inc.Risk = domain.RiskR1
	approved := BuildIncidentCard(inc, &domain.Proposal{
		Summary:          "restart unit",
		RecommendedLevel: domain.AutonomyL2,
		RecommendedRisk:  domain.RiskR1,
		DispatchTarget:   domain.DispatchHumanTicket,
	}, "probe")
	if !containsAction(approved.Actions, ActionApprove) {
		t.Fatalf("L2 non-R3 card should offer approve, got %#v", approved.Actions)
	}

	inc.Risk = domain.RiskR3
	r3 := BuildIncidentCard(inc, &domain.Proposal{
		Summary:          "acl change",
		RecommendedLevel: domain.AutonomyL2,
		RecommendedRisk:  domain.RiskR3,
		DispatchTarget:   domain.DispatchHumanTicket,
	}, "probe")
	if containsAction(r3.Actions, ActionApprove) || containsAction(r3.Actions, "execute") {
		t.Fatalf("R3 card must not offer execute, got %#v", r3.Actions)
	}

	inc.State = domain.StateResolved
	terminal := BuildIncidentCard(inc, nil, "probe")
	if len(terminal.Actions) != 1 || terminal.Actions[0] != ActionShow {
		t.Fatalf("terminal actions = %#v", terminal.Actions)
	}
}

func TestFormatCardMarkdownAndCLIShareFields(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "kuma")
	md := FormatCardMarkdown(card)
	cli := FormatCardCLI(card)
	for _, want := range []string{
		card.IncidentID,
		string(card.State),
		card.TargetRef,
		card.Summary,
		"h-top",
		"Empty Observation",
		card.EvidenceRefs[0],
		"aegisfleet incident show " + card.IncidentID,
		"aegisfleet incident ack " + card.IncidentID,
		"aegisfleet incident dismiss " + card.IncidentID,
		"<!-- aegisfleet-incident-card -->",
		"<!-- /aegisfleet-incident-card -->",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "negative_evidence") {
		t.Fatalf("empty observation rendered as negative evidence:\n%s", md)
	}
	if strings.Contains(md, "aegisfleet incident approve") {
		t.Fatalf("L1 markdown must not hint approve:\n%s", md)
	}
	for _, want := range []string{
		"Incident: " + card.IncidentID,
		"State:    " + string(card.State),
		"aegisfleet incident show " + card.IncidentID,
		"aegisfleet incident dismiss " + card.IncidentID,
		card.EvidenceRefs[0],
	} {
		if !strings.Contains(cli, want) {
			t.Fatalf("cli missing %q\n%s", want, cli)
		}
	}

	l2 := BuildIncidentCard(func() domain.Incident {
		inc := sampleIncident()
		inc.AutonomyCeiling = domain.AutonomyL2
		inc.State = domain.StateAwaitingApproval
		return inc
	}(), sampleProposal(domain.AutonomyL2, domain.RiskR2, domain.DispatchHumanTicket), "probe")
	l2md := FormatCardMarkdown(l2)
	if !strings.Contains(l2md, "aegisfleet incident approve "+l2.IncidentID) {
		t.Fatalf("L2 markdown missing approve command:\n%s", l2md)
	}
}

func TestFeishuDispatcherSuccessAndGuards(t *testing.T) {
	inc := sampleIncident()
	inc.AutonomyCeiling = domain.AutonomyL1
	card := BuildIncidentCard(inc, sampleProposal(domain.AutonomyL3, domain.RiskR3, domain.DispatchRunbookAuto), "kuma down\n"+rawLogSentinel)
	var gotBody []byte
	var gotMethod, gotType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotType = r.Header.Get("Content-Type")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		gotBody = body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	var logs strings.Builder
	d := &FeishuDispatcher{
		WebhookURL: srv.URL + "/hook/secret-token-xyz",
		Logf:       func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) },
	}
	if err := d.Send(context.Background(), card); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method = %s", gotMethod)
	}
	if !strings.Contains(gotType, "application/json") {
		t.Fatalf("content-type = %s", gotType)
	}
	if strings.Contains(logs.String(), "secret-token-xyz") {
		t.Fatalf("webhook leaked into logs: %s", logs.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["msg_type"] != "interactive" {
		t.Fatalf("msg_type = %#v", payload["msg_type"])
	}
	text := string(gotBody)
	for _, want := range []string{
		string(card.State),
		card.TargetRef,
		card.Summary,
		"top-open-cause",
		"mid-open-cause",
		"Empty Observation",
		string(domain.AutonomyL1),
		string(domain.RiskR3),
		string(domain.DispatchHumanTicket),
		card.EvidenceRefs[0],
		"aegisfleet incident show " + card.IncidentID,
		"aegisfleet incident ack " + card.IncidentID,
		"aegisfleet incident dismiss " + card.IncidentID,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("feishu payload missing %q\n%s", want, text)
		}
	}
	for _, banned := range []string{rawLogSentinel, "low-open-cause", "rejected-cause", `"action":"approve"`, "批准方案", "execute"} {
		if strings.Contains(text, banned) {
			t.Fatalf("feishu payload contains %q\n%s", banned, text)
		}
	}
}

func TestBuildFeishuPayloadLarkMDHasNoBackticksAndKeepsKeyword(t *testing.T) {
	prop := sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket)
	prop.Summary = "disk pressure on `/var`"
	prop.AbstainReason = "`df` output missing"
	prop.DryRunSummary = "restart `nginx`"
	prop.PostCheckPlan = "run `probe`"
	prop.Hypotheses = []domain.Hypothesis{{ID: "h-tick", Statement: "`nginx` leak", Confidence: 0.5, Status: "open"}}
	full := BuildIncidentCard(sampleIncident(), prop, "`kuma` down")
	noActions := full
	noActions.Actions = nil

	for name, card := range map[string]domain.IncidentCard{"full": full, "no actions": noActions, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			raw, err := BuildFeishuPayload(card)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), "aegisfleet") {
				t.Fatalf("payload missing lowercase keyword:\n%s", raw)
			}
			var payload struct {
				Card struct {
					Elements []struct {
						Text struct {
							Tag     string `json:"tag"`
							Content string `json:"content"`
						} `json:"text"`
					} `json:"elements"`
				} `json:"card"`
			}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatal(err)
			}
			var all strings.Builder
			for _, el := range payload.Card.Elements {
				if el.Text.Tag != "lark_md" {
					continue
				}
				if strings.Contains(el.Text.Content, "`") {
					t.Errorf("lark_md content has literal backtick: %q", el.Text.Content)
				}
				all.WriteString(el.Text.Content + "\n")
			}
			// The label carries the bot keyword independently of the command lines.
			if !strings.Contains(all.String(), "**aegisfleet CLI**") {
				t.Errorf("lark_md missing keyword label:\n%s", all.String())
			}
		})
	}
}

func TestFeishuDispatcherRejectsBadResponses(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{name: "nonzero code", status: 200, body: `{"code":19001,"msg":"sign mismatch"}`},
		{name: "missing code", status: 200, body: `{"msg":"success"}`},
		{name: "null code", status: 200, body: `{"code":null,"msg":"success"}`},
		{name: "http 500 with code 0", status: 500, body: `{"code":0,"msg":"success"}`},
		{name: "not json", status: 200, body: `ok`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			d := &FeishuDispatcher{WebhookURL: srv.URL + "/hook/secret-token-xyz"}
			err := d.Send(context.Background(), card)
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), "secret-token-xyz") {
				t.Fatalf("webhook leaked in error: %v", err)
			}
			if (tc.name == "missing code" || tc.name == "null code") && !errors.Is(err, ErrDeliveryAmbiguous) {
				t.Fatalf("%s error must be ambiguous: %v", tc.name, err)
			}
		})
	}
}

func TestOutboxFeishuCanceledBodyIsQuarantined(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var hits atomic.Int32
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	store, err := fsm.Open(dbPath, "hub-canceled-body")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	const key = "obx-feishu-canceled-body"
	if _, err := store.EnqueueOutbox(context.Background(), domain.OutboxEntry{OutboxKey: key, IncidentID: card.IncidentID, Channel: ChannelFeishu, PayloadJSON: string(payload), DeliveryState: "pending"}); err != nil {
		t.Fatal(err)
	}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		cancel()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: cancelingBody{}}, nil
	})
	dispatcher := &FeishuDispatcher{WebhookURL: "http://feishu.invalid", HTTPClient: &http.Client{Transport: transport}}
	worker := NewOutboxWorker(&fsmOutbox{Store: store}, dispatcher)
	if _, _, err := worker.FlushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	state, lastErr := readOutboxRow(t, dbPath, key)
	if state != "ambiguous_sent" || lastErr == "" {
		t.Fatalf("state=%s last_error=%q, want ambiguous_sent with error", state, lastErr)
	}
	if _, _, err := worker.FlushOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("remote received %d requests, want exactly one", hits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type cancelingBody struct{}

func (cancelingBody) Read([]byte) (int, error) { return 0, context.Canceled }
func (cancelingBody) Close() error             { return nil }

func TestOutboxFeishuMalformed200IsQuarantined(t *testing.T) {
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "not-json")
	}))
	defer srv.Close()
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	store, err := fsm.Open(dbPath, "hub-malformed")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	const key = "obx-feishu-malformed-200"
	if _, err := store.EnqueueOutbox(ctx, domain.OutboxEntry{OutboxKey: key, IncidentID: card.IncidentID, Channel: ChannelFeishu, PayloadJSON: string(payload), DeliveryState: "pending"}); err != nil {
		t.Fatal(err)
	}
	worker := NewOutboxWorker(&fsmOutbox{Store: store}, &FeishuDispatcher{WebhookURL: srv.URL})
	if _, _, err := worker.FlushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	state, _ := readOutboxRow(t, dbPath, key)
	if state != "ambiguous_sent" {
		t.Fatalf("state = %s, want ambiguous_sent", state)
	}
	if _, _, err := worker.FlushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("remote received %d requests, want exactly one", hits.Load())
	}
}

func TestFeishuDispatcherNetworkFailureRedactsURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closed := srv.URL
	srv.Close()
	var logs strings.Builder
	d := &FeishuDispatcher{
		WebhookURL: closed + "/hook/secret-token-xyz",
		Logf:       func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) },
	}
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	err := d.Send(context.Background(), card)
	if err == nil {
		t.Fatal("expected network error")
	}
	renderedLogs := logs.String()
	if renderedLogs == "" {
		t.Fatal("expected failure log entry")
	}
	if strings.Contains(err.Error(), "secret-token-xyz") ||
		strings.Contains(err.Error(), "/hook/secret-token-xyz") ||
		strings.Contains(renderedLogs, "secret-token-xyz") ||
		strings.Contains(renderedLogs, "/hook/secret-token-xyz") {
		t.Fatalf("webhook leaked err=%v logs=%s", err, renderedLogs)
	}
	if !strings.Contains(err.Error(), "[redacted-webhook]") && !strings.Contains(err.Error(), "/***") {
		t.Fatalf("error should be redacted, got %v", err)
	}
}

func TestFeishuDispatcherLogsRedactWebhookPathAndToken(t *testing.T) {
	const (
		secretToken = "secret-token-xyz"
		webhookPath = "/open-apis/bot/v2/hook/" + secretToken
	)
	card := BuildIncidentCard(sampleIncident(), nil, "probe")

	t.Run("rejection echoes webhook url and bare token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"code":19024,"msg":"echo https://open.feishu.cn/open-apis/bot/v2/hook/secret-token-xyz and bare secret-token-xyz"}`)
		}))
		defer srv.Close()

		var logs strings.Builder
		d := &FeishuDispatcher{
			WebhookURL: srv.URL + webhookPath,
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		err := d.Send(context.Background(), card)
		if err == nil {
			t.Fatal("expected rejection error")
		}
		rendered := logs.String()
		if !strings.Contains(rendered, "feishu dispatch rejected") || !strings.Contains(rendered, "code=19024") {
			t.Fatalf("unexpected log output: %q", rendered)
		}
		if strings.Contains(rendered, secretToken) || strings.Contains(rendered, webhookPath) {
			t.Fatalf("webhook secret leaked in rejection log: %q", rendered)
		}
		if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), webhookPath) {
			t.Fatalf("webhook secret leaked in rejection error: %v", err)
		}
		if !strings.Contains(rendered, "echo https://open.feishu.cn/*** and bare ***") {
			t.Fatalf("expected sanitized echo in rejection log, got: %q", rendered)
		}
	})

	t.Run("rejection sanitizes token spanning truncation boundary", func(t *testing.T) {
		msg := strings.Repeat("a", 115) + secretToken
		body, err := json.Marshal(map[string]any{"code": 19024, "msg": msg})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		var logs strings.Builder
		d := &FeishuDispatcher{
			WebhookURL: srv.URL + webhookPath,
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		if err := d.Send(context.Background(), card); err == nil {
			t.Fatal("expected rejection error")
		}
		rendered := logs.String()
		if strings.Contains(rendered, secretToken) || strings.Contains(rendered, "secre") || strings.Contains(rendered, webhookPath) {
			t.Fatalf("partial or full token leaked across truncation boundary: %q", rendered)
		}
		if !strings.Contains(rendered, "***") {
			t.Fatalf("expected redaction marker in log: %q", rendered)
		}
	})

	t.Run("rejection with trailing slash webhook url", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"code":19024,"msg":"bad path /open-apis/bot/v2/hook/secret-token-xyz bare secret-token-xyz"}`)
		}))
		defer srv.Close()

		var logs strings.Builder
		d := &FeishuDispatcher{
			WebhookURL: srv.URL + webhookPath + "/",
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		if err := d.Send(context.Background(), card); err == nil {
			t.Fatal("expected rejection error")
		}
		rendered := logs.String()
		if strings.Contains(rendered, secretToken) || strings.Contains(rendered, webhookPath) {
			t.Fatalf("webhook secret leaked with trailing slash: %q", rendered)
		}
	})

	t.Run("network error redacts webhook url path and bare token", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closed := srv.URL
		srv.Close()

		var logs strings.Builder
		d := &FeishuDispatcher{
			WebhookURL: closed + webhookPath,
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		err := d.Send(context.Background(), card)
		if err == nil {
			t.Fatal("expected network error")
		}
		rendered := logs.String()
		if !strings.Contains(rendered, "feishu dispatch failed") {
			t.Fatalf("expected failure log, got: %q", rendered)
		}
		if strings.Contains(rendered, secretToken) || strings.Contains(rendered, webhookPath) {
			t.Fatalf("webhook secret leaked in network failure log: %q", rendered)
		}
		if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), webhookPath) {
			t.Fatalf("webhook secret leaked in network failure error: %v", err)
		}

		// Also cover a transport error echoing only the bare token.
		logs.Reset()
		dBare := &FeishuDispatcher{
			WebhookURL: closed + webhookPath,
			HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return nil, errors.New("upstream rejected " + secretToken)
			})},
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		err = dBare.Send(context.Background(), card)
		if err == nil {
			t.Fatal("expected transport error")
		}
		rendered = logs.String()
		if strings.Contains(rendered, secretToken) || strings.Contains(rendered, webhookPath) {
			t.Fatalf("bare token leaked in transport failure log: %q", rendered)
		}
		if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), webhookPath) {
			t.Fatalf("bare token leaked in transport failure error: %v", err)
		}
	})

	t.Run("sanitizeNetErr respects minimum token segment length", func(t *testing.T) {
		shortURL := "https://open.feishu.cn/hook/tok1234"
		gotShort := sanitizeNetErr(errors.New("bare tok1234 and /hook/tok1234"), shortURL)
		if !strings.Contains(gotShort, "bare tok1234") {
			t.Fatalf("short segment (<8) should not be redacted bare: %q", gotShort)
		}
		if strings.Contains(gotShort, "/hook/tok1234") {
			t.Fatalf("full path should still be redacted: %q", gotShort)
		}

		exactURL := "https://open.feishu.cn/hook/tok12345"
		gotExact := sanitizeNetErr(errors.New("bare tok12345"), exactURL)
		if strings.Contains(gotExact, "tok12345") || gotExact != "bare ***" {
			t.Fatalf("8-char segment must be redacted bare, got: %q", gotExact)
		}

		if got := sanitizeNetErr(nil, exactURL); got != "" {
			t.Fatalf("nil error = %q, want empty", got)
		}
	})
}

func TestFeishuDispatcherLogsRedactWebhookQuerySecrets(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")

	t.Run("rejection echoes bare query parameter token", func(t *testing.T) {
		const secret = "secretQueryToken999"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"code":19024,"msg":"invalid secretQueryToken999"}`)
		}))
		defer srv.Close()

		var logs strings.Builder
		d := &FeishuDispatcher{
			WebhookURL: srv.URL + "/hook?token=" + secret,
			Logf: func(format string, args ...any) {
				logs.WriteString(fmt.Sprintf(format, args...))
				logs.WriteByte('\n')
			},
		}
		err := d.Send(context.Background(), card)
		if err == nil {
			t.Fatal("expected rejection error")
		}
		rendered := logs.String()
		if !strings.Contains(rendered, "feishu dispatch rejected") || !strings.Contains(rendered, "code=19024") {
			t.Fatalf("unexpected log output: %q", rendered)
		}
		if strings.Contains(rendered, secret) {
			t.Fatalf("query token leaked in rejection log: %q", rendered)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("query token leaked in rejection error: %v", err)
		}
		if !strings.Contains(rendered, "msg=invalid ***") {
			t.Fatalf("expected redacted message in rejection log, got: %q", rendered)
		}
	})

	t.Run("rejection redacts decoded, query-escaped, path-escaped, and raw query forms", func(t *testing.T) {
		const decoded = "secret token/999+xyz"
		queryEscaped := url.QueryEscape(decoded)
		pathEscaped := url.PathEscape(decoded)
		rawLowercase := "secret%2ftoken%20999"

		cases := []struct {
			name    string
			query   string
			echoMsg string
			banned  []string
		}{
			{
				name:    "decoded value",
				query:   "env=prod&token=" + queryEscaped,
				echoMsg: "invalid " + decoded,
				banned:  []string{decoded, "999+xyz"},
			},
			{
				name:    "query-escaped value",
				query:   "env=prod&token=" + queryEscaped,
				echoMsg: "invalid " + queryEscaped,
				banned:  []string{queryEscaped, "999%2Bxyz"},
			},
			{
				name:    "path-escaped value",
				query:   "env=prod&token=" + queryEscaped,
				echoMsg: "invalid " + pathEscaped,
				banned:  []string{pathEscaped, "999+xyz"},
			},
			{
				name:    "raw key=val and &key=val pair",
				query:   "env=prod&token=secretQueryToken999&v=1",
				echoMsg: "bad &token=secretQueryToken999 and token=secretQueryToken999",
				banned:  []string{"secretQueryToken999"},
			},
			{
				name:    "raw lowercase percent escape",
				query:   "env=prod&token=" + rawLowercase,
				echoMsg: "bad " + rawLowercase + " and secret/token 999",
				banned:  []string{rawLowercase, "secret/token 999"},
			},
			{
				name:    "truncation boundary",
				query:   "token=secretQueryToken999",
				echoMsg: strings.Repeat("x", 115) + "secretQueryToken999",
				banned:  []string{"secretQueryToken999", "secre"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				body, err := json.Marshal(map[string]any{"code": 19024, "msg": tc.echoMsg})
				if err != nil {
					t.Fatal(err)
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(body)
				}))
				defer srv.Close()

				var logs strings.Builder
				d := &FeishuDispatcher{
					WebhookURL: srv.URL + "/hook?" + tc.query,
					Logf: func(format string, args ...any) {
						logs.WriteString(fmt.Sprintf(format, args...))
						logs.WriteByte('\n')
					},
				}
				if err := d.Send(context.Background(), card); err == nil {
					t.Fatal("expected rejection error")
				}
				rendered := logs.String()
				for _, b := range tc.banned {
					if strings.Contains(rendered, b) {
						t.Fatalf("leaked %q in rejection log: %q", b, rendered)
					}
				}
				if !strings.Contains(rendered, "***") {
					t.Fatalf("expected redaction marker in log: %q", rendered)
				}
			})
		}
	})

	t.Run("sanitizeNetErr handles query edge cases and length thresholds", func(t *testing.T) {
		if got := sanitizeNetErr(errors.New("invalid secretQueryToken999"), "https://example.invalid/hook?token=secretQueryToken999"); got != "invalid ***" {
			t.Fatalf("got %q, want %q", got, "invalid ***")
		}

		// Overlapping query secrets redact longest-first deterministically.
		gotOverlap := sanitizeNetErr(
			errors.New("invalid secretToken999 and secretToken"),
			"https://example.invalid/hook?a=secretToken&b=secretToken999",
		)
		if gotOverlap != "invalid *** and ***" {
			t.Fatalf("overlapping secrets leaked: %q", gotOverlap)
		}

		// Query value containing the webhook path must not be split by path replacement.
		gotPathInVal := sanitizeNetErr(
			errors.New("invalid my/hook/secret999"),
			"https://example.invalid/hook?token=my/hook/secret999",
		)
		if gotPathInVal != "invalid ***" {
			t.Fatalf("path inside query value leaked: %q", gotPathInVal)
		}

		// Multiple values under the same query key are all redacted.
		gotMulti := sanitizeNetErr(
			errors.New("first=secretFirst111 second=secretSecond222"),
			"https://example.invalid/hook?token=secretFirst111&token=secretSecond222",
		)
		if strings.Contains(gotMulti, "secretFirst111") || strings.Contains(gotMulti, "secretSecond222") {
			t.Fatalf("multi-value query secret leaked: %q", gotMulti)
		}

		// Malformed or semicolon-delimited query strings fall back to raw pair redaction.
		gotSemicolon := sanitizeNetErr(
			errors.New("invalid secretQueryToken999 and secret%ZZtoken999"),
			"https://example.invalid/hook?a=1;token=secretQueryToken999&bad=secret%ZZtoken999",
		)
		if strings.Contains(gotSemicolon, "secretQueryToken999") || strings.Contains(gotSemicolon, "secret%ZZtoken999") {
			t.Fatalf("fallback query secret leaked: %q", gotSemicolon)
		}

		// Minimum bare length (8) is respected for query values, while raw key=val (>=8) is still redacted.
		shortQueryURL := "https://example.invalid/hook?env=prod&token=tok1234"
		gotShort := sanitizeNetErr(errors.New("bare tok1234 and token=tok1234"), shortQueryURL)
		if !strings.Contains(gotShort, "bare tok1234") {
			t.Fatalf("short query value (<8) should not be redacted bare: %q", gotShort)
		}
		if strings.Contains(gotShort, "token=tok1234") {
			t.Fatalf("raw key=val pair should still be redacted: %q", gotShort)
		}

		exactQueryURL := "https://example.invalid/hook?env=prod&token=tok12345"
		gotExact := sanitizeNetErr(errors.New("bare tok12345"), exactQueryURL)
		if gotExact != "bare ***" {
			t.Fatalf("8-char query value must be redacted bare, got: %q", gotExact)
		}
	})
}

func TestFeishuDispatcherReadsWebhookFromEnv(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.WriteString(w, `{"code":0,"msg":"success"}`)
	}))
	defer srv.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusBadGateway)
	}))
	defer bad.Close()

	t.Setenv("AEGISFLEET_FEISHU_WEBHOOK_URL", srv.URL)
	d := &FeishuDispatcher{}
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	if err := d.Send(context.Background(), card); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AEGIS_TEST_FEISHU_HOOK", srv.URL)
	named := NewFeishuDispatcher(domain.DispatchCfg{FeishuWebhookEnv: "AEGIS_TEST_FEISHU_HOOK"})
	if err := named.Send(context.Background(), card); err != nil {
		t.Fatal(err)
	}

	explicit := NewFeishuDispatcher(domain.DispatchCfg{
		FeishuWebhookURL: srv.URL,
		FeishuWebhookEnv: "AEGIS_TEST_FEISHU_HOOK",
	})
	t.Setenv("AEGIS_TEST_FEISHU_HOOK", bad.URL)
	if err := explicit.Send(context.Background(), card); err != nil {
		t.Fatalf("explicit URL must win over env: %v", err)
	}
	if hits != 3 {
		t.Fatalf("hits = %d", hits)
	}

	unset := &FeishuDispatcher{WebhookEnv: "AEGIS_TEST_FEISHU_HOOK_UNSET"}
	if err := unset.Send(context.Background(), card); err == nil {
		t.Fatal("expected missing webhook error")
	}
}

func TestRedactWebhook(t *testing.T) {
	got := redactWebhook("https://open.feishu.cn/open-apis/bot/v2/hook/secret-token")
	if strings.Contains(got, "secret-token") || strings.Contains(got, "/open-apis/") {
		t.Fatalf("not redacted: %s", got)
	}
	if !strings.Contains(got, "open.feishu.cn") {
		t.Fatalf("host dropped: %s", got)
	}
	if redactWebhook("://not a url") != "[redacted-webhook]" && !strings.Contains(redactWebhook("not a url"), "redacted") {
		t.Fatalf("bad url: %s", redactWebhook("not a url"))
	}
}

func TestPlannotatorAtomicOverwriteAndPost(t *testing.T) {
	dir := t.TempDir()
	var posts int
	var lastBody string
	const idemKey = "obx-inc-1-plannotator"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		if r.Header.Get("X-Aegis-Incident-Id") != "inc-1" {
			t.Errorf("incident header = %s", r.Header.Get("X-Aegis-Incident-Id"))
		}
		if r.Header.Get("Idempotency-Key") != idemKey {
			t.Errorf("Idempotency-Key = %q", r.Header.Get("Idempotency-Key"))
		}
		body, _ := io.ReadAll(r.Body)
		lastBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	d := NewPlannotatorDispatcher(domain.DispatchCfg{
		PlannotatorDir:      dir,
		PlannotatorEndpoint: srv.URL + "/inbox/secret-token-xyz",
	})
	inc := sampleIncident()
	first := BuildIncidentCard(inc, sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	first.Summary = "summary-v1"
	ctx := withIdempotencyKey(context.Background(), idemKey)
	if err := d.Send(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Summary = "summary-v2"
	if err := d.Send(ctx, second); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "incident-inc-1.md" {
		t.Fatalf("dir entries = %v", names(entries))
	}
	got, err := os.ReadFile(filepath.Join(dir, "incident-inc-1.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "summary-v2") || strings.Contains(string(got), "summary-v1") {
		t.Fatalf("file was not overwritten:\n%s", got)
	}
	if !strings.Contains(string(got), "<!-- aegisfleet-incident-card -->") || !strings.Contains(string(got), "<!-- /aegisfleet-incident-card -->") {
		t.Fatalf("markers missing:\n%s", got)
	}
	if posts != 2 || !strings.Contains(lastBody, "summary-v2") {
		t.Fatalf("posts=%d body=%s", posts, lastBody)
	}
	tmps, _ := filepath.Glob(filepath.Join(dir, ".card-*.tmp"))
	if len(tmps) != 0 {
		t.Fatalf("temp files left behind: %v", tmps)
	}

	badID := first
	badID.IncidentID = "../etc/passwd"
	if err := d.Send(context.Background(), badID); err == nil {
		t.Fatal("path traversal id must fail")
	}
	entries, _ = os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("traversal created files: %v", names(entries))
	}
}

func TestPlannotatorPostFailureKeepsSingleCard(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "inbox down", http.StatusBadGateway)
	}))
	defer srv.Close()
	d := &PlannotatorDispatcher{Dir: dir, Endpoint: srv.URL + "/secret-token-xyz"}
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	err := d.Send(context.Background(), card)
	if err == nil {
		t.Fatal("expected post error")
	}
	if strings.Contains(err.Error(), "secret-token-xyz") {
		t.Fatalf("endpoint leaked: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("entries = %v", names(entries))
	}
}

func TestPlannotatorConcurrentOverwriteIsComplete(t *testing.T) {
	dir := t.TempDir()
	d := NewPlannotatorDispatcher(domain.DispatchCfg{PlannotatorDir: dir})
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	path := filepath.Join(dir, "incident-inc-1.md")
	var wg sync.WaitGroup
	wg.Add(2)
	errCh := make(chan error, 2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			card.Summary = "summary-from-writer"
			if err := d.Send(context.Background(), card); err != nil {
				errCh <- err
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			b, err := os.ReadFile(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				errCh <- err
				return
			}
			s := string(b)
			if !strings.Contains(s, "<!-- aegisfleet-incident-card -->") || !strings.Contains(s, "<!-- /aegisfleet-incident-card -->") {
				errCh <- errors.New("partial card: " + s)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("entries = %v", names(entries))
	}
}

func TestOutboxFlushIdempotentReplayAndRetryCap(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore(domain.OutboxEntry{
		OutboxKey:     "inc-1:3:feishu",
		IncidentID:    card.IncidentID,
		Channel:       ChannelFeishu,
		PayloadJSON:   string(payload),
		DeliveryState: "pending",
	})
	disp := &countDisp{ch: ChannelFeishu}
	w := NewOutboxWorker(store, disp)
	ctx := context.Background()

	delivered, failed, err := w.FlushOnce(ctx)
	if err != nil || delivered != 1 || failed != 0 {
		t.Fatalf("first flush delivered=%d failed=%d err=%v", delivered, failed, err)
	}
	delivered, failed, err = w.FlushOnce(ctx)
	if err != nil || delivered != 0 || failed != 0 || disp.N() != 1 {
		t.Fatalf("replay delivered=%d failed=%d sends=%d err=%v", delivered, failed, disp.N(), err)
	}
	restarted := NewOutboxWorker(store, disp)
	delivered, failed, err = restarted.FlushOnce(ctx)
	if err != nil || delivered != 0 || failed != 0 || disp.N() != 1 {
		t.Fatalf("restart replay delivered=%d failed=%d sends=%d err=%v", delivered, failed, disp.N(), err)
	}
}

func TestOutboxDuplicateKeyInOneFlushSendsOnce(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore(domain.OutboxEntry{
		OutboxKey:     "dup-key",
		IncidentID:    card.IncidentID,
		Channel:       ChannelCLI,
		PayloadJSON:   string(payload),
		DeliveryState: "pending",
	})
	disp := &countDisp{ch: ChannelCLI}
	w := NewOutboxWorker(&dupListStore{inner: store}, disp)
	delivered, failed, err := w.FlushOnce(context.Background())
	if err != nil || delivered != 1 || failed != 0 || disp.N() != 1 {
		t.Fatalf("delivered=%d failed=%d sends=%d err=%v", delivered, failed, disp.N(), err)
	}
	if store.get("dup-key").DeliveryState != "delivered" {
		t.Fatalf("state = %+v", store.get("dup-key"))
	}
}

func TestOutboxRetryCapStopsSending(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, _ := json.Marshal(card)
	store := newMemStore(domain.OutboxEntry{
		OutboxKey:     "inc-1:1:feishu",
		IncidentID:    card.IncidentID,
		Channel:       ChannelFeishu,
		PayloadJSON:   string(payload),
		DeliveryState: "pending",
	})
	disp := &countDisp{ch: ChannelFeishu, err: errors.New("webhook down")}
	w := NewOutboxWorker(store, disp)
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		delivered, failed, err := w.FlushOnce(ctx)
		if err != nil || delivered != 0 || failed != 1 {
			t.Fatalf("attempt %d delivered=%d failed=%d err=%v", i, delivered, failed, err)
		}
	}
	if disp.N() != 5 {
		t.Fatalf("sends = %d", disp.N())
	}
	entry := store.get("inc-1:1:feishu")
	if entry.Attempts != 5 || entry.DeliveryState == "delivered" {
		t.Fatalf("entry after cap = %+v", entry)
	}
	delivered, failed, err := w.FlushOnce(ctx)
	if err != nil || delivered != 0 || failed != 0 || disp.N() != 5 {
		t.Fatalf("past cap delivered=%d failed=%d sends=%d err=%v", delivered, failed, disp.N(), err)
	}
	if store.get("inc-1:1:feishu").Attempts != 5 {
		t.Fatalf("attempts moved past cap: %+v", store.get("inc-1:1:feishu"))
	}
	fresh := NewOutboxWorker(store, disp)
	if _, _, err := fresh.FlushOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if disp.N() != 5 {
		t.Fatalf("restart sent after cap, sends=%d", disp.N())
	}
}

func TestOutboxSameProcessDoesNotResendWhenMarkFails(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, _ := json.Marshal(card)
	inner := newMemStore(domain.OutboxEntry{
		OutboxKey:     "inc-1:9:plannotator",
		IncidentID:    card.IncidentID,
		Channel:       ChannelPlannotator,
		PayloadJSON:   string(payload),
		DeliveryState: "pending",
	})
	dir := t.TempDir()
	pl := NewPlannotatorDispatcher(domain.DispatchCfg{PlannotatorDir: dir})
	store := &flakyMarkStore{inner: inner, failFirst: 1}
	w := NewOutboxWorker(store, pl)
	_, _, err := w.FlushOnce(context.Background())
	if err == nil {
		t.Fatal("expected mark error")
	}
	delivered, failed, err := w.FlushOnce(context.Background())
	if err != nil || delivered != 1 || failed != 0 {
		t.Fatalf("retry mark delivered=%d failed=%d err=%v", delivered, failed, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("duplicate cards: %v", names(entries))
	}
	if inner.get("inc-1:9:plannotator").DeliveryState != "delivered" {
		t.Fatalf("state = %+v", inner.get("inc-1:9:plannotator"))
	}
}

func TestOutboxRoutesChannelsAndPoisonPayload(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, _ := json.Marshal(card)
	other := card
	other.IncidentID = "inc-2"
	otherPayload, _ := json.Marshal(other)
	store := newMemStore(
		domain.OutboxEntry{OutboxKey: "k-feishu", IncidentID: "inc-1", Channel: ChannelFeishu, PayloadJSON: string(payload), DeliveryState: "pending"},
		domain.OutboxEntry{OutboxKey: "k-plan", IncidentID: "inc-1", Channel: ChannelPlannotator, PayloadJSON: string(payload), DeliveryState: "pending"},
		domain.OutboxEntry{OutboxKey: "k-cli", IncidentID: "inc-2", Channel: ChannelCLI, PayloadJSON: string(otherPayload), DeliveryState: "pending"},
		domain.OutboxEntry{OutboxKey: "k-unknown", IncidentID: "inc-1", Channel: "slack", PayloadJSON: string(payload), DeliveryState: "pending"},
		domain.OutboxEntry{OutboxKey: "k-bad", IncidentID: "inc-1", Channel: ChannelCLI, PayloadJSON: "{", DeliveryState: "pending"},
	)
	dir := t.TempDir()
	feishuHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feishuHits++
		_, _ = io.WriteString(w, `{"code":0}`)
	}))
	defer srv.Close()
	w := NewOutboxWorker(store,
		&FeishuDispatcher{WebhookURL: srv.URL},
		NewPlannotatorDispatcher(domain.DispatchCfg{PlannotatorDir: dir}),
		&CLIDispatcher{Dir: dir},
	)
	delivered, failed, err := w.FlushOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if delivered != 3 || failed != 2 {
		t.Fatalf("delivered=%d failed=%d", delivered, failed)
	}
	if feishuHits != 1 {
		t.Fatalf("feishu hits = %d", feishuHits)
	}
	if _, err := os.Stat(filepath.Join(dir, "incident-inc-1.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "incident-inc-2.txt")); err != nil {
		t.Fatal(err)
	}
	if store.get("k-unknown").Attempts != 1 || store.get("k-bad").Attempts != 1 {
		t.Fatalf("unknown=%+v bad=%+v", store.get("k-unknown"), store.get("k-bad"))
	}
	if store.get("k-feishu").DeliveryState != "delivered" {
		t.Fatalf("feishu state = %+v", store.get("k-feishu"))
	}
}

func TestOutboxCancelledContext(t *testing.T) {
	store := newMemStore(domain.OutboxEntry{
		OutboxKey: "k", IncidentID: "inc-1", Channel: ChannelCLI,
		PayloadJSON: `{"incident_id":"inc-1"}`, DeliveryState: "pending",
	})
	disp := &countDisp{ch: ChannelCLI}
	w := NewOutboxWorker(store, disp)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := w.FlushOnce(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if disp.N() != 0 {
		t.Fatalf("sent on cancelled context: %d", disp.N())
	}
}

func TestOutboxConcurrentFlushRace(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, _ := json.Marshal(card)
	store := newMemStore(domain.OutboxEntry{
		OutboxKey: "race-key", IncidentID: card.IncidentID, Channel: ChannelCLI,
		PayloadJSON: string(payload), DeliveryState: "pending",
	})
	disp := &countDisp{ch: ChannelCLI}
	w := NewOutboxWorker(store, disp)
	var wg sync.WaitGroup
	wg.Add(4)
	for i := 0; i < 4; i++ {
		go func() {
			defer wg.Done()
			_, _, _ = w.FlushOnce(context.Background())
		}()
	}
	wg.Wait()
	if disp.N() != 1 {
		t.Fatalf("concurrent flush sends = %d", disp.N())
	}
	if store.get("race-key").DeliveryState != "delivered" {
		t.Fatalf("state = %+v", store.get("race-key"))
	}
}

func TestOutboxClaimMissSkipsSend(t *testing.T) {
	card := BuildIncidentCard(sampleIncident(), nil, "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	store := &claimGate{memStore: newMemStore(domain.OutboxEntry{
		OutboxKey: "miss-key", IncidentID: card.IncidentID, Channel: ChannelFeishu,
		PayloadJSON: string(payload), DeliveryState: "pending",
	})}
	disp := &countDisp{ch: ChannelFeishu}
	w := NewOutboxWorker(store, disp)
	delivered, failed, err := w.FlushOnce(context.Background())
	if err != nil || delivered != 0 || failed != 0 || disp.N() != 0 {
		t.Fatalf("delivered=%d failed=%d sends=%d err=%v", delivered, failed, disp.N(), err)
	}
	if store.get("miss-key").DeliveryState != "pending" {
		t.Fatalf("state = %+v", store.get("miss-key"))
	}
}

func TestOutboxFeishuCrashAfterHTTP200DoesNotResend(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"code":0,"msg":"success"}`)
	}))
	defer srv.Close()
	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	const outboxKey = "obx-feishu-cross-process-crash"
	store, err := fsm.Open(dbPath, "hub-parent")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnqueueOutbox(ctx, domain.OutboxEntry{OutboxKey: outboxKey, IncidentID: card.IncidentID, Channel: ChannelFeishu, PayloadJSON: string(payload), DeliveryState: "pending"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestOutboxCrossProcessCrashChild$")
	cmd.Env = append(os.Environ(), "AEGIS_OUTBOX_CRASH_DB="+dbPath, "AEGIS_OUTBOX_CRASH_URL="+srv.URL)
	err = cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 99 {
		t.Fatalf("child exit = %v, want exit status 99", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("remote receives after child crash = %d", hits.Load())
	}
	state, lastErr := readOutboxRow(t, dbPath, outboxKey)
	if state != "sending" {
		t.Fatalf("pre-recovery state = %s, want sending", state)
	}
	if lastErr != "" {
		t.Fatalf("pre-recovery last_error = %q, want empty", lastErr)
	}

	restarted, err := fsm.Open(dbPath, "hub-parent-recovery")
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	worker := NewOutboxWorker(&fsmOutbox{Store: restarted}, &FeishuDispatcher{WebhookURL: srv.URL})
	if err := worker.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	state, lastErr = readOutboxRow(t, dbPath, outboxKey)
	if state != "ambiguous_sent" || lastErr == "" {
		t.Fatalf("recovered state=%s last_error=%q, want ambiguous_sent with error", state, lastErr)
	}
	for i := range 2 {
		delivered, failed, err := worker.FlushOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if delivered != 0 || failed != 0 {
			t.Fatalf("restart flush %d delivered=%d failed=%d", i+1, delivered, failed)
		}
		if hits.Load() != 1 {
			t.Fatalf("remote received duplicate after flush %d: %d", i+1, hits.Load())
		}
	}
	claimed, err := restarted.MarkOutboxSending(ctx, outboxKey)
	if err != nil {
		t.Fatal(err)
	}
	if claimed {
		t.Fatal("ambiguous outbox row was claimed again")
	}
}

func TestOutboxCrossProcessCrashChild(t *testing.T) {
	dbPath := os.Getenv("AEGIS_OUTBOX_CRASH_DB")
	webhook := os.Getenv("AEGIS_OUTBOX_CRASH_URL")
	if dbPath == "" || webhook == "" {
		return
	}
	store, err := fsm.Open(dbPath, "hub-crash-child")
	if err != nil {
		os.Exit(98)
	}
	worker := NewOutboxWorker(&fsmOutbox{Store: store, exitBeforeMarkDelivered: true}, &FeishuDispatcher{WebhookURL: webhook})
	_, _, _ = worker.FlushOnce(context.Background())
	os.Exit(97)
}

func TestOutboxPlannotatorRecoveryKeepsSingleFile(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dbPath := filepath.Join(root, "aegis.db")
	planDir := filepath.Join(root, "inbox")
	const outboxKey = "obx-plan-crash-1"
	var mu sync.Mutex
	var keys []string
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	card := BuildIncidentCard(sampleIncident(), sampleProposal(domain.AutonomyL1, domain.RiskR1, domain.DispatchHumanTicket), "probe")
	payload, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	store, err := fsm.Open(dbPath, "hub-plan")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.EnqueueOutbox(ctx, domain.OutboxEntry{
		OutboxKey: outboxKey, IncidentID: card.IncidentID, Channel: ChannelPlannotator,
		PayloadJSON: string(payload), DeliveryState: "pending",
	}); err != nil {
		t.Fatal(err)
	}
	disp := NewPlannotatorDispatcher(domain.DispatchCfg{PlannotatorDir: planDir, PlannotatorEndpoint: srv.URL})
	first := NewOutboxWorker(&fsmOutbox{Store: store, crashDeliver: true}, disp)
	if _, _, err := first.FlushOnce(ctx); err == nil {
		t.Fatal("expected crash before MarkOutboxDelivered")
	}
	mu.Lock()
	gotKeys := append([]string(nil), keys...)
	mu.Unlock()
	if hits.Load() != 1 || len(gotKeys) != 1 || gotKeys[0] != outboxKey {
		t.Fatalf("hits=%d keys=%v", hits.Load(), gotKeys)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := fsm.Open(dbPath, "hub-plan-2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	worker := NewOutboxWorker(&fsmOutbox{Store: restarted}, disp)
	if err := worker.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotKeys = append([]string(nil), keys...)
	mu.Unlock()
	if hits.Load() != 2 || len(gotKeys) != 2 || gotKeys[0] != outboxKey || gotKeys[1] != outboxKey {
		t.Fatalf("recovery hits=%d keys=%v", hits.Load(), gotKeys)
	}
	entries, err := os.ReadDir(planDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "incident-inc-1.md" {
		t.Fatalf("files = %v", names(entries))
	}
	state, _ := readOutboxRow(t, dbPath, outboxKey)
	if state != "delivered" {
		t.Fatalf("state = %s", state)
	}
	delivered, failed, err := worker.FlushOnce(ctx)
	if err != nil || delivered != 0 || failed != 0 || hits.Load() != 2 {
		t.Fatalf("delivered=%d failed=%d hits=%d err=%v", delivered, failed, hits.Load(), err)
	}
}

func TestCLIDispatcherRequiresIncidentID(t *testing.T) {
	d := &CLIDispatcher{}
	if err := d.Send(context.Background(), domain.IncidentCard{}); err == nil {
		t.Fatal("expected error")
	}
	if d.Channel() != ChannelCLI {
		t.Fatalf("channel = %s", d.Channel())
	}
}

type countDisp struct {
	ch   string
	mu   sync.Mutex
	n    int
	err  error
	last domain.IncidentCard
}

func (d *countDisp) Channel() string { return d.ch }

func (d *countDisp) Send(_ context.Context, card domain.IncidentCard) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.n++
	d.last = card
	return d.err
}

func (d *countDisp) N() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

type memStore struct {
	mu      sync.Mutex
	entries map[string]domain.OutboxEntry
	order   []string
}

func newMemStore(entries ...domain.OutboxEntry) *memStore {
	m := &memStore{entries: map[string]domain.OutboxEntry{}}
	for _, e := range entries {
		m.entries[e.OutboxKey] = e
		m.order = append(m.order, e.OutboxKey)
	}
	return m
}

func (m *memStore) ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.OutboxEntry, 0, len(m.order))
	for _, key := range m.order {
		e := m.entries[key]
		if e.DeliveryState == "pending" {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *memStore) MarkOutboxDelivered(ctx context.Context, outboxKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[outboxKey]
	if !ok {
		return errors.New("unknown outbox key")
	}
	e.DeliveryState = "delivered"
	e.UpdatedAt = time.Now().UTC()
	m.entries[outboxKey] = e
	return nil
}

func (m *memStore) MarkOutboxFailed(ctx context.Context, outboxKey string, attempts int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[outboxKey]
	if !ok {
		return errors.New("unknown outbox key")
	}
	e.Attempts = attempts
	e.DeliveryState = "pending"
	e.UpdatedAt = time.Now().UTC()
	m.entries[outboxKey] = e
	return nil
}

func (m *memStore) get(key string) domain.OutboxEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entries[key]
}

type dupListStore struct {
	inner OutboxStore
}

func (d dupListStore) ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	entries, err := d.inner.ListPendingOutbox(ctx)
	if err != nil || len(entries) == 0 {
		return entries, err
	}
	return append(entries, entries[0]), nil
}

func (d dupListStore) MarkOutboxDelivered(ctx context.Context, outboxKey string) error {
	return d.inner.MarkOutboxDelivered(ctx, outboxKey)
}

func (d dupListStore) MarkOutboxFailed(ctx context.Context, outboxKey string, attempts int) error {
	return d.inner.MarkOutboxFailed(ctx, outboxKey, attempts)
}

type flakyMarkStore struct {
	inner     *memStore
	failFirst int
	marks     int
}

func (f *flakyMarkStore) ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	return f.inner.ListPendingOutbox(ctx)
}

func (f *flakyMarkStore) MarkOutboxDelivered(ctx context.Context, outboxKey string) error {
	f.marks++
	if f.marks <= f.failFirst {
		return errors.New("mark failed")
	}
	return f.inner.MarkOutboxDelivered(ctx, outboxKey)
}

func (f *flakyMarkStore) MarkOutboxFailed(ctx context.Context, outboxKey string, attempts int) error {
	return f.inner.MarkOutboxFailed(ctx, outboxKey, attempts)
}

// claimGate implements TwoPhaseOutbox but never wins the claim.
type claimGate struct {
	*memStore
}

func (g *claimGate) MarkOutboxSending(ctx context.Context, outboxKey string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if outboxKey == "" {
		return false, errors.New("empty outbox key")
	}
	return false, nil
}

func (g *claimGate) ListSendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}

func (g *claimGate) MarkOutboxAmbiguous(ctx context.Context, outboxKey, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// fsmOutbox adapts *fsm.Store to OutboxStore and exposes the two-phase methods
// by promotion. crashDeliver fails the first MarkOutboxDelivered so the row
// stays in 'sending' after the remote call has succeeded.
type fsmOutbox struct {
	*fsm.Store
	crashDeliver            bool
	exitBeforeMarkDelivered bool
}

func (s *fsmOutbox) ListPendingOutbox(ctx context.Context) ([]domain.OutboxEntry, error) {
	return s.Store.ListPendingOutbox(ctx, 5)
}

func (s *fsmOutbox) MarkOutboxFailed(ctx context.Context, key string, attempts int) error {
	return s.Store.MarkOutboxFailed(ctx, key, fmt.Sprintf("channel delivery attempt %d failed", attempts))
}

func (s *fsmOutbox) MarkOutboxDelivered(ctx context.Context, key string) error {
	if s.exitBeforeMarkDelivered {
		os.Exit(99)
	}
	if s.crashDeliver {
		s.crashDeliver = false
		return errors.New("crashed before mark delivered")
	}
	return s.Store.MarkOutboxDelivered(ctx, key)
}

func readOutboxRow(t *testing.T, dbPath, key string) (state, lastErr string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT delivery_state, last_error FROM dispatch_outbox WHERE outbox_key = ?`, key).Scan(&state, &lastErr); err != nil {
		t.Fatal(err)
	}
	return state, lastErr
}

func sampleIncident() domain.Incident {
	return domain.Incident{
		IncidentID:       "inc-1",
		State:            domain.StateProposed,
		DedupKey:         "dedup-1",
		Plane:            domain.PlaneHost,
		PrimaryTargetRef: "host:linux-node-a",
		AutonomyCeiling:  domain.AutonomyL1,
		Risk:             domain.RiskR1,
		DispatchTarget:   domain.DispatchHumanTicket,
		UserVisible:      true,
		OpenedAt:         time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC),
		UpdatedAt:        time.Date(2026, 12, 18, 3, 5, 0, 0, time.UTC),
	}
}

func sampleProposal(level domain.AutonomyLevel, risk domain.RiskTier, target domain.DispatchTarget) *domain.Proposal {
	return &domain.Proposal{
		ProposalID:       "prop-1",
		IncidentID:       "inc-1",
		Summary:          "disk pressure on linux-node-a",
		Hypotheses:       sampleHypotheses(),
		RecommendedLevel: level,
		RecommendedRisk:  risk,
		DispatchTarget:   target,
		DryRunSummary:    "RestartAllowlistedUnit name=nginx",
		PostCheckPlan:    "alert cleared and probe healthy",
		EvidenceHashes: []string{
			"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	}
}

func sampleHypotheses() []domain.Hypothesis {
	return []domain.Hypothesis{
		{
			ID: "h-low", Statement: "low-open-cause", Confidence: 0.2, Status: "open",
			ObservationQuality: "confirmed", EvidenceIDs: []string{"ev-low"},
		},
		{
			ID: "h-rejected", Statement: "rejected-cause", Confidence: 0.99, Status: "rejected",
			ObservationQuality: "negative_evidence", EvidenceIDs: []string{"ev-rej"},
		},
		{
			ID: "h-mid", Statement: "mid-open-cause\n" + rawLogSentinel, Confidence: 0.7, Status: "open",
			ObservationQuality: "empty_observation", EvidenceIDs: []string{"ev-mid", "not an id " + rawLogSentinel},
		},
		{
			ID: "h-top", Statement: "top-open-cause", Confidence: 0.8, Status: "open",
			ObservationQuality: "confirmed", EvidenceIDs: []string{"ev-top"},
		},
	}
}

func names(entries []os.DirEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}
