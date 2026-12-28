package webui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func findChromeBinary() string {
	if env := strings.TrimSpace(os.Getenv("AEGISFLEET_CHROME_BIN")); env != "" {
		if info, err := os.Stat(env); err == nil && !info.IsDir() {
			return env
		}
	}
	const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	if info, err := os.Stat(macChrome); err == nil && !info.IsDir() {
		return macChrome
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

func newBrowserTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	const (
		incidentID   = "inc-20261228-0123456789abcdef"
		hashHex      = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		hashDigest   = "sha256:" + hashHex
		snapshotRef  = "snap://sha256/" + hashHex
		snapshotRef2 = "snap://sha256/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		targetRef    = "host:systemd/tailscale-linux-nodes@linux-worker-01/aegis-inference-gateway-worker.service"
		ticketID     = "tkt-" + hashDigest
	)
	now := time.Now().UTC()
	tsNow := now.Format(time.RFC3339)
	tsPrev := now.Add(-2 * time.Minute).Format(time.RFC3339)
	tsExpiry := now.Add(15 * time.Minute).Format(time.RFC3339)

	incident := map[string]any{
		"incident_id":        incidentID,
		"primary_target_ref": targetRef,
		"plane":              "host",
		"state":              "AWAITING_APPROVAL",
		"risk":               "R2",
		"autonomy_ceiling":   "L2",
		"dispatch_target":    "HUMAN_TICKET",
		"confidence":         0.92,
		"opened_at":          tsPrev,
		"updated_at":         tsNow,
	}

	card := map[string]any{
		"incident_id":     incidentID,
		"state":           "AWAITING_APPROVAL",
		"updated_at":      tsNow,
		"plane":           "host",
		"trigger":         "SYSTEMD_UNIT_FAILED",
		"target_ref":      targetRef,
		"risk":            "R2",
		"autonomy":        "L2",
		"dispatch_target": "HUMAN_TICKET",
		"summary":         "Systemd unit aegis-inference-gateway-worker.service exited repeatedly on linux-worker-01.example.invalid with digest " + hashDigest,
		"dry_run_summary": "systemctl restart aegis-inference-gateway-worker.service digest=" + hashDigest,
		"actions":         []string{"approve", "reject"},
		"evidence_refs":   []string{hashDigest, snapshotRef},
		"hypotheses": []map[string]any{
			{
				"statement":           "Worker crashed after mmap pressure on linux-worker-01.example.invalid",
				"confidence":          0.92,
				"component":           "aegis-inference-gateway-worker.service",
				"observation_quality": "authenticated_probe",
				"status":              "primary",
				"evidence_ids":        []string{hashDigest},
			},
		},
		"approval": map[string]any{
			"ticket_id":       ticketID,
			"runbook_id":      "host.systemd.restart_aegis_inference_gateway_worker",
			"runbook_version": "1.2.0",
			"action_kind":     "RestartSystemdUnit",
			"dry_run_digest":  hashDigest,
			"expires_at":      tsExpiry,
			"decision":        "",
		},
	}

	events := []map[string]any{
		{
			"seq":          1,
			"ts":           tsPrev,
			"from_state":   "DETECTED",
			"to_state":     "INVESTIGATING",
			"event_type":   "probe.collected",
			"actor":        "control-plane",
			"reason_codes": []string{"UNIT_INACTIVE"},
			"evidence_ids": []string{hashDigest},
			"snapshot_ref": snapshotRef,
		},
		{
			"seq":          2,
			"ts":           tsNow,
			"from_state":   "PROPOSED",
			"to_state":     "AWAITING_APPROVAL",
			"event_type":   "approval.requested",
			"actor":        "policy-engine",
			"reason_codes": []string{"APPROVAL_REQUIRED", "RISK_FORBIDS_AUTO"},
			"evidence_ids": []string{hashDigest},
			"snapshot_ref": snapshotRef2,
		},
	}

	overview := map[string]any{
		"hub_id":              "hub-mobile-test.example.invalid",
		"version":             "0.1.0-test",
		"autonomy_ceiling":    "L2",
		"remediation_enabled": true,
		"kill_switch_active":  false,
		"incident_counts":     map[string]any{"open": 1, "total": 1},
		"hosts": []map[string]any{
			{
				"name":              "linux-worker-01",
				"role":              "tailscale-linux-nodes",
				"os":                "linux",
				"disk_warn_percent": 90,
				"systemd_units":     []string{"aegis-inference-gateway-worker.service"},
				"has_gpu":           true,
			},
		},
		"clusters": []map[string]any{
			{
				"name":       "edge-k8s",
				"context":    "edge-k8s.example.invalid",
				"namespaces": []string{"inference", "monitoring"},
			},
		},
		"outbox_counts":     map[string]any{"delivered": 1, "total": 2, "failed": 0, "ambiguous_sent": 1},
		"auth_required":     false,
		"advisor":           map[string]any{"enabled": false, "model": ""},
		"watchdog":          map[string]any{"snitch_configured": false, "interval_sec": 30},
		"dispatch_channels": []string{"webhook"},
		"last_poll_at":      tsNow,
	}

	outbox := []map[string]any{
		{
			"outbox_key":     "obx-" + hashDigest,
			"incident_id":    incidentID,
			"channel":        "webhook.example.invalid",
			"delivery_state": "ambiguous_sent_quarantined_verification_required_0123456789abcdef",
			"attempts":       3,
			"updated_at":     tsNow,
			"last_error":     "upstream timeout awaiting ack from notifier.example.invalid",
		},
		{
			"outbox_key":     "obx-delivered-1",
			"incident_id":    incidentID,
			"channel":        "webhook.example.invalid",
			"delivery_state": "delivered",
			"attempts":       1,
			"updated_at":     tsPrev,
			"last_error":     "",
		},
	}

	guardrails := map[string]any{
		"remediation_enabled": true,
		"kill_switch": map[string]any{
			"active":  false,
			"fleet":   "clear",
			"planes":  map[string]string{},
			"targets": map[string]string{},
		},
	}

	runbooks := []map[string]any{
		{
			"runbook_id":       "host.systemd.restart_aegis_inference_gateway_worker",
			"version":          "1.2.0",
			"plane":            "host",
			"risk":             "R2",
			"autonomy_ceiling": "L2",
			"rollback_kind":    "RestartSystemdUnit",
			"digest":           hashDigest,
			"enabled":          true,
			"l3_locked":        false,
		},
	}

	probeResp := map[string]any{
		"checked_at": tsNow,
		"targets": []map[string]any{
			{
				"health":      "healthy",
				"target_ref":  targetRef,
				"plane":       "host",
				"facts_count": 12,
			},
		},
	}

	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(v)
	}

	staticHandler := Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("/api/v1/overview", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, overview)
	})
	mux.HandleFunc("/api/v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []map[string]any{incident})
	})
	mux.HandleFunc("/api/v1/incidents/"+incidentID, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, incident)
	})
	mux.HandleFunc("/api/v1/incidents/"+incidentID+"/card", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, card)
	})
	mux.HandleFunc("/api/v1/incidents/"+incidentID+"/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, events)
	})
	mux.HandleFunc("/api/v1/outbox", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, outbox)
	})
	mux.HandleFunc("/api/v1/guardrails", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, guardrails)
	})
	mux.HandleFunc("/api/v1/runbooks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, runbooks)
	})
	mux.HandleFunc("/api/v1/probe", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, probeResp)
	})
	mux.Handle("/", staticHandler)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

var devToolsWSRe = regexp.MustCompile(`DevTools listening on (ws://127\.0\.0\.1:\d+/devtools/browser/\S+)`)

func startHeadlessChrome(t *testing.T, ctx context.Context, chromeBin string) (string, func() string) {
	t.Helper()
	userDataDir := t.TempDir()
	cmd := exec.CommandContext(ctx, chromeBin,
		"--headless=new",
		"--no-sandbox",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--disable-extensions",
		"--disable-background-networking",
		"--no-first-run",
		"--no-default-browser-check",
		"--remote-debugging-port=0",
		"--user-data-dir="+userDataDir,
		"about:blank",
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("chrome stderr pipe: %v", err)
	}
	cmd.Stdout = io.Discard

	if err := cmd.Start(); err != nil {
		t.Fatalf("start headless chrome (%s): %v", chromeBin, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	var (
		mu       sync.Mutex
		stderrBuf bytes.Buffer
	)
	getStderr := func() string {
		mu.Lock()
		defer mu.Unlock()
		return stderrBuf.String()
	}

	wsCh := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
		sent := false
		for scanner.Scan() {
			line := scanner.Text()
			mu.Lock()
			stderrBuf.WriteString(line)
			stderrBuf.WriteByte('\n')
			mu.Unlock()
			if !sent {
				if m := devToolsWSRe.FindStringSubmatch(line); len(m) == 2 {
					sent = true
					wsCh <- m[1]
				}
			}
		}
		if !sent {
			close(wsCh)
		}
	}()

	var browserWS string
	select {
	case ws, ok := <-wsCh:
		if !ok || ws == "" {
			t.Fatalf("headless chrome exited before advertising DevTools WebSocket; stderr:\n%s", getStderr())
		}
		browserWS = ws
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for headless chrome DevTools WebSocket; stderr:\n%s", getStderr())
	case <-ctx.Done():
		t.Fatalf("context canceled waiting for headless chrome: %v; stderr:\n%s", ctx.Err(), getStderr())
	}

	parsed, err := url.Parse(browserWS)
	if err != nil {
		t.Fatalf("parse browser DevTools URL %q: %v", browserWS, err)
	}
	listURL := fmt.Sprintf("http://%s/json/list", parsed.Host)

	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		if err != nil {
			t.Fatalf("build /json/list request: %v", err)
		}
		resp, err := client.Do(req)
		if err == nil {
			var targets []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&targets)
			_ = resp.Body.Close()
			if decErr == nil {
				for _, tgt := range targets {
					if tgt.Type == "page" && tgt.WebSocketDebuggerURL != "" {
						return tgt.WebSocketDebuggerURL, getStderr
					}
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for DevTools page target at %s; stderr:\n%s", listURL, getStderr())
	return "", getStderr
}

func TestWebUIMobileLongHashWrappingInBrowser(t *testing.T) {
	chromeBin := findChromeBinary()
	if chromeBin == "" {
		t.Skip("skipping browser regression test: Chrome/Chromium binary not found (set AEGISFLEET_CHROME_BIN or install Chrome/Chromium)")
	}
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skipf("skipping browser regression test: node not found in PATH: %v", err)
	}
	if err := exec.Command(nodePath, "-e", "process.exit(typeof WebSocket === 'function' ? 0 : 1)").Run(); err != nil {
		t.Skip("skipping browser regression test: node runtime lacks global WebSocket")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	srv := newBrowserTestServer(t)
	pageWS, getStderr := startHeadlessChrome(t, ctx, chromeBin)

	payload, err := json.Marshal(struct {
		PageWS  string `json:"pageWS"`
		BaseURL string `json:"baseURL"`
		HashHex string `json:"hashHex"`
		Views   []struct {
			Name   string `json:"name"`
			Width  int    `json:"width"`
			Height int    `json:"height"`
		} `json:"views"`
	}{
		PageWS:  pageWS,
		BaseURL: srv.URL,
		HashHex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Views: []struct {
			Name   string `json:"name"`
			Width  int    `json:"width"`
			Height int    `json:"height"`
		}{
			{Name: "mobile-375x812", Width: 375, Height: 812},
			{Name: "mobile-420x844", Width: 420, Height: 844},
		},
	})
	if err != nil {
		t.Fatalf("marshal browser test payload: %v", err)
	}

	const cdpDriver = `
const fs = require('node:fs');

if (typeof WebSocket !== 'function') {
  console.error('native WebSocket is unavailable in this Node runtime');
  process.exit(2);
}

const config = JSON.parse(fs.readFileSync(0, 'utf8'));

class CDPClient {
  constructor(wsURL) {
    this.wsURL = wsURL;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsURL);
      this.ws = ws;
      ws.addEventListener('open', () => resolve());
      ws.addEventListener('error', (ev) => reject(new Error('WebSocket error: ' + (ev.message || 'connect failed'))));
      ws.addEventListener('close', () => {
        for (const { reject: rej } of this.pending.values()) {
          rej(new Error('CDP WebSocket closed unexpectedly'));
        }
        this.pending.clear();
      });
      ws.addEventListener('message', (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id) {
          const entry = this.pending.get(msg.id);
          if (!entry) return;
          this.pending.delete(msg.id);
          if (msg.error) {
            entry.reject(new Error('CDP ' + entry.method + ': ' + JSON.stringify(msg.error)));
          } else {
            entry.resolve(msg.result);
          }
          return;
        }
        if (msg.method) {
          const handlers = this.listeners.get(msg.method);
          if (handlers) {
            for (const fn of [...handlers]) fn(msg.params);
          }
        }
      });
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, new Set());
    this.listeners.get(method).add(fn);
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { method, resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJSON(fnSource, arg) {
    const expression = '(' + fnSource + ')(' + JSON.stringify(arg) + ')';
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error('Runtime.evaluate exception: ' + JSON.stringify(res.exceptionDetails));
    }
    return res.result ? res.result.value : undefined;
  }

  close() {
    if (this.ws && this.ws.readyState <= 1) {
      this.ws.close();
    }
  }
}

const waitForRendered = async (cdp, timeoutMs = 10000) => {
  const deadline = Date.now() + timeoutMs;
  const checkReadyFn = '() => {' +
    'const detail = document.querySelector("#incident-detail.incident-detail-content");' +
    'if (!detail) return false;' +
    'const chips = detail.querySelectorAll(".evidence-chip").length;' +
    'const timelineIds = detail.querySelectorAll(".timeline-item .evidence-ids").length;' +
    'const ticketFacts = detail.querySelectorAll(".ticket-facts dd").length;' +
    'const detailFacts = detail.querySelectorAll(".detail-facts .fact-box strong").length;' +
    'const markers = detail.querySelectorAll(".timeline-marker").length;' +
    'const selects = document.querySelectorAll("#view-incidents .filters select").length;' +
    'const approve = document.getElementById("approve-plan");' +
    'return chips > 0 && timelineIds > 0 && ticketFacts > 0 && detailFacts > 0 && markers > 0 && selects >= 2 && Boolean(approve);' +
  '}';
  const settleFrameFn = '() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))';
  while (Date.now() < deadline) {
    const ready = await cdp.evalJSON(checkReadyFn, null);
    if (ready) {
      await cdp.evalJSON(settleFrameFn, null);
      return;
    }
    await new Promise((r) => setTimeout(r, 60));
  }
  throw new Error('timed out waiting for incident detail DOM to render');
};

function inspectIncidentsLayout({ hashHex }) {
  const failures = [];
  const docScrollWidth = document.documentElement.scrollWidth;
  const bodyScrollWidth = document.body.scrollWidth;
  const innerWidth = window.innerWidth;
  if (docScrollWidth > innerWidth) {
    failures.push('documentElement.scrollWidth (' + docScrollWidth + ') > window.innerWidth (' + innerWidth + ')');
  }
  if (bodyScrollWidth > innerWidth) {
    failures.push('body.scrollWidth (' + bodyScrollWidth + ') > window.innerWidth (' + innerWidth + ')');
  }

  const panel = document.querySelector('.detail-panel');
  const panelRect = panel.getBoundingClientRect();
  const container = document.querySelector('.incident-detail-content');
  const containerRect = container.getBoundingClientRect();

  const selectors = [
    '.detail-title',
    '.evidence-chip',
    '.timeline-item .evidence-ids',
    '.hypothesis .evidence-ids',
    '.detail-facts .fact-box strong',
    '.ticket-facts dd',
  ];

  const measured = [];
  const wrappedBySelector = {};

  for (const selector of selectors) {
    const nodes = [...document.querySelectorAll(selector)].filter((el) => {
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    });
    if (nodes.length === 0) {
      failures.push('expected at least one visible element matching ' + selector);
      continue;
    }
    for (let i = 0; i < nodes.length; i++) {
      const el = nodes[i];
      const rect = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      const fontSize = parseFloat(style.fontSize) || 11;
      const parsedLH = parseFloat(style.lineHeight);
      const lineHeight = Number.isFinite(parsedLH) ? parsedLH : fontSize * 1.2;
      const text = (el.textContent || '').trim();
      const hasLongHash = text.includes(hashHex);

      if (el.scrollWidth > el.clientWidth + 1) {
        failures.push(selector + '[' + i + '] overflows horizontally: scrollWidth=' + el.scrollWidth + ' > clientWidth=' + el.clientWidth + ' text=' + JSON.stringify(text));
      }
      if (rect.right > panelRect.right + 1) {
        failures.push(selector + '[' + i + '] extends past .detail-panel right edge: rect.right=' + rect.right.toFixed(2) + ' > panelRect.right=' + panelRect.right.toFixed(2));
      }
      if (rect.left < panelRect.left - 1) {
        failures.push(selector + '[' + i + '] extends past .detail-panel left edge: rect.left=' + rect.left.toFixed(2) + ' < panelRect.left=' + panelRect.left.toFixed(2));
      }

      if (hasLongHash) {
        wrappedBySelector[selector] = (wrappedBySelector[selector] || 0) + 1;
        if (!(rect.height > lineHeight * 1.4)) {
          failures.push(selector + '[' + i + '] containing 64-hex hash did not wrap across multiple lines: height=' + rect.height.toFixed(2) + ' lineHeight=' + lineHeight.toFixed(2));
        }
        if (rect.width > panelRect.width + 1) {
          failures.push(selector + '[' + i + '] containing 64-hex hash wider than panel: width=' + rect.width.toFixed(2) + ' > panelWidth=' + panelRect.width.toFixed(2));
        }
      }

      measured.push({
        selector,
        index: i,
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        width: Number(rect.width.toFixed(2)),
        height: Number(rect.height.toFixed(2)),
        lineHeight: Number(lineHeight.toFixed(2)),
        hasLongHash,
      });
    }
  }

  for (const requiredHashSel of ['.evidence-chip', '.timeline-item .evidence-ids', '.ticket-facts dd']) {
    if (!wrappedBySelector[requiredHashSel]) {
      failures.push('expected at least one 64-hex hash element for ' + requiredHashSel);
    }
  }

  const markers = [...document.querySelectorAll('.timeline-marker')];
  if (markers.length === 0) {
    failures.push('expected at least one .timeline-marker');
  }
  for (let i = 0; i < markers.length; i++) {
    const r = markers[i].getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) {
      failures.push('.timeline-marker[' + i + '] is not visible');
    }
    if (r.left < containerRect.left - 1 || r.right > containerRect.right + 1) {
      failures.push('.timeline-marker[' + i + '] outside .incident-detail-content: marker=[' + r.left.toFixed(2) + ',' + r.right.toFixed(2) + '] container=[' + containerRect.left.toFixed(2) + ',' + containerRect.right.toFixed(2) + ']');
    }
  }

  const listPanel = document.querySelector('.incident-list-panel');
  const listPanelRect = listPanel.getBoundingClientRect();
  const stateFilter = document.getElementById('state-filter');
  if (stateFilter) {
    const longOpt = new Option('AWAITING_OPERATOR_APPROVAL_VERY_LONG_FILTER_LABEL_0123456789ABCDEF', 'LONG_TEST');
    stateFilter.add(longOpt);
  }
  const selects = [...listPanel.querySelectorAll('select')];
  if (selects.length < 2) {
    failures.push('expected at least 2 filter <select> controls in .incident-list-panel');
  }
  for (const sel of selects) {
    const r = sel.getBoundingClientRect();
    if (r.right > listPanelRect.right + 1) {
      failures.push('select#' + sel.id + ' overflows .incident-list-panel right edge: selectRect.right=' + r.right.toFixed(2) + ' > panelRect.right=' + listPanelRect.right.toFixed(2));
    }
    if (r.left < listPanelRect.left - 1) {
      failures.push('select#' + sel.id + ' overflows .incident-list-panel left edge: selectRect.left=' + r.left.toFixed(2) + ' < panelRect.left=' + listPanelRect.left.toFixed(2));
    }
  }
  if (document.documentElement.scrollWidth > window.innerWidth) {
    failures.push('documentElement.scrollWidth (' + document.documentElement.scrollWidth + ') > window.innerWidth (' + window.innerWidth + ') after adding long filter option');
  }

  return {
    innerWidth,
    docScrollWidth,
    bodyScrollWidth,
    panelWidth: Number(panelRect.width.toFixed(2)),
    measuredCount: measured.length,
    wrappedBySelector,
    markerCount: markers.length,
    selectCount: selects.length,
    failures,
  };
}

function inspectSecondaryViews() {
  const failures = [];
  const innerWidth = window.innerWidth;

  const outboxLink = document.querySelector('[data-view="outbox"]');
  if (outboxLink) outboxLink.click();
  const outboxPanel = document.querySelector('#view-outbox .table-panel');
  const select = document.getElementById('outbox-filter');
  const panelRect = outboxPanel.getBoundingClientRect();
  const selectRect = select.getBoundingClientRect();
  const outboxScrollWidth = document.documentElement.scrollWidth;
  if (outboxScrollWidth > innerWidth) {
    failures.push('outbox view documentElement.scrollWidth (' + outboxScrollWidth + ') > window.innerWidth (' + innerWidth + ')');
  }
  if (selectRect.right > panelRect.right + 1) {
    failures.push('select#outbox-filter overflows .table-panel right edge: selectRect.right=' + selectRect.right.toFixed(2) + ' > panelRect.right=' + panelRect.right.toFixed(2));
  }

  const fleetLink = document.querySelector('[data-view="fleet"]');
  if (fleetLink) fleetLink.click();
  const fleetScrollWidth = document.documentElement.scrollWidth;
  if (fleetScrollWidth > innerWidth) {
    failures.push('fleet view documentElement.scrollWidth (' + fleetScrollWidth + ') > window.innerWidth (' + innerWidth + ')');
  }

  const guardrailsLink = document.querySelector('[data-view="guardrails"]');
  if (guardrailsLink) guardrailsLink.click();
  const guardrailsScrollWidth = document.documentElement.scrollWidth;
  if (guardrailsScrollWidth > innerWidth) {
    failures.push('guardrails view documentElement.scrollWidth (' + guardrailsScrollWidth + ') > window.innerWidth (' + innerWidth + ')');
  }

  return {
    innerWidth,
    docScrollWidth: Math.max(outboxScrollWidth, fleetScrollWidth, guardrailsScrollWidth),
    optionCount: select.options.length,
    selectRight: Number(selectRect.right.toFixed(2)),
    panelRight: Number(panelRect.right.toFixed(2)),
    failures,
  };
}

(async () => {
  const cdp = new CDPClient(config.pageWS);
  const pageExceptions = [];
  try {
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    cdp.on('Runtime.exceptionThrown', (params) => {
      pageExceptions.push(params.exceptionDetails ? params.exceptionDetails.text : 'unknown page exception');
    });

    const reports = [];
    for (const view of config.views) {
      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width: view.width,
        height: view.height,
        deviceScaleFactor: 2,
        mobile: true,
      });
      await cdp.send('Page.navigate', { url: config.baseURL + '/?v=' + view.name + '#incidents' });
      await waitForRendered(cdp);

      const incidents = await cdp.evalJSON(inspectIncidentsLayout.toString(), { hashHex: config.hashHex });
      const outbox = await cdp.evalJSON(inspectSecondaryViews.toString(), {});
      reports.push({ viewport: view.name, incidents, outbox });
    }

    const result = { reports, pageExceptions };
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');

    const hasFailures =
      pageExceptions.length > 0 ||
      reports.some((r) => r.incidents.failures.length > 0 || r.outbox.failures.length > 0);
    if (hasFailures) {
      process.exitCode = 1;
    }
  } finally {
    try {
      await cdp.send('Browser.close');
    } catch {
      // fallback cleanup kills Chrome process in Go t.Cleanup
    }
    cdp.close();
  }
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
`

	cmd := exec.CommandContext(ctx, nodePath, "-e", cdpDriver)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("browser regression test timed out: %v\nnode stdout:\n%s\nnode stderr:\n%s\nchrome stderr:\n%s",
				runErr, stdout.String(), stderr.String(), getStderr())
		}
		t.Fatalf("browser regression assertions failed: %v\nreport:\n%s\nnode stderr:\n%s\nchrome stderr:\n%s",
			runErr, stdout.String(), stderr.String(), getStderr())
	}

	var parsed struct {
		Reports []struct {
			Viewport  string `json:"viewport"`
			Incidents struct {
				InnerWidth        int            `json:"innerWidth"`
				DocScrollWidth    int            `json:"docScrollWidth"`
				PanelWidth        float64        `json:"panelWidth"`
				MeasuredCount     int            `json:"measuredCount"`
				WrappedBySelector map[string]int `json:"wrappedBySelector"`
				MarkerCount       int            `json:"markerCount"`
				SelectCount       int            `json:"selectCount"`
				Failures          []string       `json:"failures"`
			} `json:"incidents"`
			Outbox struct {
				InnerWidth     int      `json:"innerWidth"`
				DocScrollWidth int      `json:"docScrollWidth"`
				OptionCount    int      `json:"optionCount"`
				SelectRight    float64  `json:"selectRight"`
				PanelRight     float64  `json:"panelRight"`
				Failures       []string `json:"failures"`
			} `json:"outbox"`
		} `json:"reports"`
		PageExceptions []string `json:"pageExceptions"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal browser report: %v\nraw:\n%s", err, stdout.String())
	}
	if len(parsed.PageExceptions) > 0 {
		t.Fatalf("unexpected page exceptions: %v", parsed.PageExceptions)
	}
	if len(parsed.Reports) != 2 {
		t.Fatalf("expected 2 viewport reports, got %d", len(parsed.Reports))
	}
	for _, r := range parsed.Reports {
		t.Logf("%s: incidents scrollWidth=%d/%d panelWidth=%.1f measured=%d wrapped=%v markers=%d selects=%d | outbox scrollWidth=%d/%d selectRight=%.1f/%.1f options=%d",
			r.Viewport,
			r.Incidents.DocScrollWidth, r.Incidents.InnerWidth, r.Incidents.PanelWidth,
			r.Incidents.MeasuredCount, r.Incidents.WrappedBySelector, r.Incidents.MarkerCount, r.Incidents.SelectCount,
			r.Outbox.DocScrollWidth, r.Outbox.InnerWidth, r.Outbox.SelectRight, r.Outbox.PanelRight, r.Outbox.OptionCount)
		if len(r.Incidents.Failures) > 0 {
			t.Errorf("%s incidents failures: %v", r.Viewport, r.Incidents.Failures)
		}
		if len(r.Outbox.Failures) > 0 {
			t.Errorf("%s outbox failures: %v", r.Viewport, r.Outbox.Failures)
		}
	}
}
