package dispatch

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	// ChannelPlannotator is the outbox channel for the Plannotator Inbox document.
	ChannelPlannotator = "plannotator"
	// ChannelCLI is the outbox channel for the local CLI projection.
	ChannelCLI = "cli"
)

var incidentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// PlannotatorDispatcher writes one Markdown card per incident (overwrite, not append)
// and optionally POSTs the same document to PlannotatorEndpoint.
type PlannotatorDispatcher struct {
	Dir        string
	Endpoint   string
	HTTPClient *http.Client
}

var _ domain.Dispatcher = (*PlannotatorDispatcher)(nil)

// NewPlannotatorDispatcher builds a dispatcher from the shared dispatch config.
func NewPlannotatorDispatcher(cfg domain.DispatchCfg) *PlannotatorDispatcher {
	return &PlannotatorDispatcher{
		Dir:      cfg.PlannotatorDir,
		Endpoint: cfg.PlannotatorEndpoint,
	}
}

// Channel implements domain.Dispatcher.
func (d *PlannotatorDispatcher) Channel() string { return ChannelPlannotator }

// Send atomically overwrites incident-<id>.md (the file identity is the
// incident id, so a replay replaces the same card), then optionally POSTs
// the document. When the context carries an outbox key, the POST sets
// Idempotency-Key so a crash retry does not duplicate the inbox entry.
func (d *PlannotatorDispatcher) Send(ctx context.Context, card domain.IncidentCard) error {
	if d == nil {
		return fmt.Errorf("plannotator dispatcher is nil")
	}
	dir := strings.TrimSpace(d.Dir)
	if dir == "" {
		return fmt.Errorf("plannotator dir is empty")
	}
	name, err := incidentFileName(card.IncidentID)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	if err := writeAtomic(path, FormatCardMarkdown(card)); err != nil {
		return fmt.Errorf("plannotator write %s: %w", name, err)
	}
	endpoint := strings.TrimSpace(d.Endpoint)
	if endpoint == "" {
		return nil
	}
	if err := d.postMarkdown(ctx, endpoint, card); err != nil {
		return err
	}
	return nil
}

func (d *PlannotatorDispatcher) postMarkdown(ctx context.Context, endpoint string, card domain.IncidentCard) error {
	body := []byte(FormatCardMarkdown(card))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("plannotator endpoint %s: %s", redactWebhook(endpoint), sanitizeNetErr(err, endpoint))
	}
	req.Header.Set("Content-Type", "text/markdown; charset=utf-8")
	req.Header.Set("User-Agent", "aegisfleet-dispatch")
	req.Header.Set("X-Aegis-Incident-Id", card.IncidentID)
	req.Header.Set("X-Aegis-Channel", ChannelPlannotator)
	if key := idempotencyKeyFrom(ctx); key != "" {
		req.Header.Set("Idempotency-Key", key)
	}

	resp, err := d.client().Do(req)
	if err != nil {
		return fmt.Errorf("plannotator endpoint %s: %s", redactWebhook(endpoint), sanitizeNetErr(err, endpoint))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxWebhookBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("plannotator endpoint %s: http %d", redactWebhook(endpoint), resp.StatusCode)
	}
	return nil
}

func (d *PlannotatorDispatcher) client() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func incidentFileName(incidentID string) (string, error) {
	if !incidentIDPattern.MatchString(incidentID) {
		return "", fmt.Errorf("invalid incident id %q", incidentID)
	}
	return "incident-" + incidentID + ".md", nil
}

// writeAtomic replaces path by rename so readers never observe a partial card.
func writeAtomic(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".card-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	committed = true
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// CLIDispatcher renders the card for the local CLI channel.
// When Dir is set it overwrites incident-<id>.txt; otherwise Send only validates the card
// so a pull-based CLI can mark the outbox row delivered without a side file.
type CLIDispatcher struct {
	Dir string
}

var _ domain.Dispatcher = (*CLIDispatcher)(nil)

// Channel implements domain.Dispatcher.
func (d *CLIDispatcher) Channel() string { return ChannelCLI }

// Send implements domain.Dispatcher.
func (d *CLIDispatcher) Send(_ context.Context, card domain.IncidentCard) error {
	if d == nil {
		return fmt.Errorf("cli dispatcher is nil")
	}
	if strings.TrimSpace(card.IncidentID) == "" {
		return fmt.Errorf("cli card missing incident id")
	}
	text := FormatCardCLI(card)
	if strings.TrimSpace(d.Dir) == "" {
		if text == "" {
			return fmt.Errorf("cli card rendered empty")
		}
		return nil
	}
	name, err := incidentFileName(card.IncidentID)
	if err != nil {
		return err
	}
	txt := strings.TrimSuffix(name, ".md") + ".txt"
	if err := writeAtomic(filepath.Join(d.Dir, txt), text); err != nil {
		return fmt.Errorf("cli write %s: %w", txt, err)
	}
	return nil
}
