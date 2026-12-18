package app

import (
	"net/http"
	"strconv"
	"time"
)

type consoleOutboxEntry struct {
	OutboxKey     string     `json:"outbox_key"`
	IncidentID    string     `json:"incident_id"`
	Channel       string     `json:"channel"`
	DeliveryState string     `json:"delivery_state"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (c *ControlPlane) serveConsoleOutbox(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			writeError(w, http.StatusBadRequest, "limit must be an integer")
			return
		}
		limit = parsed
	}
	rows, err := c.store.ListRecentOutboxAudit(r.Context(), limit)
	if err != nil {
		writeControlError(w, err)
		return
	}
	entries := make([]consoleOutboxEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, consoleOutboxEntry{
			OutboxKey:     row.OutboxKey,
			IncidentID:    row.IncidentID,
			Channel:       row.Channel,
			DeliveryState: row.DeliveryState,
			Attempts:      row.Attempts,
			LastError:     redactConsoleURLs(row.LastError),
			CreatedAt:     row.CreatedAt,
			UpdatedAt:     row.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, entries)
}
