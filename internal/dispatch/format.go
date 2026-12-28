package dispatch

import (
	"fmt"
	"strings"
	"time"

	"github.com/magele758/aegisfleet/internal/domain"
)

// FormatCardMarkdown renders the canonical card as a structured Markdown document
// for Plannotator Inbox and any other inbox that stores one file per incident.
func FormatCardMarkdown(card domain.IncidentCard) string {
	var b strings.Builder
	b.WriteString("<!-- aegisfleet-incident-card -->\n")
	fmt.Fprintf(&b, "# Incident %s\n\n", card.IncidentID)
	fmt.Fprintf(&b, "- incident_id: `%s`\n", card.IncidentID)
	fmt.Fprintf(&b, "- state: `%s`\n", card.State)
	fmt.Fprintf(&b, "- plane: `%s`\n", card.Plane)
	fmt.Fprintf(&b, "- target_ref: `%s`\n", card.TargetRef)
	fmt.Fprintf(&b, "- trigger: %s\n", inlineOrDash(card.Trigger))
	fmt.Fprintf(&b, "- user_visible: `%t`\n", card.UserVisible)
	fmt.Fprintf(&b, "- updated_at: `%s`\n", formatTime(card.UpdatedAt))

	b.WriteString("\n## summary\n\n")
	b.WriteString(inlineOrDash(card.Summary))
	b.WriteString("\n")

	b.WriteString("\n## hypotheses\n\n")
	if len(card.Hypotheses) == 0 {
		b.WriteString("_none_\n")
	} else {
		for i, h := range card.Hypotheses {
			fmt.Fprintf(&b, "%d. %s\n", i+1, formatHypothesis(h))
		}
	}

	b.WriteString("\n## evidence_refs\n\n")
	if len(card.EvidenceRefs) == 0 {
		b.WriteString("_none_\n")
	} else {
		for _, ref := range card.EvidenceRefs {
			fmt.Fprintf(&b, "- `%s`\n", ref)
		}
	}

	b.WriteString("\n## recommendation\n\n")
	fmt.Fprintf(&b, "- autonomy: `%s`\n", card.Autonomy)
	fmt.Fprintf(&b, "- risk: `%s`\n", card.Risk)
	fmt.Fprintf(&b, "- dispatch_target: `%s`\n", card.DispatchTarget)
	if card.RunbookID != "" {
		fmt.Fprintf(&b, "- runbook: `%s@%s`\n", card.RunbookID, card.RunbookVersion)
	}
	if card.Approval != nil {
		fmt.Fprintf(&b, "- approval_ticket: `%s` (expires `%s`, digest `%s`)\n",
			card.Approval.TicketID, formatTime(card.Approval.ExpiresAt), card.Approval.DryRunDigest)
	}
	if card.ConsoleURL != "" {
		fmt.Fprintf(&b, "- console: %s\n", card.ConsoleURL)
	}
	fmt.Fprintf(&b, "- abstain_reason: %s\n", inlineOrDash(card.AbstainReason))
	fmt.Fprintf(&b, "- dry_run: %s\n", inlineOrDash(card.DryRunSummary))
	fmt.Fprintf(&b, "- post_check: %s\n", inlineOrDash(card.PostCheckPlan))

	b.WriteString("\n## actions\n\n")
	if len(card.Actions) == 0 {
		b.WriteString("_none_\n")
	} else {
		for _, action := range card.Actions {
			fmt.Fprintf(&b, "- `%s`\n", action)
		}
	}

	b.WriteString("\n## cli\n\n")
	for _, cmd := range cliCommands(card) {
		fmt.Fprintf(&b, "- `%s`\n", cmd)
	}
	b.WriteString("<!-- /aegisfleet-incident-card -->\n")
	return b.String()
}

// FormatCardCLI renders the same card as compact plain text for `aegisfleet incident show`.
func FormatCardCLI(card domain.IncidentCard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Incident: %s\n", card.IncidentID)
	fmt.Fprintf(&b, "State:    %s\n", card.State)
	fmt.Fprintf(&b, "Plane:    %s\n", card.Plane)
	fmt.Fprintf(&b, "Target:   %s\n", card.TargetRef)
	fmt.Fprintf(&b, "Trigger:  %s\n", inlineOrDash(card.Trigger))
	fmt.Fprintf(&b, "Visible:  %t\n", card.UserVisible)
	fmt.Fprintf(&b, "Updated:  %s\n", formatTime(card.UpdatedAt))
	fmt.Fprintf(&b, "Summary:  %s\n", inlineOrDash(card.Summary))
	fmt.Fprintf(&b, "Autonomy: %s\n", card.Autonomy)
	fmt.Fprintf(&b, "Risk:     %s\n", card.Risk)
	fmt.Fprintf(&b, "Dispatch: %s\n", card.DispatchTarget)
	if card.RunbookID != "" {
		fmt.Fprintf(&b, "Runbook:  %s@%s\n", card.RunbookID, card.RunbookVersion)
	}
	if card.Approval != nil {
		fmt.Fprintf(&b, "Ticket:   %s (expires %s)\n", card.Approval.TicketID, formatTime(card.Approval.ExpiresAt))
	}
	if card.ConsoleURL != "" {
		fmt.Fprintf(&b, "Console:  %s\n", card.ConsoleURL)
	}
	fmt.Fprintf(&b, "Abstain:  %s\n", inlineOrDash(card.AbstainReason))
	fmt.Fprintf(&b, "Dry-run:  %s\n", inlineOrDash(card.DryRunSummary))
	fmt.Fprintf(&b, "Post-check: %s\n", inlineOrDash(card.PostCheckPlan))

	b.WriteString("Hypotheses:\n")
	if len(card.Hypotheses) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for i, h := range card.Hypotheses {
			fmt.Fprintf(&b, "  %d. %s\n", i+1, formatHypothesis(h))
		}
	}
	b.WriteString("Evidence:\n")
	if len(card.EvidenceRefs) == 0 {
		b.WriteString("  (none)\n")
	} else {
		for _, ref := range card.EvidenceRefs {
			fmt.Fprintf(&b, "  %s\n", ref)
		}
	}
	fmt.Fprintf(&b, "Actions: %s\n", strings.Join(nonEmpty(card.Actions), ", "))
	b.WriteString("Commands:\n")
	for _, cmd := range cliCommands(card) {
		fmt.Fprintf(&b, "  %s\n", cmd)
	}
	return b.String()
}

func formatHypothesis(h domain.Hypothesis) string {
	ev := strings.Join(h.EvidenceIDs, ",")
	if ev == "" {
		ev = "-"
	}
	status := h.Status
	if status == "" {
		status = "open"
	}
	return fmt.Sprintf("%s (id=%s status=%s confidence=%.2f quality=%s evidence=%s)",
		inlineOrDash(h.Statement), h.ID, status, h.Confidence, displayQuality(h.ObservationQuality), ev)
}

func displayQuality(q string) string {
	switch q {
	case "empty_observation":
		return "Empty Observation"
	case "negative_evidence":
		return "negative_evidence"
	case "confirmed":
		return "confirmed"
	case "":
		return "-"
	default:
		return q
	}
}

func cliCommands(card domain.IncidentCard) []string {
	id := card.IncidentID
	cmds := []string{
		fmt.Sprintf("aegisfleet incident show %s", id),
		fmt.Sprintf("aegisfleet incident ack %s", id),
		fmt.Sprintf("aegisfleet incident dismiss %s", id),
	}
	if containsAction(card.Actions, ActionApprove) {
		cmds = append(cmds, fmt.Sprintf("aegisfleet incident approve %s", id))
	}
	if containsAction(card.Actions, ActionReject) {
		cmds = append(cmds, fmt.Sprintf("aegisfleet incident reject %s", id))
	}
	if containsAction(card.Actions, ActionTakeover) {
		cmds = append(cmds, fmt.Sprintf("aegisfleet incident takeover %s", id))
	}
	return cmds
}

func containsAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func inlineOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func nonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
