package dispatch

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/magele758/aegisfleet/internal/domain"
)

const (
	// ActionShow is the read-only card action. It never mutates an incident.
	ActionShow = "show"
	// ActionAck records that a human has seen the card.
	ActionAck = "ack"
	// ActionDismiss is "已知悉、无需动作": it must enter VERIFYING, not RESOLVED.
	ActionDismiss = "dismiss"
	// ActionApprove approves the current non-R3 proposal. Phase 0 L1 cards omit it.
	ActionApprove = "approve"
	// ActionReject rejects the proposal and leaves execution undone.
	ActionReject = "reject"
	// ActionTakeover stops reminders and hands the incident to a human.
	ActionTakeover = "takeover"
	// ActionEscalate asks for a human owner when confidence is too low.
	ActionEscalate = "escalate"

	maxSummaryRunes     = 240
	maxStatementRunes   = 180
	maxHypothesesOnCard = 2
)

// BuildIncidentCard builds the canonical card shared by Feishu, Plannotator Inbox, and CLI.
// Raw log bodies are never copied onto the card. EvidenceRefs holds hash pointers only.
// Phase 0 L1 cards, and any card whose risk is R3, do not include an execute/approve action.
func BuildIncidentCard(inc domain.Incident, prop *domain.Proposal, trigger string) domain.IncidentCard {
	autonomy := effectiveAutonomy(inc, prop)
	risk := effectiveRisk(inc, prop)
	target := effectiveDispatch(inc, prop, autonomy)

	card := domain.IncidentCard{
		IncidentID:     inc.IncidentID,
		State:          inc.State,
		Plane:          inc.Plane,
		TargetRef:      inc.PrimaryTargetRef,
		Trigger:        oneLine(trigger, maxSummaryRunes),
		UserVisible:    inc.UserVisible,
		Summary:        effectiveSummary(inc, prop),
		Hypotheses:     nil,
		EvidenceRefs:   []string{},
		Autonomy:       autonomy,
		Risk:           risk,
		DispatchTarget: target,
		Actions:        actionsFor(inc.State, autonomy, risk),
		UpdatedAt:      inc.UpdatedAt,
	}
	if prop != nil {
		card.Hypotheses = topHypotheses(prop.Hypotheses, maxHypothesesOnCard)
		card.EvidenceRefs = evidencePointers(prop.EvidenceHashes)
		card.AbstainReason = oneLine(prop.AbstainReason, maxSummaryRunes)
		card.DryRunSummary = oneLine(prop.DryRunSummary, maxSummaryRunes)
		card.PostCheckPlan = oneLine(prop.PostCheckPlan, maxSummaryRunes)
		card.RunbookID = oneLine(prop.RunbookID, 128)
	}
	if card.Hypotheses == nil {
		card.Hypotheses = []domain.Hypothesis{}
	}
	return card
}

func effectiveAutonomy(inc domain.Incident, prop *domain.Proposal) domain.AutonomyLevel {
	ceiling := inc.AutonomyCeiling
	if prop == nil || prop.RecommendedLevel == "" {
		return ceiling
	}
	if ceiling == "" || ceiling.Rank() < 0 {
		return prop.RecommendedLevel
	}
	if prop.RecommendedLevel.Rank() >= 0 && prop.RecommendedLevel.Rank() > ceiling.Rank() {
		return ceiling
	}
	return prop.RecommendedLevel
}

func effectiveRisk(inc domain.Incident, prop *domain.Proposal) domain.RiskTier {
	if prop != nil && prop.RecommendedRisk != "" {
		return prop.RecommendedRisk
	}
	return inc.Risk
}

func effectiveDispatch(inc domain.Incident, prop *domain.Proposal, autonomy domain.AutonomyLevel) domain.DispatchTarget {
	target := inc.DispatchTarget
	if prop != nil && prop.DispatchTarget != "" {
		target = prop.DispatchTarget
	}
	// L0/L1 only deliver a human ticket. Auto-execute routes are clamped.
	if autonomy.Rank() >= 0 && autonomy.Rank() <= domain.AutonomyL1.Rank() {
		switch target {
		case domain.DispatchRunbookAuto, domain.DispatchCodingAgentPR:
			return domain.DispatchHumanTicket
		}
		if target == "" && decisionState(inc.State) {
			return domain.DispatchHumanTicket
		}
	}
	return target
}

func effectiveSummary(inc domain.Incident, prop *domain.Proposal) string {
	if prop != nil && strings.TrimSpace(prop.Summary) != "" {
		return oneLine(prop.Summary, maxSummaryRunes)
	}
	return oneLine(fmt.Sprintf("%s on %s (%s)", inc.State, inc.PrimaryTargetRef, inc.Plane), maxSummaryRunes)
}

func decisionState(state domain.IncidentState) bool {
	return state == domain.StateProposed || state == domain.StateAwaitingApproval
}

// allowsApprove reports whether the card may offer a non-R3 approval action.
// Phase 0 L0/L1 cards never approve execution. R3 never gets an execute button.
func allowsApprove(autonomy domain.AutonomyLevel, risk domain.RiskTier) bool {
	if autonomy.Rank() < 0 || autonomy.Rank() <= domain.AutonomyL1.Rank() {
		return false
	}
	if risk == domain.RiskR3 {
		return false
	}
	return true
}

func actionsFor(state domain.IncidentState, autonomy domain.AutonomyLevel, risk domain.RiskTier) []string {
	var actions []string
	switch {
	case state.IsTerminal():
		actions = []string{ActionShow}
	case state == domain.StateExecuting || state == domain.StateVerifying:
		actions = []string{ActionShow, ActionEscalate}
	case decisionState(state):
		actions = []string{ActionShow, ActionAck, ActionDismiss, ActionReject, ActionTakeover, ActionEscalate}
		if allowsApprove(autonomy, risk) {
			actions = append(actions, ActionApprove)
		}
	default:
		actions = []string{ActionShow}
	}
	return withoutExecute(actions, autonomy, risk)
}

func withoutExecute(actions []string, autonomy domain.AutonomyLevel, risk domain.RiskTier) []string {
	out := make([]string, 0, len(actions))
	for _, action := range actions {
		if isExecuteAction(action) && !allowsApprove(autonomy, risk) {
			continue
		}
		if isExecuteAction(action) && risk == domain.RiskR3 {
			continue
		}
		out = append(out, action)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func isExecuteAction(action string) bool {
	switch action {
	case ActionApprove, "execute", "execute_r3", "approve_execute":
		return true
	default:
		return strings.Contains(strings.ToUpper(action), "R3") || strings.Contains(strings.ToLower(action), "execute")
	}
}

func topHypotheses(in []domain.Hypothesis, n int) []domain.Hypothesis {
	if n <= 0 || len(in) == 0 {
		return []domain.Hypothesis{}
	}
	ranked := append([]domain.Hypothesis(nil), in...)
	sortHypotheses(ranked)
	open := make([]domain.Hypothesis, 0, len(ranked))
	for _, h := range ranked {
		if h.Status == "" || h.Status == "open" {
			open = append(open, h)
		}
	}
	picked := ranked
	if len(open) > 0 {
		picked = open
	}
	if len(picked) > n {
		picked = picked[:n]
	}
	out := make([]domain.Hypothesis, 0, len(picked))
	for _, h := range picked {
		out = append(out, sanitizeHypothesis(h))
	}
	return out
}

func sortHypotheses(hs []domain.Hypothesis) {
	// Simple insertion sort keeps the dependency surface on the standard library
	// and stays stable for equal confidence (lower ID wins via the comparison).
	for i := 1; i < len(hs); i++ {
		j := i
		for j > 0 && hypothesisLess(hs[j], hs[j-1]) {
			hs[j], hs[j-1] = hs[j-1], hs[j]
			j--
		}
	}
}

func hypothesisLess(a, b domain.Hypothesis) bool {
	if a.Confidence != b.Confidence {
		return a.Confidence > b.Confidence
	}
	return a.ID < b.ID
}

func sanitizeHypothesis(h domain.Hypothesis) domain.Hypothesis {
	h.Statement = sanitizeStatement(h.Statement)
	if len(h.EvidenceIDs) == 0 {
		h.EvidenceIDs = []string{}
		return h
	}
	ids := make([]string, 0, len(h.EvidenceIDs))
	for _, id := range h.EvidenceIDs {
		id = strings.TrimSpace(id)
		if id == "" || strings.ContainsAny(id, " \t\r\n") {
			continue
		}
		ids = append(ids, id)
	}
	h.EvidenceIDs = ids
	return h
}

func sanitizeStatement(s string) string {
	s = oneLine(s, maxStatementRunes)
	if s == "" {
		return "（假设陈述已省略，仅保留证据指针）"
	}
	return s
}

func evidencePointers(hashes []string) []string {
	if len(hashes) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(hashes))
	seen := make(map[string]struct{}, len(hashes))
	for _, h := range hashes {
		h = strings.TrimSpace(h)
		if !isEvidencePointer(h) {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

func isEvidencePointer(s string) bool {
	if s == "" || len(s) > 128 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == ':', r == '.', r == '_', r == '-', r == '+':
		default:
			return false
		}
	}
	return len(s) >= 6
}

// oneLine keeps the first line only so a pasted log body cannot ride onto the card.
func oneLine(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		r := []rune(s)
		return string(r[:maxRunes]) + "…"
	}
	return s
}
