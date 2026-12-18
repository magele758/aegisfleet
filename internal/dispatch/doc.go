// Package dispatch renders one IncidentCard for Feishu, Plannotator Inbox, and CLI,
// and flushes a durable outbox without sending the same outbox_key twice once it
// has been delivered or has exhausted its attempt budget. Stores that implement
// TwoPhaseOutbox persist a sending claim before the remote call; RecoverInterrupted
// then refuses to resend non-idempotent channels left in that claim.
package dispatch
