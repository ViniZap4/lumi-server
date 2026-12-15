package feed

import "github.com/google/uuid"

// AI events (docs/SPEC-AI.md §7).
const (
	// EventAIChangeset: an agent applied (or reverted) a changeset in a
	// book; sent to every stream that can read it.
	EventAIChangeset = "ai.changeset"
	// EventAIConfirm: an agent write waits for the user's decision; sent
	// to the token owner's streams only.
	EventAIConfirm = "ai.confirm"
)

// AIChangeset announces an agent changeset to every stream that can read
// the vault. data carries names and ids only (never note text).
func (b *Broker) AIChangeset(vaultID uuid.UUID, data any) {
	f := frame{EventAIChangeset, mustJSON(data)}
	for _, subs := range b.allSubs() {
		for _, s := range subs {
			s.sendIfReadable(vaultID, f)
		}
	}
}

// AIConfirm asks the user's own streams to show a confirmation dialog.
func (b *Broker) AIConfirm(userID uuid.UUID, data any) {
	f := frame{EventAIConfirm, mustJSON(data)}
	for _, s := range b.subsOf(userID) {
		s.sendToUser(f)
	}
}

// sendToUser queues f once the stream said hello.
func (s *Subscriber) sendToUser(f frame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready {
		return // the client lists pending confirmations after hello
	}
	s.enqueueLocked(f)
}

// SendFiltered sends event to every stream that can read the vault, with
// a payload built per user: build answers false to skip the user (an
// event naming only notes the user cannot see under a restricted folder,
// docs/SPEC-ENTERPRISE.md §8.5). build runs outside the stream locks.
func (b *Broker) SendFiltered(vaultID uuid.UUID, event string, build func(userID uuid.UUID) (any, bool)) {
	for uid, subs := range b.allSubs() {
		data, ok := build(uid)
		if !ok {
			continue
		}
		f := frame{event, mustJSON(data)}
		for _, s := range subs {
			s.sendIfReadable(vaultID, f)
		}
	}
}
