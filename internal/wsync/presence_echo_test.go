package wsync

import (
	"context"
	"reflect"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
)

// echoRoom is a room with one socket for each of users.
func echoRoom(t *testing.T, users ...uuid.UUID) (*Hub, *Room, []*Subscriber) {
	t.Helper()
	hub := NewHub(crdt.NewRegistry(newMemRepo()))
	t.Cleanup(hub.Close)
	v := uuid.New()
	var room *Room
	var subs []*Subscriber
	for _, u := range users {
		s := hub.NewSubscriber(u)
		r, err := hub.Join(context.Background(), v, "n", s)
		if err != nil {
			t.Fatal(err)
		}
		room, subs = r, append(subs, s)
	}
	return hub, room, subs
}

func entry(id, clock uint64, state string) AwarenessEntry {
	return AwarenessEntry{ClientID: id, Clock: clock, State: state}
}

func tells(room *Room, s *Subscriber, entries ...AwarenessEntry) {
	room.handleAwareness(EncodeAwarenessUpdate(entries), s)
}

// got returns the entries of every frame that s was sent since the last call.
func got(t *testing.T, s *Subscriber) (frames [][]AwarenessEntry) {
	t.Helper()
	for len(s.Out) > 0 {
		m, err := DecodeMessage(<-s.Out)
		if err != nil || m.Type != MessageAwareness {
			t.Fatalf("%+v %v", m, err)
		}
		es, err := DecodeAwarenessUpdate(m.Body)
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, es)
	}
	return frames
}

func wantFrames(t *testing.T, what string, s *Subscriber, want ...[]AwarenessEntry) {
	t.Helper()
	if have := got(t, s); !reflect.DeepEqual(have, want) {
		t.Errorf("%s: %v, want %v", what, have, want)
	}
}

func one(id, clock uint64, state string) []AwarenessEntry {
	return []AwarenessEntry{entry(id, clock, state)}
}

// Three clients send back whatever they receive, as y-websocket does: an update, a
// leave and an answer to a query are one frame for each of the others.
func TestAwareness_AnEchoGoesNoFurther(t *testing.T) {
	hub, room, s := echoRoom(t, uuid.New(), uuid.New(), uuid.New())
	seen := map[*Subscriber]int{}
	echo := func() {
		t.Helper()
		for rounds, quiet := 0, false; !quiet; rounds++ {
			if rounds > 20 {
				t.Fatal("the echoes do not end")
			}
			quiet = true
			for _, sub := range s {
				for _, f := range got(t, sub) {
					quiet = false
					seen[sub]++
					tells(room, sub, f...)
				}
			}
		}
	}
	want := func(what string, a, b, c int) {
		t.Helper()
		if seen[s[0]] != a || seen[s[1]] != b || seen[s[2]] != c {
			t.Errorf("%s: %d, %d and %d frames, want %d, %d and %d", what, seen[s[0]], seen[s[1]], seen[s[2]], a, b, c)
		}
		clear(seen)
	}
	for clock := uint64(1); clock <= 3; clock++ {
		tells(room, s[0], entry(1, clock, `{"x":1}`))
		echo()
		want("an update", 0, 1, 1)
	}
	tells(room, s[1], entry(2, 1, `{}`))
	echo()
	want("another client", 1, 0, 1)
	room.queryAwareness(s[2])
	echo()
	want("a query", 0, 0, 1)
	hub.Leave(room, s[0])
	s = s[1:]
	s = append(s, hub.NewSubscriber(uuid.New())) // to count three
	echo()
	want("a leave", 1, 1, 0)
	room.awMu.Lock()
	if len(room.aw) != 1 || room.aw[2] == nil {
		t.Errorf("register %v", room.aw)
	}
	room.awMu.Unlock()
}

// Only what is new is sent on, also out of a frame that has more.
func TestAwareness_OnlyNewEntriesAreSentOn(t *testing.T) {
	_, room, s := echoRoom(t, uuid.New(), uuid.New())
	tells(room, s[0], entry(1, 5, `{"n":1}`))
	got(t, s[1])
	tells(room, s[0], entry(1, 5, `{"n":1}`), entry(2, 1, `{"n":2}`), entry(3, 9, "null"))
	wantFrames(t, "one of three is new", s[1], one(2, 1, `{"n":2}`))
	tells(room, s[0]) // the empty keepalive
	tells(room, s[0], entry(7, 1, "null"))
	tells(room, s[0], entry(1, 4, `{"n":0}`))
	wantFrames(t, "empty, unknown, old", s[1])
	// A client that takes its presence away itself, and shows it again.
	tells(room, s[0], entry(1, 6, "null"))
	tells(room, s[0], entry(1, 7, `{"n":3}`))
	wantFrames(t, "away and back", s[1], one(1, 6, "null"), one(1, 7, `{"n":3}`))
	// y-websocket leaves with the clock of its last state.
	tells(room, s[0], entry(1, 7, "null"))
	wantFrames(t, "away with the same clock", s[1], one(1, 7, "null"))
	room.queryAwareness(s[1])
	wantFrames(t, "a query", s[1], one(2, 1, `{"n":2}`))
}

// After 30 s of silence y-protocols declares a client gone, with the clock that it
// had. Only its own socket retires a client.
func TestAwareness_NobodyRetiresAnother(t *testing.T) {
	ana := uuid.New()
	_, room, s := echoRoom(t, ana, uuid.New(), uuid.New(), ana)
	tells(room, s[0], entry(1, 5, `{}`))
	for _, sub := range s[1:] {
		got(t, sub)
	}
	for _, who := range []*Subscriber{s[1], s[3]} { // another person, and ana's other tab
		tells(room, who, entry(1, 5, "null"))
		tells(room, who, entry(1, 1<<40, "null"))
	}
	wantFrames(t, "to a third", s[2])
	wantFrames(t, "to ana", s[0])
	room.queryAwareness(s[2])
	wantFrames(t, "still there", s[2], one(1, 5, `{}`))
	tells(room, s[0], entry(1, 6, `{"n":1}`))
	wantFrames(t, "ana goes on", s[2], one(1, 6, `{"n":1}`))
}

// What was sent before somebody left arrives after it: they do not come back.
func TestAwareness_ALateEchoBringsNobodyBack(t *testing.T) {
	ana := uuid.New()
	hub, room, s := echoRoom(t, ana, uuid.New(), uuid.New())
	tells(room, s[1], entry(2, 1, `{}`))
	tells(room, s[0], entry(1, 5, `{}`))
	hub.Leave(room, s[0])
	got(t, s[1])
	got(t, s[2])
	tells(room, s[1], entry(1, 5, `{}`))
	tells(room, s[1], entry(1, 6, "null"))
	tells(room, s[2], entry(1, 5, `{}`)) // this one's first frame, and an echo
	for _, sub := range s[1:] {
		wantFrames(t, "after the leave", sub)
	}
	room.queryAwareness(s[2])
	wantFrames(t, "a query after the leave", s[2], one(2, 1, `{}`))
	// Ana is back with the clock that she had, which her new socket says first.
	back := hub.NewSubscriber(ana)
	if _, err := hub.Join(context.Background(), room.vaultID, "n", back); err != nil {
		t.Fatal(err)
	}
	tells(room, back, entry(1, 5, `{}`))
	wantFrames(t, "ana is back", s[2], one(1, 5, `{}`))
	hub.Leave(room, s[1])
	got(t, s[2])
	room.queryAwareness(s[2])
	wantFrames(t, "and in the register", s[2], one(1, 5, `{}`))
}

// The client reconnects before the server knows that its old socket is dead, with
// the same id and clock: it does not leave with the old socket.
func TestAwareness_ReconnectedClientStays(t *testing.T) {
	ana := uuid.New()
	for name, c := range map[string]struct {
		user  uuid.UUID
		says  []AwarenessEntry
		stays bool
	}{
		"back":                       {ana, one(1, 5, `{}`), true},
		"back, and moved":            {ana, one(1, 6, `{}`), true},
		"an echo of somebody else":   {uuid.New(), one(1, 5, `{}`), false},
		"an echo of all, from a tab": {ana, []AwarenessEntry{entry(1, 5, `{}`), entry(2, 1, `{}`)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			hub, room, s := echoRoom(t, ana, uuid.New())
			tells(room, s[0], entry(1, 5, `{}`))
			tells(room, s[1], entry(2, 1, `{}`))
			fresh := hub.NewSubscriber(c.user)
			if _, err := hub.Join(context.Background(), room.vaultID, "n", fresh); err != nil {
				t.Fatal(err)
			}
			tells(room, fresh, c.says...)
			got(t, s[1])
			hub.Leave(room, s[0])
			if left := got(t, s[1]); (len(left) == 0) != c.stays {
				t.Errorf("when the old socket closes: %v", left)
			}
		})
	}
}

// A number that JavaScript cannot read, or a state that is no JSON, makes a client
// refuse the whole frame; and a client that is told that it left adds one to the
// clock, which stops it at the largest number. Also from a socket that only reads.
func TestAwareness_WhatNoClientCanReadIsDropped(t *testing.T) {
	const most = 1<<53 - 1 // Number.MAX_SAFE_INTEGER
	for _, readOnly := range []bool{false, true} {
		hub, room, s := echoRoom(t, uuid.New(), uuid.New(), uuid.New())
		eve, ana, bob := s[0], s[1], s[2]
		eve.ReadOnly = readOnly
		tells(room, ana, entry(1, 5, `{}`))
		got(t, bob)
		got(t, eve)
		tells(room, eve, entry(1, 1<<64-2, `{}`), entry(1, 1<<64-1, "null"))
		tells(room, eve, entry(1, most, `{}`))
		tells(room, eve, entry(most+1, 1, `{}`))
		tells(room, eve, entry(1, 6, " null"))
		tells(room, eve, entry(1, 6, `{`))
		tells(room, eve, entry(2, 1, `{`), entry(3, 1, ""), entry(4, 1, `{"n":1}`), entry(5, most, `{}`))
		wantFrames(t, "to bob", bob, one(4, 1, `{"n":1}`))
		wantFrames(t, "to ana", ana, one(4, 1, `{"n":1}`))
		room.awMu.Lock()
		if len(room.aw) != 2 || room.aw[1].clock != 5 || room.aw[1].owner != ana || room.aw[4] == nil {
			t.Errorf("register %v", room.aw)
		}
		room.awMu.Unlock()
		// The largest that is taken still leaves with a number that can be read.
		tells(room, eve, entry(4, most-1, `{}`))
		got(t, bob)
		hub.Leave(room, eve)
		wantFrames(t, "eve leaves", bob, one(4, most, "null"))
	}
}

// A full register shows nobody new and sends nothing on: it could not tell echoes.
// Who is in it goes on, and the memory of who left is bounded.
func TestAwareness_FullRegister(t *testing.T) {
	_, room, s := echoRoom(t, uuid.New(), uuid.New())
	for id := range uint64(maxAwarenessClients) {
		tells(room, s[0], entry(id, 1, `{}`))
		got(t, s[1])
	}
	tells(room, s[0], entry(5000, 1, `{}`))
	wantFrames(t, "one too many", s[1])
	tells(room, s[0], entry(3, 2, `{}`))
	wantFrames(t, "one that is in it", s[1], one(3, 2, `{}`))
	for clock := uint64(3); clock < 6; clock += 2 {
		for id := range uint64(maxAwarenessClients) {
			tells(room, s[0], entry(id, clock, "null"))
			tells(room, s[0], entry(id, clock+1, `{}`))
			got(t, s[1])
		}
	}
	room.awMu.Lock()
	defer room.awMu.Unlock()
	if n := len(room.gone) + len(room.goneOld); n > 2*maxAwarenessGone || len(room.gone) == 0 {
		t.Errorf("%d clients that left are remembered", n)
	}
}

// The JSON frames of the older Apple client have no clock, and are sent on as they
// come.
func TestAwareness_LegacyJSONIsSentOn(t *testing.T) {
	_, room, s := echoRoom(t, uuid.New(), uuid.New())
	for _, sub := range s {
		sub.aw.dialect.Store(dialectLegacyJSON)
	}
	frame := []byte(`{"client_id":"x"}`)
	for range 2 {
		room.handleAwareness(frame, s[0])
		if len(s[1].Out) != 1 {
			t.Fatalf("%d frames", len(s[1].Out))
		}
		if m, err := DecodeMessage(<-s[1].Out); err != nil || string(m.Body) != string(frame) {
			t.Errorf("%+v %v", m, err)
		}
	}
}
