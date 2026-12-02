package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAgentHardFloor(t *testing.T) {
	floor := []Capability{CapMembersInvite, CapMembersManage, CapRolesManage, CapVaultManage, CapVaultExport,
		CapVaultFederate, CapAuditRead, "vault.delete", "admin", "invites.create", CapAll, CapNoteAll, CapVaultAll, ""}
	for _, c := range floor {
		if !InAgentHardFloor(c) {
			t.Errorf("%q must be in the hard floor", c)
		}
		// Even a role holding everything and a ceiling listing the cap
		// cannot grant it.
		ceil := AICeiling{Caps: CapabilitySet{c}, Destructive: true}
		if AgentAllows(CapabilitySet{CapAll}, ceil, c) {
			t.Errorf("%q allowed through the intersection", c)
		}
	}
	for _, c := range []Capability{CapNoteRead, CapNoteCreate, CapNoteEdit, CapNoteDelete, CapNoteMove} {
		if InAgentHardFloor(c) {
			t.Errorf("%q must not be in the floor", c)
		}
	}
}

func TestAgentCeilingIntersection(t *testing.T) {
	all := []Capability{CapNoteRead, CapNoteCreate, CapNoteEdit, CapNoteDelete, CapNoteMove}
	cases := []struct {
		scope  []string
		policy string
		role   CapabilitySet
		want   map[Capability]bool
		destr  bool
	}{
		{[]string{"read"}, AIPolicyAllowed, CapabilitySet{CapAll}, map[Capability]bool{CapNoteRead: true}, false},
		{[]string{"read", "write"}, AIPolicyAllowed, CapabilitySet{CapAll}, map[Capability]bool{CapNoteRead: true, CapNoteCreate: true, CapNoteEdit: true}, false},
		{[]string{"read", "write", "destructive"}, AIPolicyAllowed, CapabilitySet{CapAll}, map[Capability]bool{CapNoteRead: true, CapNoteCreate: true, CapNoteEdit: true, CapNoteDelete: true, CapNoteMove: true}, true},
		// The policy ceiling cuts the scope.
		{[]string{"read", "write", "destructive"}, AIPolicyRead, CapabilitySet{CapAll}, map[Capability]bool{CapNoteRead: true}, false},
		{[]string{"read", "write", "destructive"}, AIPolicyOff, CapabilitySet{CapAll}, map[Capability]bool{}, false},
		// The role cuts both.
		{[]string{"read", "write", "destructive"}, AIPolicyAllowed, SeedRoles()["Viewer"], map[Capability]bool{CapNoteRead: true}, true},
		{[]string{"read", "write"}, AIPolicyAllowed, CapabilitySet{CapNoteRead, CapNoteEdit}, map[Capability]bool{CapNoteRead: true, CapNoteEdit: true}, false},
	}
	for i, tc := range cases {
		ceil := AgentCeiling(tc.scope, tc.policy)
		if ceil.Destructive != tc.destr {
			t.Errorf("case %d: destructive = %v", i, ceil.Destructive)
		}
		for _, c := range all {
			if got := AgentAllows(tc.role, ceil, c); got != tc.want[c] {
				t.Errorf("case %d: %s = %v, want %v", i, c, got, tc.want[c])
			}
		}
	}
}

func TestNormaliseAIScope(t *testing.T) {
	got, err := NormaliseAIScope([]string{"destructive"})
	if err != nil || len(got) != 3 || got[0] != "read" || got[2] != "destructive" {
		t.Fatalf("destructive closes over write and read: %v %v", got, err)
	}
	got, _ = NormaliseAIScope([]string{"write", "write"})
	if len(got) != 2 {
		t.Fatalf("write → read+write: %v", got)
	}
	for _, bad := range [][]string{nil, {}, {"admin"}, {"read", "members"}} {
		if _, err := NormaliseAIScope(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func TestEffectiveAIPolicy(t *testing.T) {
	if EffectiveAIPolicy("", false) != AIPolicyAllowed {
		t.Error("personal default must be allowed")
	}
	if EffectiveAIPolicy("", true) != AIPolicyOff {
		t.Error("shared default must be off")
	}
	if EffectiveAIPolicy(AIPolicyRead, true) != AIPolicyRead || EffectiveAIPolicy(AIPolicyOff, false) != AIPolicyOff {
		t.Error("an explicit policy wins")
	}
	if EffectiveAIPolicy("bogus", true) != AIPolicyOff {
		t.Error("unknown stored value falls back to the default")
	}
}

func TestDecideAIConsent(t *testing.T) {
	now := time.Now()
	v, other := uuid.New(), uuid.New()
	soon, past := now.Add(time.Minute), now.Add(-time.Minute)
	row := func(p string, vault *uuid.UUID, scope string, exp *time.Time) AIConsent {
		return AIConsent{Provider: p, VaultID: vault, Scope: scope, ExpiresAt: exp}
	}
	cases := []struct {
		name string
		rows []AIConsent
		want string
	}{
		{"none", nil, ConsentRequired},
		{"all always", []AIConsent{row("anthropic", nil, "always", nil)}, ConsentAllowed},
		{"other provider", []AIConsent{row("ollama", nil, "always", nil)}, ConsentRequired},
		{"other book", []AIConsent{row("anthropic", &other, "always", nil)}, ConsentRequired},
		{"book never beats all always", []AIConsent{row("anthropic", nil, "always", nil), row("anthropic", &v, "never", nil)}, ConsentDenied},
		{"book always beats all never", []AIConsent{row("anthropic", nil, "never", nil), row("anthropic", &v, "always", nil)}, ConsentAllowed},
		{"once valid", []AIConsent{row("anthropic", &v, "once", &soon)}, ConsentAllowed},
		{"once expired", []AIConsent{row("anthropic", &v, "once", &past)}, ConsentRequired},
		{"once expired falls to all", []AIConsent{row("anthropic", &v, "once", &past), row("anthropic", nil, "always", nil)}, ConsentAllowed},
		{"all never", []AIConsent{row("anthropic", nil, "never", nil)}, ConsentDenied},
	}
	for _, tc := range cases {
		if got := DecideAIConsent(tc.rows, "anthropic", v, now); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestAIConfirmationStatusAt(t *testing.T) {
	now := time.Now()
	c := AIConfirmation{Status: ConfirmPending, ExpiresAt: now.Add(time.Minute)}
	if c.StatusAt(now) != ConfirmPending || c.StatusAt(now.Add(2*time.Minute)) != ConfirmExpired {
		t.Fatal("pending / expired")
	}
	c.Status = ConfirmApproved
	c.UsedAt = &now
	if c.StatusAt(now) != ConfirmUsed {
		t.Fatal("used")
	}
	c = AIConfirmation{Status: ConfirmDenied, ExpiresAt: now.Add(-time.Minute)}
	if c.StatusAt(now) != ConfirmDenied {
		t.Fatal("denied stays denied")
	}
}

func TestValidRunIDAndOrigin(t *testing.T) {
	for _, ok := range []string{"01JF8Z5V9Q3W8T6Y2N4M7K1H0C", "run-1", "a_b"} {
		if !ValidRunID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	long := make([]byte, 65)
	for i := range long {
		long[i] = 'a'
	}
	for _, bad := range []string{"", "a b", "a/b", "ação", string(long)} {
		if ValidRunID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, rt := range []string{AgentRuntimeMCP, AgentRuntimeMac, AgentRuntimeTUI, AgentRuntimeServer} {
		if (AgentToken{Runtime: rt}).Origin() != "ai:"+rt {
			t.Errorf("origin of %s", rt)
		}
	}
}
