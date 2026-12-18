package webhooks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// EnvelopeVersion is the envelope's `version` (§2.3).
const EnvelopeVersion = 1

// Cursor says which ordering field an envelope carries: sub_seq in a
// webhook, the book seq in the pull API (never both, §2.3).
type Cursor struct {
	SubSeq *int64
	Seq    *int64
}

// FileRef is the opaque, stable reference of an attachment (§2.3):
// `fref_` + 26 base32 characters of HMAC-SHA256(server key, vault ‖ path).
// The path never leaves the server.
func FileRef(key []byte, vaultID uuid.UUID, p string) string {
	m := hmac.New(sha256.New, key)
	m.Write(vaultID[:])
	m.Write([]byte(p))
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil))
	return "fref_" + strings.ToLower(enc[:26])
}

// Data is the `data` object of an event in the `ids` scope: ids, key
// names and op names only (W6). It is built from the log row as it is at
// send time (an erasure applied before a retry is already in it).
func Data(ev domain.BookEvent, refKey []byte) map[string]any {
	d := map[string]any{}
	switch ev.Type {
	case domain.EventNoteCreated:
		d["note_id"] = ev.NoteID
		d["kind"] = kindOrNote(ev.Kind)
	case domain.EventNoteUpdated:
		d["note_id"] = ev.NoteID
		d["change_seq"] = ev.ChangeSeq
		d["fields"] = nonNil(ev.Fields)
	case domain.EventNoteMoved:
		d["note_id"] = ev.NoteID
	case domain.EventNoteDeleted:
		d["note_id"] = ev.NoteID
		reason := ev.Reason
		if reason == "" {
			reason = "deleted"
		}
		d["reason"] = reason
	case domain.EventFilePut, domain.EventFileDeleted:
		d["file_ref"] = FileRef(refKey, ev.VaultID, ev.PathAt)
		if ev.Type == domain.EventFilePut && ev.Size != nil {
			d["size"] = *ev.Size
		}
	case domain.EventChangesetApplied, domain.EventChangesetReverted:
		d["changeset_id"] = ev.ChangesetID
		d["ops"] = nonNil(ev.Ops)
		d["origin"] = ev.Origin
		d["note_ids"] = nonNil(ev.NoteIDs)
	case domain.EventActorErased:
		if ev.SubjectID != nil {
			d["actor_id"] = ev.SubjectID.String()
		}
	case domain.EventVaultUpdated, domain.EventIssueChanged:
		if ev.NoteID != "" {
			d["note_id"] = ev.NoteID
		}
		if ev.Kind != "" {
			d["kind"] = ev.Kind
		}
		d["fields"] = nonNil(ev.Fields)
	}
	return d
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

// Envelope renders the canonical JSON of §2.3 (keys sorted, no
// insignificant whitespace, no HTML escaping): the signed body.
func Envelope(ev domain.BookEvent, vaultID uuid.UUID, cur Cursor, refKey []byte) []byte {
	env := map[string]any{
		"id":          ev.ID,
		"type":        ev.Type,
		"version":     EnvelopeVersion,
		"book":        vaultID.String(),
		"occurred_at": ev.CreatedAt.UTC().Format(time.RFC3339),
		"origin":      originOr(ev.Origin),
		"data":        Data(ev, refKey),
	}
	if ev.ActorID != nil {
		env["actor"] = ev.ActorID.String()
	}
	if cur.SubSeq != nil {
		env["sub_seq"] = *cur.SubSeq
	}
	if cur.Seq != nil {
		env["seq"] = *cur.Seq
	}
	return Canonical(env)
}

// PingEnvelope is the body of a webhook.ping (§2.3).
func PingEnvelope(id string, vaultID uuid.UUID, challenge string, at time.Time) []byte {
	return Canonical(map[string]any{
		"id": id, "type": domain.EventWebhookPing, "version": EnvelopeVersion, "book": vaultID.String(),
		"occurred_at": at.UTC().Format(time.RFC3339), "origin": "system",
		"data": map[string]any{"challenge": challenge},
	})
}

func originOr(o string) string {
	if o == "" {
		return "user"
	}
	return o
}

// Canonical is JSON with sorted keys (encoding/json sorts map keys), no
// insignificant whitespace and no HTML escaping.
func Canonical(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
