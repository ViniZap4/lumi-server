package folders

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
)

type failingAccess struct{}

func (failingAccess) Snapshot(context.Context) (*access.Snapshot, error) {
	return nil, errors.New("db down")
}
func (failingAccess) Book(context.Context, uuid.UUID) (*access.Book, error) { return nil, nil }
func (failingAccess) Healthy() bool                                         { return true }

// TestParseACL_InfraFailureIsNotARefusal: a failed access snapshot is an
// internal error (500), never the wire code "internal" under a 422
// (LUMI-346, found by the OpenAPI contract).
func TestParseACL_InfraFailureIsNotARefusal(t *testing.T) {
	h := &Handlers{svc: NewService(nil, failingAccess{})}
	rows := []ACLRow{{SubjectKind: SubjectUser, SubjectID: uuid.NewString(), Level: "write"}}
	_, code, err := h.parseACL(context.Background(), uuid.New(), rows)
	if err == nil {
		t.Fatalf("want an internal error, got code %q", code)
	}
	if code != "" {
		t.Fatalf("an internal failure must not carry a refusal code, got %q", code)
	}
	if _, code, err := h.parseACL(context.Background(), uuid.New(), nil); err != nil || code != "invalid_acl" {
		t.Fatalf("empty acl: code %q err %v", code, err)
	}
}
