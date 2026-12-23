package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Held folders (follower, §14.5). A folder that leaves home's document
// is not dropped at once: it stays enforced here, with the allow-list it
// had, until a link has seen home's full listing and hidden the notes
// under it that home no longer lets this server hold (Session.flushHeld).
// In an opening home sends the document before the manifest, so without
// the hold a reconnect after a declassify would hide notes home is about
// to list, and with them edits written here. The hold is stored with the
// replicated document, so a restart keeps enforcing it.

// heldFolderStore persists held folders next to the replicated document
// (*pg.ReplicatedControlStore).
type heldFolderStore interface {
	Held(ctx context.Context, vaultID uuid.UUID) ([]byte, error)
	SetHeld(ctx context.Context, vaultID uuid.UUID, held []byte) error
}

// heldMem is the fallback for stores without the column (tests).
type heldMem struct {
	mu sync.Mutex
	m  map[uuid.UUID][]byte
}

func folderFold(prefix string) (string, bool) {
	p, ok := folders.NormalizePrefix(prefix)
	if !ok {
		return "", false
	}
	return folders.Fold(p), true
}

func (s *Service) loadHeld(ctx context.Context, vaultID uuid.UUID) ([]ControlFolder, error) {
	var raw []byte
	if hs, ok := s.control.Replicated.(heldFolderStore); ok {
		var err error
		if raw, err = hs.Held(ctx, vaultID); err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	} else {
		s.held.mu.Lock()
		raw = s.held.m[vaultID]
		s.held.mu.Unlock()
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var out []ControlFolder
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, usablePrefixes(out)
}

// decodeControlState decodes a document of home. A folder whose prefix cannot
// be used is damage like any other: skipped, it would be open.
func decodeControlState(raw []byte) (ControlState, error) {
	var doc *ControlState
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ControlState{}, err
	}
	if doc == nil {
		return ControlState{}, errors.New("not an object")
	}
	return *doc, usablePrefixes(doc.Folders)
}

func usablePrefixes(list []ControlFolder) error {
	for i, f := range list {
		if _, ok := folderFold(f.Prefix); !ok {
			return fmt.Errorf("the prefix of folder %d is not valid", i+1)
		}
	}
	return nil
}

// lastRules are the folders of home's last document and those still held: what
// a replica whose link ended has to give up.
func (s *Service) lastRules(ctx context.Context, vaultID uuid.UUID, stateJSON []byte) ([]*folders.Rule, error) {
	doc, err := decodeControlState(stateJSON)
	if err != nil {
		return nil, err
	}
	held, err := s.heldRulesOf(ctx, vaultID, &doc)
	if err != nil {
		return nil, err
	}
	return append(compileFolders(vaultID, &doc), held...), nil
}

// foldersOfDamaged reads the restricted folders out of a stored document that
// cannot be decoded as a whole. It answers only when it can name every one of
// them: a folder left out here would open once home's next document is taken.
// An allow-list that cannot be read lets nobody in.
func foldersOfDamaged(raw []byte) ([]ControlFolder, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("federation: damaged control state: %w", err)
	}
	if doc == nil {
		return nil, errors.New("federation: damaged control state: not an object")
	}
	list, ok := doc["folders"]
	if !ok {
		return nil, nil // home leaves the list out when it is empty
	}
	var items []struct {
		Prefix *string         `json:"prefix"`
		ACL    json.RawMessage `json:"acl"`
	}
	if err := json.Unmarshal(list, &items); err != nil {
		return nil, fmt.Errorf("federation: damaged control state: folders: %w", err)
	}
	out := make([]ControlFolder, 0, len(items))
	for i, it := range items {
		if it.Prefix == nil {
			return nil, fmt.Errorf("federation: damaged control state: folder %d has no prefix", i+1)
		}
		if _, ok := folderFold(*it.Prefix); !ok {
			return nil, fmt.Errorf("federation: damaged control state: the prefix of folder %d is not valid", i+1)
		}
		f := ControlFolder{Prefix: *it.Prefix}
		if json.Unmarshal(it.ACL, &f.ACL) != nil {
			f.ACL = nil
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *Service) storeHeld(ctx context.Context, vaultID uuid.UUID, held []ControlFolder) error {
	raw := []byte("[]")
	if len(held) > 0 {
		var err error
		if raw, err = json.Marshal(held); err != nil {
			return err
		}
	}
	if hs, ok := s.control.Replicated.(heldFolderStore); ok {
		return hs.SetHeld(ctx, vaultID, raw)
	}
	s.held.mu.Lock()
	if s.held.m == nil {
		s.held.m = map[uuid.UUID][]byte{}
	}
	s.held.m[vaultID] = raw
	s.held.mu.Unlock()
	return nil
}

// holdVanished records the folders of prev that next drops (and keeps
// those held before, unless next brings them back). It runs before the
// new document is stored: a crash in between leaves a held folder that
// is still in the document, which is ignored.
func (s *Service) holdVanished(ctx context.Context, vaultID uuid.UUID, prev, next *ControlState) error {
	inNext := map[string]bool{}
	for _, f := range next.Folders {
		if k, ok := folderFold(f.Prefix); ok {
			inNext[k] = true
		}
	}
	held, err := s.loadHeld(ctx, vaultID)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var out []ControlFolder
	add := func(f ControlFolder) {
		k, ok := folderFold(f.Prefix)
		if !ok || inNext[k] || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, f)
	}
	for _, f := range held {
		add(f)
	}
	for _, f := range prev.Folders {
		add(f)
	}
	if sameFolders(held, out) {
		return nil
	}
	return s.storeHeld(ctx, vaultID, out)
}

// heldRules compiles the held folders that the document does not carry.
func (s *Service) heldRules(ctx context.Context, vaultID uuid.UUID, doc *ControlState) []*folders.Rule {
	rules, err := s.heldRulesOf(ctx, vaultID, doc)
	if err != nil {
		// Unreadable: hold everything the document no longer names is
		// unknowable; enforce the whole book (fail closed).
		return []*folders.Rule{{VaultID: vaultID, PrefixFold: ""}}
	}
	return rules
}

func (s *Service) heldRulesOf(ctx context.Context, vaultID uuid.UUID, doc *ControlState) ([]*folders.Rule, error) {
	held, err := s.loadHeld(ctx, vaultID)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	inDoc := map[string]bool{}
	if doc != nil {
		for _, f := range doc.Folders {
			if k, ok := folderFold(f.Prefix); ok {
				inDoc[k] = true
			}
		}
	}
	var keep []ControlFolder
	for _, f := range held {
		if k, ok := folderFold(f.Prefix); ok && !inDoc[k] {
			keep = append(keep, f)
		}
	}
	if len(keep) == 0 {
		return nil, nil
	}
	return compileFolders(vaultID, &ControlState{Folders: keep}), nil
}

// HeldFolders (relay dep) returns the folders held for a followed book.
func (s *Service) HeldFolders(ctx context.Context, vaultID uuid.UUID) []*folders.Rule {
	if s.control == nil {
		return nil
	}
	var doc *ControlState
	if _, raw, err := s.control.Replicated.Get(ctx, vaultID); err == nil {
		var d ControlState
		if json.Unmarshal(raw, &d) == nil {
			doc = &d
		}
	}
	return s.heldRules(ctx, vaultID, doc)
}

// ReleaseHeld (relay dep) stops enforcing held folders once the link
// hid what home no longer lists under them.
func (s *Service) ReleaseHeld(ctx context.Context, vaultID uuid.UUID, prefixFolds []string) {
	if s.control == nil || len(prefixFolds) == 0 {
		return
	}
	drop := map[string]bool{}
	for _, k := range prefixFolds {
		drop[k] = true
	}
	held, err := s.loadHeld(ctx, vaultID)
	if err != nil {
		return
	}
	var keep []ControlFolder
	for _, f := range held {
		if k, ok := folderFold(f.Prefix); ok && !drop[k] {
			keep = append(keep, f)
		}
	}
	if len(keep) == len(held) {
		return
	}
	if err := s.storeHeld(ctx, vaultID, keep); err != nil {
		return
	}
	if s.resolverCache != nil {
		s.resolverCache.invalidate(vaultID)
	}
	if s.folderChanged != nil {
		s.folderChanged(vaultID)
	}
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "folders")
	}
}
