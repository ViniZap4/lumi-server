package main

import (
	"context"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/files"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// folderWiring is the restricted-folder layer (docs/SPEC-ENTERPRISE.md
// §8): the visibility filter every surface reads, wired into capguard,
// the notes service and the WS handler, plus the rule routes.
type folderWiring struct {
	svc      *folders.Service
	store    *pg.FolderStore
	handlers *folders.Handlers
	notes    *notes.Service
	resolver capguard.Resolver
}

// noteFilter keeps the note ids userID can see now (AI confirmation
// summaries and ai.confirm events, §8.5). Books without rules keep every
// id; an entry that is not a note id is read as a path.
func (w *folderWiring) noteFilter(ctx context.Context, userID, vaultID uuid.UUID, ids []string) []string {
	rules, err := w.svc.Rules(ctx, vaultID)
	if err != nil {
		return nil
	}
	if len(rules) == 0 {
		return ids
	}
	role, err := w.resolver.RoleForUser(ctx, vaultID, userID)
	if err != nil {
		return nil
	}
	v, err := w.svc.View(ctx, vaultID, userID, role.Capabilities)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		n, err := w.notes.GetRaw(ctx, vaultID, id)
		if err != nil {
			n.Path = id // an op may name a note by path
		}
		if v.Visible(n.Path) {
			out = append(out, id)
		}
	}
	return out
}

// wireFolders builds the filter and installs it. Call once, before
// serving.
func wireFolders(svc *folders.Service, store *pg.FolderStore, accessResolver *access.Resolver, resolver capguard.Resolver,
	notesSvc *notes.Service, wsHandler *wsync.Handler, broker *feed.Broker, zlog zerolog.Logger, filesSvc *files.Service,
	fed *federation.Service,
) *folderWiring {
	accessResolver.OnInvalidate(svc.Invalidate)

	// Every request that passes a vault capability check carries the
	// caller's view (§8.4).
	capguard.ViewHook = func(ctx context.Context, vaultID, userID uuid.UUID, caps domain.CapabilitySet) (context.Context, error) {
		v, err := svc.View(ctx, vaultID, userID, caps)
		if err != nil {
			return ctx, err
		}
		return folders.WithView(ctx, v), nil
	}
	capguard.ViewVault = func(ctx context.Context) uuid.UUID {
		if v := folders.FromContext(ctx); v != nil {
			return v.Vault()
		}
		return uuid.Nil
	}

	notesSvc.SetFolders(notes.FolderDeps{
		Rules: svc.Rules,
		View:  svc.View,
		// The rules move with the notes: whoever is told of a moved note
		// (peers, public mirrors, feeds) judges it by the new ones.
		Move: func(ctx context.Context, vaultID, actor uuid.UUID, rules []folders.RuleMove, moves []folders.NoteMove, entry *domain.AuditEntry) (int64, error) {
			defer svc.Changing(vaultID)()
			return store.MoveFolder(ctx, vaultID, actor, rules, moves, entry)
		},
		CanSee: func(ctx context.Context, vaultID, userID uuid.UUID, path string) bool {
			role, err := resolver.RoleForUser(ctx, vaultID, userID)
			if err != nil {
				return false
			}
			v, err := svc.View(ctx, vaultID, userID, role.Capabilities)
			return err == nil && v.Visible(path)
		},
		HasFiles: func(ctx context.Context, vaultID uuid.UUID, prefix string) (bool, error) {
			list, truncated, err := filesSvc.List(folders.WithView(ctx, nil), vaultID, prefix)
			return len(list) > 0 || truncated, err
		},
	})

	// WS joins and revalidation: a hidden note is missing at join and
	// closes 4410 on a live socket; edit sockets need folder write.
	wsHandler.SetFolderCheck(func(ctx context.Context, vaultID, userID uuid.UUID, caps domain.CapabilitySet, noteID string) (bool, bool, error) {
		rules, err := svc.Rules(ctx, vaultID)
		if err != nil {
			return false, false, err
		}
		if len(rules) == 0 {
			return true, true, nil // fast path: the existence check follows
		}
		n, err := notesSvc.GetRaw(ctx, vaultID, noteID)
		if err != nil {
			return false, false, err
		}
		v, err := svc.View(ctx, vaultID, userID, caps)
		if err != nil {
			return false, false, err
		}
		return v.Visible(n.Path), v.CanWrite(n.Path), nil
	})

	var notify folders.Notifier = broker
	if fed != nil {
		// A rule change re-signs the book's federation control state:
		// links gain or lose notes and folders (§14.5).
		notify = folderFedNotifier{broker: broker, fed: fed}
	}
	h := folders.NewHandlers(svc, store, resolver, notesSvc, notify)
	if fed != nil && fed.TrustEnabled() {
		h.RemoteCheck = fed.CheckRemoteSubject
		h.RemoteManager = fed.RemoteManagerLive
	}
	if fed != nil {
		h.MirrorCheck = fed.IsMirrorVault
	}
	h.Log = func(where string, err error) { zlog.Error().Err(err).Str("op", where).Msg("folders: rule route") }
	return &folderWiring{svc: svc, store: store, handlers: h, notes: notesSvc, resolver: resolver}
}

// auditHandlers is the book audit with the folder filter's note id
// resolver (rows naming a hidden note by id are omitted, §8.5).
func (w *folderWiring) auditHandlers(store audit.Lister, resolver capguard.Resolver) *audit.Handlers {
	h := audit.NewHandlers(store, resolver)
	h.SetNotePaths(w.store.NotePaths)
	return h
}

// managerNotice is the admin managers route's notice (§8.2): the rule's
// allow-list and the book Admins get a vault.access notice with reason
// folder_manager_added.
func managerNotice(broker *feed.Broker, bookAdmins func(ctx context.Context, vaultID, actor uuid.UUID, reason string)) folders.ManagerNotifier {
	return func(ctx context.Context, vaultID uuid.UUID, allowList []uuid.UUID, actor uuid.UUID) {
		if len(allowList) > 0 {
			broker.Notice(vaultID, allowList, "folder_manager_added", actor)
		}
		bookAdmins(ctx, vaultID, actor, "folder_manager_added")
	}
}

// folderFedNotifier tells the feed and the federation control plane about
// a book's folder rule change.
type folderFedNotifier struct {
	broker *feed.Broker
	fed    *federation.Service
}

func (n folderFedNotifier) VaultUpdated(vaultID uuid.UUID, fields ...string) {
	n.broker.VaultUpdated(vaultID, fields...)
	n.fed.ControlChanged(vaultID)
}
