package federation

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// RelayHandlers is the home-side HTTP surface of the F2 relay: the
// sync-challenge endpoint and the authenticated WS upgrade.
type RelayHandlers struct {
	svc    *Service
	links  *Links
	nonces *nonceStore
	log    zerolog.Logger
}

func NewRelayHandlers(svc *Service, links *Links, log zerolog.Logger) *RelayHandlers {
	return &RelayHandlers{svc: svc, links: links, nonces: newNonceStore(), log: log}
}

// Register attaches the public relay routes. Both are unauthenticated in
// the session sense: authorisation is the active federation row plus the
// Ed25519 signature over the single-use nonce. Like the other public
// routes it must be registered before the authenticated /api group.
func (h *RelayHandlers) Register(app fiber.Router) {
	app.Post("/api/federation/sync-challenge", h.challenge)

	const path = "/api/federation/vaults/:vault/sync"
	cfg := websocket.Config{
		HandshakeTimeout: 10 * time.Second,
		// Compression off for the same reason as wsync: no
		// perMessageDeflate bomb surface; lib0 frames are dense already.
		EnableCompression: false,
	}
	app.Use(path, h.upgradeGuard)
	app.Get(path, websocket.New(h.handleConn, cfg))
}

type challengeReq struct {
	VaultID string `json:"vault_id"`
	PeerURL string `json:"peer_url"`
	TS      int64  `json:"ts,omitempty"`
	Sig     string `json:"sig,omitempty"`
}

// challenge mints a single-use nonce bound to (vault, peer). Only issued
// when an active home-role federation row exists for the pair, so it also
// cheaply answers "is this link live" without leaking anything else.
func (h *RelayHandlers) challenge(c *fiber.Ctx) error {
	var req challengeReq
	if err := c.BodyParser(&req); err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_body"})
	}
	vaultID, err := uuid.Parse(req.VaultID)
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_vault_id"})
	}
	peerURL := normalizeServerURL(req.PeerURL)
	fed, err := h.svc.federations.GetActiveByVaultAndPeer(c.UserContext(), vaultID, peerURL)
	if err == nil && fed.Role == "home" && (fed.PausedAt != nil || h.svc.trustRefused(c.UserContext(), vaultID, peerURL)) {
		// Paused by an operator: same answer as an unknown link, the
		// follower keeps backing off.
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if err != nil || fed.Role != "home" {
		// A follower proving it holds the enrolled key learns that the
		// link was revoked (signed notice) so it can sever its side.
		if n, ok := h.svc.revokedNoticeFor(c.UserContext(), vaultID, peerURL, req.TS, req.Sig); ok {
			return c.Status(http.StatusGone).JSON(n)
		}
		// Uniform 403: no oracle distinguishing "unknown vault" from
		// "not federated with you".
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	return c.JSON(fiber.Map{"nonce": h.nonces.mint(vaultID, peerURL)})
}

const (
	relayVaultKey   = "federation.vault"
	relayPeerKey    = "federation.peer"
	relayProtoKey   = "federation.proto"
	relayModeKey    = "federation.mode"
	relayResumeKey  = "federation.resume"
	relayPublishKey = "federation.publish"
	relayFedKey     = "federation.id"
	relayFilesKey   = "federation.files"
	relayAdmitKey   = "federation.admit"
)

// homeLink is the link row the peer may open now: active, not paused, its
// trust live, and the proof signed with the key enrolled at this moment.
func (h *RelayHandlers) homeLink(ctx context.Context, vaultID uuid.UUID, peerURL string, proof, sig []byte) (domain.Federation, bool) {
	fed, err := h.svc.federations.GetActiveByVaultAndPeer(ctx, vaultID, peerURL)
	if err != nil || fed.Role != "home" || fed.PausedAt != nil || h.svc.trustRefused(ctx, vaultID, peerURL) {
		return domain.Federation{}, false
	}
	return fed, h.svc.verifyPeer(ctx, peerURL, fed.PeerPubKey, proof, sig)
}

// upgradeGuard authenticates the WS upgrade: single-use nonce bound to
// (vault, peer) plus an Ed25519 signature by the enrolled peer key over
// SyncAuthMessage(nonce, vault, peer).
func (h *RelayHandlers) upgradeGuard(c *fiber.Ctx) error {
	if !websocket.IsWebSocketUpgrade(c) {
		return fiber.ErrUpgradeRequired
	}
	vaultID, err := uuid.Parse(c.Params("vault"))
	if err != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_vault_id"})
	}
	peerURL := normalizeServerURL(c.Query("peer_url"))
	nonce := strings.TrimSpace(c.Query("nonce"))
	sigHex := strings.TrimSpace(c.Query("sig"))
	if peerURL == "" || nonce == "" || sigHex == "" {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if !h.nonces.consume(nonce, vaultID, peerURL) {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	proof := SyncAuthMessage(nonce, vaultID.String(), peerURL)
	fed, ok := h.homeLink(c.UserContext(), vaultID, peerURL, proof, sig)
	if !ok {
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	c.Locals(relayAdmitKey, func(ctx context.Context) bool {
		now, ok := h.homeLink(ctx, vaultID, peerURL, proof, sig)
		return ok && sameLink(&fed, &now)
	})
	c.Locals(relayVaultKey, vaultID)
	c.Locals(relayPeerKey, peerURL)
	// The link mode comes from home's own row, never from the follower.
	mode := fed.Mode
	if mode == "" {
		mode = ModeReplica
	}
	c.Locals(relayModeKey, mode)
	// The follower's relay protocol (absent from v1 followers). Not
	// signed: lying about it only changes which frames the follower gets.
	proto := c.QueryInt("proto", 1)
	if proto < 1 || proto > 1<<15 {
		proto = 1
	}
	c.Locals(relayProtoKey, proto)
	// A mirror that opens with frameResumeFrom says so; the opening then
	// waits for it (§A7.2). Unsigned: lying only delays its own opening.
	c.Locals(relayResumeKey, mode == ModeMirror && c.Query("resume") == "1")
	publish := UnmarshalPublish(fed.Publish)
	if len(fed.Publish) > 0 && (publish == nil || mode != ModeMirror) {
		// A publish link whose policy cannot be read would otherwise run
		// as a full mirror: fail closed.
		h.log.Error().Str("peer", peerURL).Str("vault", vaultID.String()).Msg("federation: unreadable publish policy, refusing link")
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	c.Locals(relayPublishKey, publish)
	// Attachments (§14.8): the link row and its switch, from home's row.
	c.Locals(relayFedKey, fed.ID)
	c.Locals(relayFilesKey, fed.Files)
	return c.Next()
}

func (h *RelayHandlers) handleConn(conn *websocket.Conn) {
	vaultID, _ := conn.Locals(relayVaultKey).(uuid.UUID)
	peerURL, _ := conn.Locals(relayPeerKey).(string)
	if vaultID == uuid.Nil || peerURL == "" {
		_ = conn.Close()
		return
	}
	conn.SetReadLimit(maxRelayMessageBytes)
	h.log.Info().Str("peer", peerURL).Str("vault", vaultID.String()).Msg("federation: follower connected")
	proto, _ := conn.Locals(relayProtoKey).(int)
	mode, _ := conn.Locals(relayModeKey).(string)
	resume, _ := conn.Locals(relayResumeKey).(bool)
	publish, _ := conn.Locals(relayPublishKey).(*PublishPolicy)
	fedID, _ := conn.Locals(relayFedKey).(uuid.UUID)
	filesOn, _ := conn.Locals(relayFilesKey).(bool)
	sess := h.links.NewSessionWith(nil, conn, vaultID, peerURL, "home", SessionOptions{
		PeerProto: proto, Mode: mode, ExpectResume: resume, Publish: publish,
		FederationID: fedID, FilesOff: !filesOn,
		Admit: func() bool {
			admit, ok := conn.Locals(relayAdmitKey).(func(context.Context) bool)
			ctx, cancel := context.WithTimeout(h.links.rootCtx, admitTimeout)
			defer cancel()
			return ok && admit(ctx)
		},
	})
	if err := sess.Run(); err != nil {
		h.log.Warn().Err(err).Str("peer", peerURL).Msg("federation: relay session ended")
	}
}
