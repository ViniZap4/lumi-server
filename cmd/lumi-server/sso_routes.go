package main

// Single sign-on, device flow and password policy wiring
// (docs/SPEC-ENTERPRISE.md §9–§12, wave E2). Everything here stays inert
// until a provider is configured: no provider means no SSO route answers
// anything but 404/empty lists, /api/info is unchanged and password
// login behaves as before (§2).
//
// Env:
//
//	LUMI_SECRET_KEY / LUMI_SECRET_KEY_FILE   base64 of 32 bytes; seals provider secrets (§9.8)
//	LUMI_SECRET_KEY_PREVIOUS                 previous key during rotation
//	LUMI_SSO_ALLOWED_CIDRS                   private IdP ranges allowed for outbound calls (§9.7)
//	LUMI_TRUSTED_PROXIES                     proxies whose X-Forwarded-For names the client IP (§11.2)
//	LUMI_WEB_BASE_URL                        web app origin for the device-flow page (default: first LUMI_ALLOWED_ORIGINS)
//	LUMI_DEVICE_VERIFICATION_URI             device-flow approval page (§11.6): https, origin in LUMI_ALLOWED_ORIGINS, checked at boot
//	LUMI_TOKEN_EXCHANGE                      "on" enables the token exchange for trusted backends (§9.12); off by default

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/deviceflow"
	"github.com/ViniZap4/lumi-server/internal/federation"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// ssoWiring is what buildApp needs back.
type ssoWiring struct {
	svc      *sso.Service
	register func(fiber.Router)
	info     func(ctx context.Context) (string, []sso.PublicProvider)
}

// clientIPFunc is the §11.2 client IP: the socket address, or the first
// untrusted X-Forwarded-For hop when the socket is a trusted proxy. A
// loopback result (the Tailscale userspace sidecar) is unknown: per-IP
// limits then fall back to the global ones.
func clientIPFunc(proxies []netip.Prefix) func(*fiber.Ctx) string {
	return func(c *fiber.Ctx) string {
		remote, err := netip.ParseAddr(c.Context().RemoteIP().String())
		if err != nil {
			return ""
		}
		var xff []string
		c.Request().Header.VisitAll(func(k, v []byte) {
			if strings.EqualFold(string(k), fiber.HeaderXForwardedFor) {
				xff = append(xff, string(v))
			}
		})
		ip := admin.ClientIP(remote, xff, proxies)
		if !ip.IsValid() || ip.IsLoopback() {
			return ""
		}
		return ip.String()
	}
}

func registerSSO(cfg config, zlog zerolog.Logger, pool *pgxpool.Pool, authSvc *auth.Service, auditStore *pg.AuditStore,
	userStore *pg.UserStore, broker *feed.Broker, stepUps *orgs.StepUps, box *secretbox.Box, exl sso.ExchangeListener) (ssoWiring, error) {
	secrets := sso.SecretsFromBox(box)
	cidrs, err := federation.ParseCIDRList(os.Getenv("LUMI_SSO_ALLOWED_CIDRS"))
	if err != nil {
		return ssoWiring{}, fmt.Errorf("LUMI_SSO_ALLOWED_CIDRS: %w", err)
	}
	proxies, err := admin.ParseTrustedProxies(os.Getenv("LUMI_TRUSTED_PROXIES"))
	if err != nil {
		return ssoWiring{}, fmt.Errorf("LUMI_TRUSTED_PROXIES: %w", err)
	}
	store := pg.NewSSOStore(pool)
	svc := sso.NewService(store, authSvc, auditStore, sso.Options{
		PublicBaseURL:  cfg.publicBaseURL,
		AllowedOrigins: cfg.allowedOrigins,
		Net:            sso.NetPolicy{AllowedCIDRs: cidrs},
		Secrets:        secrets,
		Logger:         zlog,
		TosVersion:     cfg.tosVersion,
		PrivacyVersion: cfg.privacyVersion,
		Registration:   auth.RegistrationPolicy(cfg.registration),
	})
	svc.SetSessionListener(broker)
	authSvc.SetPasswordPolicy(svc.PasswordLogin)
	authSvc.SetRegistrationPolicy(svc.Registration)
	if cfg.tokenExchange == "on" {
		svc.EnableExchange(store, exl)
	}

	web := strings.TrimRight(os.Getenv("LUMI_WEB_BASE_URL"), "/")
	if web == "" && len(cfg.allowedOrigins) > 0 && cfg.allowedOrigins[0] != "*" {
		web = strings.TrimRight(cfg.allowedOrigins[0], "/")
	}
	verification := web + "/#/dispositivo"
	if cfg.deviceVerificationURI != "" {
		// Validated at boot (config.validate): env only, never the
		// admin API or org policy (§11.6, T35).
		verification = cfg.deviceVerificationURI
	}
	fresh := func(tok string) bool { return stepUps.Fresh(orgs.SessionKey(tok)) }
	dev := deviceflow.NewService(deviceflow.Config{
		Store: pg.NewDeviceCodeStore(pool), Sessions: authSvc, Users: userStore, Audit: auditStore,
		Logger: zlog, VerificationURI: verification, StepUpFresh: fresh,
	})
	ipFn := clientIPFunc(proxies)
	ssoH := sso.NewHandlers(svc, ipFn, fresh)
	devH := deviceflow.NewHandlers(dev, ipFn)

	// configured is the opt-in of §2: a provider exists and is enabled,
	// or password login is not plainly enabled.
	configured := func(ctx context.Context) bool {
		if p, err := svc.ReadPasswordLogin(ctx); err == nil && p != auth.PasswordEnabled {
			return true
		}
		ps, err := svc.EnabledProviders(ctx)
		return err == nil && len(ps) > 0
	}
	gate := func(c *fiber.Ctx) error {
		if !configured(c.UserContext()) {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
		}
		return c.Next()
	}
	required := auth.Required(authSvc)
	return ssoWiring{
		svc: svc,
		register: func(r fiber.Router) {
			ssoH.Register(r, required)
			r.Use("/api/auth/device", gate)
			devH.Register(r, required)
		},
		info: func(ctx context.Context) (string, []sso.PublicProvider) {
			if !configured(ctx) {
				return "", nil
			}
			ps, _ := svc.EnabledProviders(ctx)
			p, err := svc.ReadPasswordLogin(ctx)
			if err != nil {
				p = auth.PasswordEnabled // what to show, not what is enforced
			}
			return p, ps
		},
	}, nil
}

// infoTimeout bounds the live reads of one GET /api/info.
const infoTimeout = 2 * time.Second

// infoHandlerLive answers GET /api/info: the static fields of info, the
// registration policy in force, read on every request, and the SSO
// fields, present only once single sign-on is configured (extra may be
// nil).
func infoHandlerLive(registration func(context.Context) auth.RegistrationPolicy,
	extra func(context.Context) (string, []sso.PublicProvider), info serverInfo) fiber.Handler {
	return func(c *fiber.Ctx) error {
		// One budget for every live read, so a stalled database cannot
		// hang the route.
		ctx, cancel := context.WithTimeout(c.UserContext(), infoTimeout)
		defer cancel()
		out := info
		out.Registration = string(registration(ctx))
		if extra != nil {
			if pl, ps := extra(ctx); pl != "" {
				out.PasswordLogin = pl
				if ps == nil {
					ps = []sso.PublicProvider{}
				}
				out.Providers = ps
			}
		}
		c.Set(fiber.HeaderCacheControl, "no-cache")
		return c.JSON(out)
	}
}

// exchangeListener closes the live streams of ended exchange sessions:
// the account feed by session key, the note sockets by an immediate
// re-check of the user's sockets (§9.12.9: within 5 s).
type exchangeListener struct {
	broker *feed.Broker
	ws     interface{ RevalidateUser(uuid.UUID) }
}

func (l exchangeListener) SessionKeyEnded(key, reason string) {
	if l.broker != nil {
		l.broker.SessionKeyEnded(key, reason)
	}
}

func (l exchangeListener) RevalidateUser(u uuid.UUID) {
	if l.ws != nil {
		l.ws.RevalidateUser(u)
	}
}
