package files

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Handlers mounts the attachment routes (SPEC.md "Files"). They are
// session-only: `lpk_` agent tokens are refused (not on the agent route
// allowlist, and RequireSession as defence in depth).
type Handlers struct {
	svc *Service
}

func NewHandlers(svc *Service) *Handlers { return &Handlers{svc: svc} }

// Register mounts the routes on the authed /api group.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/files", h.list)
	r.Get("/vaults/:vault/files/*", h.get)
	r.Put("/vaults/:vault/files/*", h.put)
	r.Delete("/vaults/:vault/files/*", h.delete)
}

// IsUploadRoute reports whether method+path is the streaming upload
// route, the one route allowed a body above the global request limit
// (see main's body guard).
func IsUploadRoute(method, p string) bool {
	if method != fiber.MethodPut {
		return false
	}
	rest, ok := strings.CutPrefix(p, "/api/vaults/")
	if !ok {
		return false
	}
	i := strings.IndexByte(rest, '/')
	return i > 0 && strings.HasPrefix(rest[i:], "/files/")
}

// Response headers for file bytes served from the API origin: the exact
// allow-listed type, no sniffing, no script or plugin execution even if
// opened as a document, and never cached by shared caches.
const (
	headerCSP          = "default-src 'none'; sandbox"
	headerCacheControl = "private, no-cache"
)

type fileDTO struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	MIME      string `json:"mime"`
	SHA256    string `json:"sha256"`
	UpdatedAt string `json:"updated_at"`
}

func toDTO(i Info) fileDTO {
	return fileDTO{Path: i.Path, Size: i.Size, MIME: i.MIME, SHA256: i.SHA256, UpdatedAt: i.UpdatedAt.UTC().Format(time.RFC3339)}
}

// pathParam decodes the wildcard (one percent-decoding pass) and applies
// the path rules. Writes the 400/415 itself.
func pathParam(c *fiber.Ctx) (string, bool) {
	p, err := url.PathUnescape(c.Params("*"))
	if err == nil {
		err = ValidatePath(p)
	}
	if err != nil {
		_ = c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_path"})
		return "", false
	}
	if !Allowed(p) {
		_ = unsupported(c)
		return "", false
	}
	return p, true
}

func unsupported(c *fiber.Ctx) error {
	return c.Status(http.StatusUnsupportedMediaType).JSON(fiber.Map{"error": "unsupported_type"})
}

func (h *Handlers) tooLarge(c *fiber.Ctx) error {
	c.Set(fiber.HeaderConnection, "close")
	return c.Status(http.StatusRequestEntityTooLarge).JSON(fiber.Map{"error": "file_too_large", "max_bytes": h.svc.maxBytes})
}

// gate checks session-only + the capability; false = response written.
func (h *Handlers) gate(c *fiber.Ctx, cap domain.Capability) (vaultOK bool) {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return false
	}
	if capguard.RequireSession(c) != nil {
		return false
	}
	return capguard.Require(c, h.svc.resolver, vaultID, cap) == nil
}

// hasCap is a silent capability probe (no response written).
func (h *Handlers) hasCap(c *fiber.Ctx, cap domain.Capability) bool {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return false
	}
	uid, ok := capguard.UserIDFrom(c)
	if !ok {
		return false
	}
	role, err := h.svc.resolver.RoleForUser(c.UserContext(), vaultID, uid)
	return err == nil && role.Capabilities.Has(cap)
}

// list — GET /api/vaults/:vault/files?prefix=dir/ → 200 [FileInfo]
func (h *Handlers) list(c *fiber.Ctx) error {
	if !h.gate(c, domain.CapNoteRead) {
		return nil
	}
	vaultID, _ := capguard.WithVaultID(c)
	prefix := c.Query("prefix") // already query-decoded once
	if ValidatePrefix(prefix) != nil {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_prefix"})
	}
	infos, truncated, err := h.svc.List(c.UserContext(), vaultID, prefix)
	if err != nil {
		return mapErr(c, err)
	}
	out := make([]fileDTO, 0, len(infos))
	for _, i := range infos {
		out = append(out, toDTO(i))
	}
	if truncated {
		c.Set("X-Lumi-Truncated", "true")
	}
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(out)
}

// put — PUT /api/vaults/:vault/files/*path (raw body)
//
// note.create for a new path, note.edit to overwrite. If-None-Match: *
// refuses an existing path with 412. 201 created / 200 replaced, body
// FileInfo. 413 over LUMI_MAX_FILE_MB, 415 off the allowlist or when the
// bytes do not match the extension.
func (h *Handlers) put(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	if capguard.RequireSession(c) != nil {
		return nil
	}
	// Non-members learn nothing about paths: membership before any stat.
	if capguard.RequireMembership(c, h.svc.resolver, vaultID) != nil {
		return nil
	}
	// A caller who can write nothing here (a Viewer, a mirror book) is
	// refused before the path or the content type is looked at, so a
	// mirror answers mirror_read_only, never 400/415.
	if !h.hasCap(c, domain.CapNoteCreate) && !h.hasCap(c, domain.CapNoteEdit) {
		// The probes answer false for a failed read too: when this check
		// passes, the upload goes on (each case below checks again).
		if capguard.Require(c, h.svc.resolver, vaultID, domain.CapNoteCreate) != nil {
			return nil
		}
	}
	p, ok := pathParam(c)
	if !ok {
		return nil
	}
	// A path the caller cannot write is refused before any existence
	// check (docs/SPEC-ENTERPRISE.md §8.6).
	if v := folders.ForVault(c.UserContext(), vaultID); v != nil && !v.CanWrite(p) {
		return mapErr(c, folders.ErrFolderDenied)
	}
	ifNoneMatchStar := strings.TrimSpace(c.Get(fiber.HeaderIfNoneMatch)) == "*"
	exists, err := h.svc.Exists(c.UserContext(), vaultID, p)
	if err != nil {
		return mapErr(c, err)
	}
	exclusive := ifNoneMatchStar
	switch {
	case exists && ifNoneMatchStar:
		if capguard.Require(c, h.svc.resolver, vaultID, domain.CapNoteCreate) != nil {
			return nil
		}
		return c.Status(http.StatusPreconditionFailed).JSON(fiber.Map{"error": "exists"})
	case exists:
		if capguard.Require(c, h.svc.resolver, vaultID, domain.CapNoteEdit) != nil {
			return nil
		}
	default:
		if capguard.Require(c, h.svc.resolver, vaultID, domain.CapNoteCreate) != nil {
			return nil
		}
		// Without note.edit a create must never become an overwrite,
		// even if the path appears meanwhile.
		if !h.hasCap(c, domain.CapNoteEdit) {
			exclusive = true
		}
	}
	if cl := c.Request().Header.ContentLength(); cl > 0 && int64(cl) > h.svc.maxBytes {
		return h.tooLarge(c)
	}

	var body io.Reader
	if c.Request().IsBodyStream() {
		body = c.Request().BodyStream()
	} else {
		body = bytes.NewReader(c.Body())
	}
	uid, _ := capguard.UserIDFrom(c)
	info, created, err := h.svc.Put(c.UserContext(), vaultID, PutInput{
		Path: p, Body: body, Exclusive: exclusive,
		Actor: uid, IP: c.IP(), UA: string(c.Request().Header.UserAgent()),
	})
	switch {
	case errors.Is(err, ErrTooLarge):
		return h.tooLarge(c)
	case errors.Is(err, ErrUnsupportedType):
		return unsupported(c)
	case errors.Is(err, ErrExists):
		return c.Status(http.StatusPreconditionFailed).JSON(fiber.Map{"error": "exists"})
	case err != nil:
		return mapErr(c, err)
	}
	c.Set(fiber.HeaderETag, etag(info.SHA256))
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return c.Status(status).JSON(toDTO(info))
}

// delete — DELETE /api/vaults/:vault/files/*path → 204 (note.delete)
func (h *Handlers) delete(c *fiber.Ctx) error {
	if !h.gate(c, domain.CapNoteDelete) {
		return nil
	}
	vaultID, _ := capguard.WithVaultID(c)
	p, ok := pathParam(c)
	if !ok {
		return nil
	}
	uid, _ := capguard.UserIDFrom(c)
	if err := h.svc.Delete(c.UserContext(), vaultID, p, uid, c.IP(), string(c.Request().Header.UserAgent())); err != nil {
		return mapErr(c, err)
	}
	return c.SendStatus(http.StatusNoContent)
}

// get — GET (and HEAD) /api/vaults/:vault/files/*path (note.read)
//
// Strong ETag = "sha256", If-None-Match → 304, single byte Range → 206
// (If-Range honoured; multi-range answers the whole file), unsatisfiable
// → 416.
func (h *Handlers) get(c *fiber.Ctx) error {
	if !h.gate(c, domain.CapNoteRead) {
		return nil
	}
	vaultID, _ := capguard.WithVaultID(c)
	p, ok := pathParam(c)
	if !ok {
		return nil
	}
	f, info, err := h.svc.Open(c.UserContext(), vaultID, p)
	if err != nil {
		return mapErr(c, err)
	}
	tag := etag(info.SHA256)
	c.Set(fiber.HeaderETag, tag)
	c.Set(fiber.HeaderCacheControl, headerCacheControl)
	c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
	c.Set(fiber.HeaderContentSecurityPolicy, headerCSP)
	c.Set(fiber.HeaderContentDisposition, "inline")
	c.Set(fiber.HeaderAcceptRanges, "bytes")
	c.Set(fiber.HeaderLastModified, info.UpdatedAt.UTC().Format(http.TimeFormat))

	if inm := c.Get(fiber.HeaderIfNoneMatch); inm != "" && etagMatches(inm, tag) {
		_ = f.Close()
		return c.SendStatus(http.StatusNotModified)
	}
	c.Set(fiber.HeaderContentType, info.MIME)

	size := info.Size
	rng := c.Get(fiber.HeaderRange)
	if ir := c.Get(fiber.HeaderIfRange); ir != "" && strings.TrimSpace(ir) != tag {
		rng = "" // stale validator: send the whole file
	}
	if rng != "" {
		start, end, ok, satisfiable := parseRange(rng, size)
		if !satisfiable {
			_ = f.Close()
			c.Set(fiber.HeaderContentRange, fmt.Sprintf("bytes */%d", size))
			return c.Status(http.StatusRequestedRangeNotSatisfiable).JSON(fiber.Map{"error": "range_not_satisfiable"})
		}
		if ok {
			n := end - start + 1
			c.Set(fiber.HeaderContentRange, fmt.Sprintf("bytes %d-%d/%d", start, end, size))
			c.Status(http.StatusPartialContent)
			c.Response().SetBodyStream(sectionCloser{io.NewSectionReader(f, start, n), f}, int(n))
			return nil
		}
	}
	c.Status(http.StatusOK)
	c.Response().SetBodyStream(f, int(size))
	return nil
}

type sectionCloser struct {
	*io.SectionReader
	io.Closer
}

func etag(sum string) string { return `"` + sum + `"` }

// etagMatches implements If-None-Match's weak comparison over a list.
func etagMatches(header, tag string) bool {
	for _, part := range strings.Split(header, ",") {
		t := strings.TrimSpace(part)
		if t == "*" {
			return true
		}
		t = strings.TrimPrefix(t, "W/")
		if t == tag {
			return true
		}
	}
	return false
}

// parseRange parses a single "bytes=" range against size. ok=false means
// "ignore the header, send everything" (malformed or multi-range);
// satisfiable=false means 416.
func parseRange(h string, size int64) (start, end int64, ok, satisfiable bool) {
	spec, found := strings.CutPrefix(strings.TrimSpace(h), "bytes=")
	if !found || strings.Contains(spec, ",") {
		return 0, 0, false, true
	}
	a, b, found := strings.Cut(strings.TrimSpace(spec), "-")
	if !found {
		return 0, 0, false, true
	}
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case a == "" && b == "":
		return 0, 0, false, true
	case a == "": // suffix: last b bytes
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n < 0 {
			return 0, 0, false, true
		}
		if n == 0 || size == 0 {
			return 0, 0, false, false
		}
		n = min(n, size)
		return size - n, size - 1, true, true
	default:
		s, err := strconv.ParseInt(a, 10, 64)
		if err != nil || s < 0 {
			return 0, 0, false, true
		}
		if s >= size {
			return 0, 0, false, false
		}
		e := size - 1
		if b != "" {
			v, err := strconv.ParseInt(b, 10, 64)
			if err != nil || v < s {
				return 0, 0, false, true
			}
			e = min(v, size-1)
		}
		return s, e, true, true
	}
}

func mapErr(c *fiber.Ctx, err error) error {
	switch {
	case errors.Is(err, ErrUnsupportedType):
		return unsupported(c)
	case errors.Is(err, domain.ErrNotFound):
		return c.Status(http.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	case errors.Is(err, domain.ErrPathEscape), errors.Is(err, domain.ErrValidation):
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "invalid_path"})
	case errors.Is(err, domain.ErrConflict):
		return c.Status(http.StatusConflict).JSON(fiber.Map{"error": "conflict"})
	case errors.Is(err, folders.ErrFolderDenied):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "folder_denied"})
	case errors.Is(err, domain.ErrForbidden), errors.Is(err, domain.ErrCapabilityMissing):
		return c.Status(http.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	default:
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}
}
