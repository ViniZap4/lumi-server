package sso

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/url"
	"strconv"

	"github.com/gofiber/fiber/v2"
)

// exchange is POST /api/auth/exchange (RFC 8693, §9.12.3). It sends no
// CORS headers (the CORS middleware skips it) and every answer is
// no-store.
func (h *Handlers) exchange(c *fiber.Ctx) error {
	c.Set(fiber.HeaderCacheControl, "no-store")
	c.Set(fiber.HeaderPragma, "no-cache")
	if !h.svc.ExchangeLive(c.UserContext()) {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "not_found"})
	}
	oauth := func(status int, code, reason string) error {
		m := fiber.Map{"error": code}
		if reason != "" {
			m["reason"] = reason
		}
		return c.Status(status).JSON(m)
	}
	form, ok := parseExchangeBody(c)
	if !ok {
		return oauth(fiber.StatusBadRequest, "invalid_request", "")
	}
	form.Origin = c.Get(fiber.HeaderOrigin)
	out, e := h.svc.Exchange(c.UserContext(), ExchangeInput{Form: form, IP: h.clientIP(c)})
	if e != nil {
		if e.RetryAfter > 0 {
			c.Set(fiber.HeaderRetryAfter, strconv.Itoa(e.RetryAfter))
		}
		return oauth(e.Status, e.Code, e.Reason)
	}
	return c.JSON(fiber.Map{
		"access_token":      out.Token,
		"issued_token_type": TokenTypeAccess,
		"token_type":        "Bearer",
		"expires_in":        out.ExpiresIn,
		"user":              fiber.Map{"id": out.UserID, "username": out.Username},
	})
}

// parseExchangeBody reads the form (application/x-www-form-urlencoded)
// or JSON body, at most 32 KiB, every key at most once.
func parseExchangeBody(c *fiber.Ctx) (ExchangeForm, bool) {
	body := c.Body()
	if len(body) == 0 || len(body) > MaxExchangeBody {
		return ExchangeForm{}, false
	}
	vals := map[string]string{}
	mt, _, _ := mime.ParseMediaType(c.Get(fiber.HeaderContentType))
	switch mt {
	case "application/x-www-form-urlencoded":
		q, err := url.ParseQuery(string(body))
		if err != nil {
			return ExchangeForm{}, false
		}
		for k, v := range q {
			if len(v) != 1 {
				return ExchangeForm{}, false
			}
			vals[k] = v[0]
		}
	case "application/json":
		v, ok := decodeFlatJSON(body)
		if !ok {
			return ExchangeForm{}, false
		}
		vals = v
	default:
		return ExchangeForm{}, false
	}
	for k := range vals {
		switch k {
		case "grant_type", "subject_token", "subject_token_type", "client_id", "client_assertion_type", "client_assertion",
			"requested_token_type", "audience", "resource", "actor_token", "actor_token_type", "scope":
		case "client_secret":
			// Never a client secret (§9.12.2): refused, never compared.
			return ExchangeForm{}, false
		}
	}
	return ExchangeForm{
		GrantType: vals["grant_type"], SubjectToken: vals["subject_token"], SubjectTokenType: vals["subject_token_type"],
		ClientID: vals["client_id"], ClientAssertionType: vals["client_assertion_type"], ClientAssertion: vals["client_assertion"],
		RequestedTokenType: vals["requested_token_type"], Audience: vals["audience"], Resource: vals["resource"],
		ActorToken: vals["actor_token"], ActorTokenType: vals["actor_token_type"], Scope: vals["scope"],
	}, true
}

// decodeFlatJSON reads one JSON object of string values. A repeated key
// is refused (parameter smuggling: a plain map would keep the last one),
// as is anything after the object.
func decodeFlatJSON(body []byte) (map[string]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	out := map[string]string{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, ok := kt.(string)
		if !ok {
			return nil, false
		}
		if _, dup := out[k]; dup {
			return nil, false
		}
		vt, err := dec.Token()
		if err != nil {
			return nil, false
		}
		v, ok := vt.(string)
		if !ok {
			return nil, false
		}
		out[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}
