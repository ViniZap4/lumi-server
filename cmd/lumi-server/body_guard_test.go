package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v2"

	"github.com/ViniZap4/lumi-server/internal/files"
)

// TestRequestBodyGuard: with StreamRequestBody on, only the attachment
// upload may read a body above the 4 MiB API limit; every other route
// keeps the limit, for declared and chunked bodies alike.
func TestRequestBodyGuard(t *testing.T) {
	const limit = 1 << 10
	app := fiber.New(fiber.Config{BodyLimit: limit, StreamRequestBody: true, DisablePreParseMultipartForm: true})
	app.Use(requestBodyGuard(limit, files.IsUploadRoute))
	echoLen := func(c *fiber.Ctx) error {
		if c.Request().IsBodyStream() {
			n, _ := io.Copy(io.Discard, c.Request().BodyStream())
			return c.JSON(fiber.Map{"n": n})
		}
		return c.JSON(fiber.Map{"n": len(c.Body())})
	}
	app.Post("/api/vaults/:vault/notes", echoLen)
	app.Put("/api/vaults/:vault/files/*", echoLen)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln) }()
	defer func() { _ = app.Shutdown() }()
	base := "http://" + ln.Addr().String()

	send := func(method, path string, n int, chunked bool) (int, string) {
		t.Helper()
		var body io.Reader = bytes.NewReader(make([]byte, n))
		if chunked {
			body = io.NopCloser(body) // unknown length → chunked
		}
		req, _ := http.NewRequest(method, base+path, body)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	cases := []struct {
		method, path string
		n            int
		chunked      bool
		code         int
		body         string
	}{
		{"POST", "/api/vaults/v/notes", 100, false, 200, `{"n":100}`},
		{"POST", "/api/vaults/v/notes", 100, true, 200, `{"n":100}`},
		{"POST", "/api/vaults/v/notes", 5000, false, 413, ""},
		{"POST", "/api/vaults/v/notes", 5000, true, 413, ""},
		{"PUT", "/api/vaults/v/files/a.png", 5000, false, 200, `{"n":5000}`},
		{"PUT", "/api/vaults/v/files/a.png", 5000, true, 200, `{"n":5000}`},
	}
	for _, tc := range cases {
		code, body := send(tc.method, tc.path, tc.n, tc.chunked)
		if code != tc.code || (tc.body != "" && body != tc.body) {
			t.Errorf("%s %s n=%d chunked=%v: %d %s", tc.method, tc.path, tc.n, tc.chunked, code, body)
		}
	}
}
