package notes

import (
	"io"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
)

// LUMI-256: a note id with non-ASCII letters reaches handlers decoded.
func TestPathParamDecodesNonASCII(t *testing.T) {
	app := fiber.New()
	app.Get("/n/:id", func(c *fiber.Ctx) error { return c.SendString(PathParam(c, "id")) })
	for in, want := range map[string]string{
		"projetos-vis%C3%A3o-geral": "projetos-visão-geral",
		"plain-id":                  "plain-id",
	} {
		resp, err := app.Test(httptest.NewRequest("GET", "/n/"+in, nil))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		if string(b) != want {
			t.Errorf("%s: got %q want %q", in, b, want)
		}
	}
}
