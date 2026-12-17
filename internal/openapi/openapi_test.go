package openapi

import (
	"strings"
	"testing"
)

const sample = `
openapi: 3.1.0
info: {title: t, version: "1"}
paths:
  /a/{id}:
    get:
      responses:
        '200': {$ref: '#/components/responses/Thing'}
        4XX: {description: e, content: {application/json: {schema: {$ref: '#/components/schemas/Error'}}}}
  /a/tree:
    get:
      responses:
        '204': {description: none}
components:
  responses:
    Thing: {description: ok, content: {application/json: {schema: {$ref: '#/components/schemas/Thing'}}}}
  schemas:
    Error:
      type: object
      required: [error]
      properties: {error: {type: string}}
    Thing:
      type: object
      required: [id, n, tags, at, kind]
      additionalProperties: false
      properties:
        id: {type: string, format: uuid}
        n: {type: integer, minimum: 0, maximum: 9}
        tags: {type: array, items: {type: string, minLength: 1}, maxItems: 2}
        at: {type: [string, 'null'], format: date-time}
        kind: {enum: [a, b]}
        sub:
          oneOf:
            - {type: object, required: [x], properties: {x: {const: 1}}}
            - {type: object, required: [y], properties: {y: {type: string, pattern: '^z+$'}}}
`

func TestValidator(t *testing.T) {
	d, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if bad := d.CheckRefs(); len(bad) > 0 {
		t.Fatalf("refs: %v", bad)
	}
	if bad := d.CheckKeywords(); len(bad) > 0 {
		t.Fatalf("keywords: %v", bad)
	}
	tpl, op, ok := d.Match("GET", "/a/tree")
	if !ok || tpl != "/a/tree" {
		t.Fatalf("literal match: %q %v", tpl, ok)
	}
	tpl, op, ok = d.Match("GET", "/a/123")
	if !ok || tpl != "/a/{id}" {
		t.Fatalf("param match: %q %v", tpl, ok)
	}
	if _, _, ok := d.Match("POST", "/a/1"); ok {
		t.Fatal("POST should not match")
	}
	resp, ok := d.Response(op, 200)
	if !ok {
		t.Fatal("no 200")
	}
	s := Schema(resp, "application/json")
	good := `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":3,"tags":["x"],"at":null,"kind":"a","sub":{"y":"zz"}}`
	if err := d.ValidateJSON(s, []byte(good)); err != nil {
		t.Fatalf("good: %v", err)
	}
	if r, ok := d.Response(op, 409); !ok || Schema(r, "application/json") == nil {
		t.Fatal("4XX fallback")
	}
	cases := map[string]string{
		"uuid":     `{"id":"x","n":3,"tags":[],"at":null,"kind":"a"}`,
		"integer":  `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":3.5,"tags":[],"at":null,"kind":"a"}`,
		"maximum":  `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":10,"tags":[],"at":null,"kind":"a"}`,
		"required": `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"kind":"a"}`,
		"extra":    `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"at":null,"kind":"a","zz":1}`,
		"enum":     `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"at":null,"kind":"c"}`,
		"datetime": `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"at":"yesterday","kind":"a"}`,
		"items":    `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":["a","b","c"],"at":null,"kind":"a"}`,
		"minLen":   `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[""],"at":null,"kind":"a"}`,
		"oneOf":    `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"at":null,"kind":"a","sub":{"y":"q"}}`,
		"const":    `{"id":"6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11","n":1,"tags":[],"at":null,"kind":"a","sub":{"x":2}}`,
	}
	for name, body := range cases {
		if err := d.ValidateJSON(s, []byte(body)); err == nil {
			t.Errorf("%s: accepted %s", name, body)
		}
	}
}

func TestCheckKeywordsFlagsUnknown(t *testing.T) {
	d, err := Parse([]byte(strings.Replace(sample, "minimum: 0", "exclusiveMinimum: 0", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if bad := d.CheckKeywords(); len(bad) == 0 {
		t.Fatal("exclusiveMinimum should be reported")
	}
}

func TestFromFiber(t *testing.T) {
	if got := FromFiber("/vaults/:id/grants/:grant"); got != "/vaults/{id}/grants/{grant}" {
		t.Fatal(got)
	}
}
