// Package openapi reads the server's OpenAPI 3.1 documents
// (docs/openapi/*.yaml) for the drift and schema tests: the documented
// operations, the response schema of a status, and a small JSON Schema
// validator for the keywords those documents use.
//
// The validator covers type, properties, required, items, enum, const,
// $ref (local JSON pointers), allOf, oneOf, anyOf, additionalProperties,
// format (uuid, date-time), minimum, maximum, minLength, maxLength,
// minItems, maxItems and pattern. Any other keyword is reported by
// CheckKeywords so the documents never rely on one that is silently
// ignored.
package openapi

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// Methods are the HTTP methods an OpenAPI path item can hold.
var Methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// Doc is a parsed OpenAPI document.
type Doc struct {
	Root  map[string]any
	paths map[string]map[string]any
}

// Load reads and parses a YAML (or JSON) OpenAPI document.
func Load(path string) (*Doc, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses a YAML (or JSON) OpenAPI document.
func Parse(b []byte) (*Doc, error) {
	var raw any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	root, ok := normalize(raw).(map[string]any)
	if !ok {
		return nil, fmt.Errorf("openapi: the document is not an object")
	}
	if v, _ := root["openapi"].(string); !strings.HasPrefix(v, "3.1") {
		return nil, fmt.Errorf("openapi: want openapi 3.1.x, got %q", v)
	}
	d := &Doc{Root: root, paths: map[string]map[string]any{}}
	ps, _ := root["paths"].(map[string]any)
	for p, item := range ps {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("openapi: path %s is not an object", p)
		}
		d.paths[p] = m
	}
	return d, nil
}

// normalize turns YAML maps with non-string keys (e.g. an unquoted 200)
// into map[string]any.
func normalize(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = normalize(x)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[fmt.Sprint(k)] = normalize(x)
		}
		return out
	case []any:
		for i := range t {
			t[i] = normalize(t[i])
		}
		return t
	}
	return v
}

// Route is one documented or registered operation.
type Route struct {
	Method string // upper case
	Path   string // OpenAPI template, e.g. /admin/v1/users/{id}
}

func (r Route) String() string { return r.Method + " " + r.Path }

// Operations lists every documented operation, sorted.
func (d *Doc) Operations() []Route {
	var out []Route
	for p, item := range d.paths {
		for _, m := range Methods {
			if _, ok := item[m]; ok {
				out = append(out, Route{Method: strings.ToUpper(m), Path: p})
			}
		}
	}
	SortRoutes(out)
	return out
}

// SortRoutes sorts by path, then method.
func SortRoutes(rs []Route) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Path != rs[j].Path {
			return rs[i].Path < rs[j].Path
		}
		return rs[i].Method < rs[j].Method
	})
}

var fiberParam = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

// FromFiber turns a Fiber route path (/users/:id) into an OpenAPI
// template (/users/{id}).
func FromFiber(path string) string { return fiberParam.ReplaceAllString(path, "{$1}") }

// Operation returns the operation object of a documented route.
func (d *Doc) Operation(method, template string) (map[string]any, bool) {
	item, ok := d.paths[template]
	if !ok {
		return nil, false
	}
	op, ok := item[strings.ToLower(method)].(map[string]any)
	return op, ok
}

// Match finds the documented template a concrete request path belongs
// to. Literal segments win over parameters, like the router's static
// routes (GET /groups/tree before /groups/{id}).
func (d *Doc) Match(method, path string) (string, map[string]any, bool) {
	segs := strings.Split(strings.TrimSuffix(path, "/"), "/")
	best, bestScore := "", -1
	for tpl, item := range d.paths {
		if _, ok := item[strings.ToLower(method)]; !ok {
			continue
		}
		ts := strings.Split(tpl, "/")
		if len(ts) != len(segs) {
			continue
		}
		score, ok := 0, true
		for i := range ts {
			switch {
			case ts[i] == segs[i]:
				score++
			case strings.HasPrefix(ts[i], "{") && strings.HasSuffix(ts[i], "}") && segs[i] != "":
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if ok && score > bestScore {
			best, bestScore = tpl, score
		}
	}
	if bestScore < 0 {
		return "", nil, false
	}
	op, ok := d.Operation(method, best)
	return best, op, ok
}

// Response returns the response object of op for a status, resolving a
// $ref. It falls back to the "4XX"/"5XX" ranges, then "default".
func (d *Doc) Response(op map[string]any, status int) (map[string]any, bool) {
	rs, _ := op["responses"].(map[string]any)
	for _, k := range []string{strconv.Itoa(status), strconv.Itoa(status/100) + "XX", "default"} {
		if r, ok := rs[k]; ok {
			res, err := d.deref(r)
			if err != nil {
				return nil, false
			}
			m, ok := res.(map[string]any)
			return m, ok
		}
	}
	return nil, false
}

// Schema returns the schema of a response for a media type (nil when
// the response has no such content).
func Schema(resp map[string]any, mediaType string) any {
	content, _ := resp["content"].(map[string]any)
	mt, _ := content[mediaType].(map[string]any)
	if mt == nil {
		return nil
	}
	return mt["schema"]
}

// HasContent reports whether a response declares a body.
func HasContent(resp map[string]any) bool {
	content, _ := resp["content"].(map[string]any)
	return len(content) > 0
}

// deref resolves a chain of $ref objects.
func (d *Doc) deref(v any) (any, error) {
	for range 16 {
		m, ok := v.(map[string]any)
		if !ok {
			return v, nil
		}
		ref, ok := m["$ref"].(string)
		if !ok {
			return v, nil
		}
		next, err := d.Pointer(ref)
		if err != nil {
			return nil, err
		}
		v = next
	}
	return nil, fmt.Errorf("openapi: $ref chain too deep")
}

// Pointer resolves a local reference like #/components/schemas/User.
func (d *Doc) Pointer(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("openapi: only local refs are supported: %s", ref)
	}
	var cur any = d.Root
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("openapi: unresolved ref %s", ref)
		}
		if cur, ok = m[part]; !ok {
			return nil, fmt.Errorf("openapi: unresolved ref %s", ref)
		}
	}
	return cur, nil
}

// CheckRefs reports every $ref that does not resolve.
func (d *Doc) CheckRefs() []string {
	var bad []string
	walk(d.Root, "#", func(path string, m map[string]any) {
		if ref, ok := m["$ref"].(string); ok {
			if _, err := d.Pointer(ref); err != nil {
				bad = append(bad, path+": "+err.Error())
			}
		}
	})
	sort.Strings(bad)
	return bad
}

var knownKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "items": true, "enum": true, "const": true,
	"$ref": true, "allOf": true, "oneOf": true, "anyOf": true, "additionalProperties": true,
	"format": true, "minimum": true, "maximum": true, "minLength": true, "maxLength": true,
	"minItems": true, "maxItems": true, "pattern": true,
	// Annotations: no effect on validation.
	"description": true, "title": true, "example": true, "examples": true, "default": true,
	"deprecated": true, "readOnly": true, "writeOnly": true,
}

// CheckKeywords reports schema keywords the validator does not know, in
// every schema reachable from components.schemas and from the content of
// requests and responses.
func (d *Doc) CheckKeywords() []string {
	var bad []string
	var visit func(path string, s any)
	visit = func(path string, s any) {
		m, ok := s.(map[string]any)
		if !ok {
			return
		}
		for k, v := range m {
			if !knownKeywords[k] && !strings.HasPrefix(k, "x-") {
				bad = append(bad, path+": "+k)
			}
			switch k {
			case "properties":
				if pm, ok := v.(map[string]any); ok {
					for name, ps := range pm {
						visit(path+"/properties/"+name, ps)
					}
				}
			case "items", "additionalProperties":
				visit(path+"/"+k, v)
			case "allOf", "oneOf", "anyOf":
				if l, ok := v.([]any); ok {
					for i, x := range l {
						visit(fmt.Sprintf("%s/%s/%d", path, k, i), x)
					}
				}
			}
		}
	}
	comps, _ := d.Root["components"].(map[string]any)
	schemas, _ := comps["schemas"].(map[string]any)
	for name, s := range schemas {
		visit("#/components/schemas/"+name, s)
	}
	walk(d.Root, "#", func(path string, m map[string]any) {
		if s, ok := m["schema"]; ok && !strings.Contains(path, "/components/schemas/") {
			visit(path+"/schema", s)
		}
	})
	sort.Strings(bad)
	return bad
}

func walk(v any, path string, fn func(string, map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		fn(path, t)
		for k, x := range t {
			walk(x, path+"/"+k, fn)
		}
	case []any:
		for i, x := range t {
			walk(x, fmt.Sprintf("%s/%d", path, i), fn)
		}
	}
}

// ValidateJSON decodes body and validates it against schema.
func (d *Doc) ValidateJSON(schema any, body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("body is not JSON: %w", err)
	}
	return d.Validate(schema, v)
}

// Validate checks a decoded JSON value (encoding/json types) against a
// schema of the document.
func (d *Doc) Validate(schema any, v any) error {
	return d.validate(schema, v, "$")
}

func (d *Doc) validate(schema any, v any, at string) error {
	switch s := schema.(type) {
	case nil:
		return nil
	case bool:
		if !s {
			return fmt.Errorf("%s: no value is allowed here", at)
		}
		return nil
	case map[string]any:
		return d.validateObj(s, v, at)
	}
	return fmt.Errorf("%s: schema is not an object", at)
}

func (d *Doc) validateObj(s map[string]any, v any, at string) error {
	if ref, ok := s["$ref"].(string); ok {
		target, err := d.Pointer(ref)
		if err != nil {
			return err
		}
		if err := d.validate(target, v, at); err != nil {
			return err
		}
	}
	if t, ok := s["type"]; ok {
		if err := checkType(t, v, at); err != nil {
			return err
		}
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			if equal(x, v) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: %s is not one of %v", at, show(v), e)
		}
	}
	if c, ok := s["const"]; ok && !equal(c, v) {
		return fmt.Errorf("%s: %s is not %v", at, show(v), c)
	}
	for _, sub := range list(s["allOf"]) {
		if err := d.validate(sub, v, at); err != nil {
			return err
		}
	}
	if subs := list(s["anyOf"]); len(subs) > 0 {
		var errs []string
		for _, sub := range subs {
			err := d.validate(sub, v, at)
			if err == nil {
				errs = nil
				break
			}
			errs = append(errs, err.Error())
		}
		if errs != nil {
			return fmt.Errorf("%s: matches no anyOf branch: %s", at, strings.Join(errs, "; "))
		}
	}
	if subs := list(s["oneOf"]); len(subs) > 0 {
		n := 0
		var errs []string
		for _, sub := range subs {
			if err := d.validate(sub, v, at); err == nil {
				n++
			} else {
				errs = append(errs, err.Error())
			}
		}
		if n != 1 {
			return fmt.Errorf("%s: matches %d oneOf branches (want 1): %s", at, n, strings.Join(errs, "; "))
		}
	}
	switch x := v.(type) {
	case map[string]any:
		return d.validateObject(s, x, at)
	case []any:
		if n, ok := num(s["minItems"]); ok && float64(len(x)) < n {
			return fmt.Errorf("%s: fewer than %v items", at, n)
		}
		if n, ok := num(s["maxItems"]); ok && float64(len(x)) > n {
			return fmt.Errorf("%s: more than %v items", at, n)
		}
		if it, ok := s["items"]; ok {
			for i, e := range x {
				if err := d.validate(it, e, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	case string:
		n := float64(utf8.RuneCountInString(x))
		if m, ok := num(s["minLength"]); ok && n < m {
			return fmt.Errorf("%s: shorter than %v", at, m)
		}
		if m, ok := num(s["maxLength"]); ok && n > m {
			return fmt.Errorf("%s: longer than %v", at, m)
		}
		if p, ok := s["pattern"].(string); ok {
			re, err := regexp.Compile(p)
			if err != nil {
				return fmt.Errorf("%s: bad pattern %q: %w", at, p, err)
			}
			if !re.MatchString(x) {
				return fmt.Errorf("%s: %q does not match %s", at, x, p)
			}
		}
		if f, ok := s["format"].(string); ok {
			if err := checkFormat(f, x); err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
		}
	case float64:
		if m, ok := num(s["minimum"]); ok && x < m {
			return fmt.Errorf("%s: %v is below %v", at, x, m)
		}
		if m, ok := num(s["maximum"]); ok && x > m {
			return fmt.Errorf("%s: %v is above %v", at, x, m)
		}
	}
	return nil
}

func (d *Doc) validateObject(s map[string]any, x map[string]any, at string) error {
	for _, r := range list(s["required"]) {
		name, _ := r.(string)
		if _, ok := x[name]; !ok {
			return fmt.Errorf("%s: missing required %q", at, name)
		}
	}
	props, _ := s["properties"].(map[string]any)
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if ps, ok := props[k]; ok {
			if err := d.validate(ps, x[k], at+"."+k); err != nil {
				return err
			}
			continue
		}
		if ap, ok := s["additionalProperties"]; ok {
			if err := d.validate(ap, x[k], at+"."+k); err != nil {
				return fmt.Errorf("%s: property %q not allowed: %w", at, k, err)
			}
		}
	}
	return nil
}

func checkType(t any, v any, at string) error {
	var names []string
	switch tt := t.(type) {
	case string:
		names = []string{tt}
	case []any:
		for _, x := range tt {
			if s, ok := x.(string); ok {
				names = append(names, s)
			}
		}
	}
	for _, n := range names {
		if isType(n, v) {
			return nil
		}
	}
	return fmt.Errorf("%s: %s is not of type %v", at, show(v), names)
}

func isType(name string, v any) bool {
	switch name {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	}
	return false
}

func checkFormat(f, s string) error {
	switch f {
	case "uuid":
		if _, err := uuid.Parse(s); err != nil {
			return fmt.Errorf("%q is not a uuid", s)
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			return fmt.Errorf("%q is not an RFC 3339 date-time", s)
		}
	}
	return nil
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// equal compares a YAML schema value with a JSON value (YAML ints are
// int, JSON numbers float64).
func equal(a, b any) bool {
	if x, ok := num(a); ok {
		y, ok := num(b)
		return ok && x == y
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func show(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	if len(b) > 80 {
		return string(b[:77]) + "..."
	}
	return string(b)
}
