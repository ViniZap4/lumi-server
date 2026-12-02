package specops

// A small JSON Schema (2020-12 subset) validator for op args: exactly the
// keywords lumi-spec's own registry check uses (go/ops/schema_test.go),
// ported here because that one is test-only in lumi-spec and the exported
// go/vectors validator lacks minProperties/maxProperties. Keywords outside
// the subset fail at load, so the registry can never silently rely on
// something the executor ignores.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var knownKeywords = map[string]bool{
	"$schema": true, "$id": true, "$defs": true, "$ref": true, "title": true, "description": true,
	"type": true, "enum": true, "const": true, "properties": true, "required": true, "additionalProperties": true,
	"items": true, "minItems": true, "maxItems": true, "minLength": true, "maxLength": true, "pattern": true,
	"minimum": true, "maximum": true, "oneOf": true, "anyOf": true, "propertyNames": true,
	"minProperties": true, "maxProperties": true,
}

// argSchema is a compiled args schema: the raw schema tree plus its
// compiled patterns.
type argSchema struct {
	root     any
	patterns map[string]*regexp.Regexp
}

// compileArgSchema checks every keyword and compiles every pattern.
func compileArgSchema(data []byte) (*argSchema, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	s := &argSchema{root: root, patterns: map[string]*regexp.Regexp{}}
	var walk func(n any, at string) error
	walk = func(n any, at string) error {
		switch t := n.(type) {
		case bool:
			return nil
		case map[string]any:
			for k, v := range t {
				if !knownKeywords[k] {
					return fmt.Errorf("%s: unsupported keyword %q", at, k)
				}
				switch k {
				case "pattern":
					p, ok := v.(string)
					if !ok {
						return fmt.Errorf("%s: pattern is not a string", at)
					}
					re, err := regexp.Compile(p)
					if err != nil {
						return fmt.Errorf("%s: pattern %q: %v", at, p, err)
					}
					s.patterns[p] = re
				case "$ref":
					ref, _ := v.(string)
					if _, err := s.resolve(ref); err != nil {
						return fmt.Errorf("%s: %v", at, err)
					}
				case "$defs", "properties":
					m, _ := v.(map[string]any)
					for name, sub := range m {
						if err := walk(sub, at+"/"+k+"/"+name); err != nil {
							return err
						}
					}
				case "items", "additionalProperties", "propertyNames":
					if err := walk(v, at+"/"+k); err != nil {
						return err
					}
				case "oneOf", "anyOf":
					l, _ := v.([]any)
					for i, sub := range l {
						if err := walk(sub, fmt.Sprintf("%s/%s/%d", at, k, i)); err != nil {
							return err
						}
					}
				}
			}
			return nil
		default:
			return fmt.Errorf("%s: schema is not an object", at)
		}
	}
	if err := walk(root, "#"); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *argSchema) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("only local refs: %q", ref)
	}
	cur := s.root
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("bad ref %s", ref)
		}
		if cur, ok = m[part]; !ok {
			return nil, fmt.Errorf("missing ref %s", ref)
		}
	}
	return cur, nil
}

// decodeArgs decodes one JSON value, refusing trailing data and
// duplicate object keys (a duplicate would let the validator and the
// planner read different values).
func decodeArgs(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("args are not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("args: %v", err)
	}
	if dec.More() {
		return nil, errors.New("args: trailing data")
	}
	if err := checkDuplicateKeys(data); err != nil {
		return nil, err
	}
	return v, nil
}

// checkDuplicateKeys walks the token stream and fails on an object that
// repeats a key.
func checkDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		obj    bool
		keys   map[string]bool
		expKey bool
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil // decode errors are reported by Decode
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if top != nil && top.obj {
					top.expKey = true
				}
				stack = append(stack, &frame{obj: t == '{', keys: map[string]bool{}, expKey: t == '{'})
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		default:
			if top != nil && top.obj {
				if top.expKey {
					k, _ := t.(string)
					if top.keys[k] {
						return fmt.Errorf("args: duplicate key %q", k)
					}
					top.keys[k] = true
					top.expKey = false
				} else {
					top.expKey = true
				}
			}
		}
	}
}

func jsonType(x any) string {
	switch t := x.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		if t == math.Trunc(t) && !math.IsInf(t, 0) {
			return "integer"
		}
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "?"
}

// validate returns the first violation, nil when x matches.
func (s *argSchema) validate(sch any, x any, at string) error {
	if b, ok := sch.(bool); ok {
		if !b {
			return fmt.Errorf("%s: not allowed", at)
		}
		return nil
	}
	sm, ok := sch.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: schema is not an object", at)
	}
	if ref, ok := sm["$ref"].(string); ok {
		t, err := s.resolve(ref)
		if err != nil {
			return err
		}
		if err := s.validate(t, x, at); err != nil {
			return err
		}
	}
	if ty, ok := sm["type"].(string); ok {
		jt := jsonType(x)
		if !(jt == ty || (ty == "number" && jt == "integer")) {
			return fmt.Errorf("%s: want %s, got %s", at, ty, jt)
		}
	}
	if en, ok := sm["enum"].([]any); ok {
		found := false
		for _, e := range en {
			if reflect.DeepEqual(e, x) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("%s: value not in enum", at)
		}
	}
	if c, ok := sm["const"]; ok && !reflect.DeepEqual(c, x) {
		return fmt.Errorf("%s: want const %v", at, c)
	}
	switch t := x.(type) {
	case string:
		n := utf8.RuneCountInString(t)
		if m, ok := sm["minLength"].(float64); ok && n < int(m) {
			return fmt.Errorf("%s: shorter than %v", at, m)
		}
		if m, ok := sm["maxLength"].(float64); ok && n > int(m) {
			return fmt.Errorf("%s: longer than %v", at, m)
		}
		if p, ok := sm["pattern"].(string); ok {
			if re := s.patterns[p]; re != nil && !re.MatchString(t) {
				return fmt.Errorf("%s: does not match %s", at, p)
			}
		}
	case float64:
		if m, ok := sm["minimum"].(float64); ok && t < m {
			return fmt.Errorf("%s: %v < %v", at, t, m)
		}
		if m, ok := sm["maximum"].(float64); ok && t > m {
			return fmt.Errorf("%s: %v > %v", at, t, m)
		}
	case []any:
		if m, ok := sm["minItems"].(float64); ok && len(t) < int(m) {
			return fmt.Errorf("%s: fewer than %v items", at, m)
		}
		if m, ok := sm["maxItems"].(float64); ok && len(t) > int(m) {
			return fmt.Errorf("%s: more than %v items", at, m)
		}
		if it, ok := sm["items"]; ok {
			for i, e := range t {
				if err := s.validate(it, e, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		}
	case map[string]any:
		if m, ok := sm["minProperties"].(float64); ok && len(t) < int(m) {
			return fmt.Errorf("%s: fewer than %v properties", at, m)
		}
		if m, ok := sm["maxProperties"].(float64); ok && len(t) > int(m) {
			return fmt.Errorf("%s: more than %v properties", at, m)
		}
		if req, ok := sm["required"].([]any); ok {
			for _, r := range req {
				if k, _ := r.(string); k != "" {
					if _, ok := t[k]; !ok {
						return fmt.Errorf("%s: missing %q", at, k)
					}
				}
			}
		}
		props, _ := sm["properties"].(map[string]any)
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if pn, ok := sm["propertyNames"]; ok {
				if err := s.validate(pn, k, at+"{"+k+"}"); err != nil {
					return err
				}
			}
			if ps, ok := props[k]; ok {
				if err := s.validate(ps, t[k], at+"."+k); err != nil {
					return err
				}
				continue
			}
			if ap, ok := sm["additionalProperties"]; ok {
				if err := s.validate(ap, t[k], at+"."+k); err != nil {
					return fmt.Errorf("%s: unexpected property %q", at, k)
				}
			}
		}
	}
	if one, ok := sm["oneOf"].([]any); ok {
		n := 0
		var last error
		for _, o := range one {
			if err := s.validate(o, x, at); err == nil {
				n++
			} else {
				last = err
			}
		}
		if n != 1 {
			if n == 0 && last != nil {
				return fmt.Errorf("%s: matches none of oneOf (%v)", at, last)
			}
			return fmt.Errorf("%s: matches %d of oneOf", at, n)
		}
	}
	if anyOf, ok := sm["anyOf"].([]any); ok {
		okAny := false
		for _, o := range anyOf {
			if s.validate(o, x, at) == nil {
				okAny = true
				break
			}
		}
		if !okAny {
			return fmt.Errorf("%s: matches none of anyOf", at)
		}
	}
	return nil
}
