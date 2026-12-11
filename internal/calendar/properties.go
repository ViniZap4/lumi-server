package calendar

// The book's property schema (docs/SPEC-PROPRIEDADES.md §2.3): the
// `properties:` object of the book settings, `key: <type>` or
// `key: {type, options?, multi?}`. Clients resolve a key's editor from it
// (lumi-spec ops.PropResolve, vendored); the server stores and validates
// it. vault.manage only, like every book setting, never an `lpk_` agent
// (the settings route is outside the agent allowlist). A PATCH replaces
// the whole object ({} clears it; null or absent keeps it). Reads drop
// entries that no longer validate one by one, so a stored schema never
// fails a settings read.

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Bounds of the schema (SPEC-PROPRIEDADES §12: ≤ 200 keys).
const (
	maxPropertyKeys    = 200
	maxPropertyOptions = 200
	maxPropertyOption  = 128 // runes
)

// propertyKey reports whether k may carry a schema entry: a key
// note.meta.set can write (the allow-list or a user property key,
// registry 1.11.0) that is not hidden (identity, op-owned, lumi-*).
func propertyKey(k string) bool {
	if !ops.MetaKeys[k] && !ops.UserPropKey(k) {
		return false
	}
	return ops.PropResolve(k, nil, ops.PropCtx{}).Type != ops.PropHidden
}

// propertyOption is one option read as a string (ops' propScalar rule).
func propertyOption(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		return strconv.FormatBool(x), true
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e15 {
			return strconv.FormatInt(int64(x), 10), true
		}
		return strconv.FormatFloat(x, 'f', -1, 64), true
	}
	return "", false
}

// parsePropertySpec validates one entry; msg is "" when it is valid.
func parsePropertySpec(raw any) (domain.PropertySpec, string) {
	switch x := raw.(type) {
	case string:
		if !ops.PropTypes[x] {
			return domain.PropertySpec{}, fmt.Sprintf("unknown type %q", x)
		}
		return domain.PropertySpec{Type: x}, ""
	case map[string]any:
		for k := range x {
			if k != "type" && k != "options" && k != "multi" {
				return domain.PropertySpec{}, fmt.Sprintf("unknown field %q", k)
			}
		}
		t, _ := x["type"].(string)
		if !ops.PropTypes[t] {
			return domain.PropertySpec{}, fmt.Sprintf("unknown type %q", t)
		}
		out := domain.PropertySpec{Type: t}
		if m, present := x["multi"]; present && m != nil {
			b, ok := m.(bool)
			if !ok {
				return domain.PropertySpec{}, "multi must be a boolean"
			}
			if b && t != ops.PropPerson && t != ops.PropNote {
				return domain.PropertySpec{}, "multi applies to person and note only"
			}
			out.Multi = b
		}
		if o, present := x["options"]; present && o != nil {
			list, ok := o.([]any)
			if !ok {
				return domain.PropertySpec{}, "options must be a list"
			}
			if t != ops.PropSelect && t != ops.PropMultiselect && t != ops.PropList {
				return domain.PropertySpec{}, "options apply to select, multiselect and list only"
			}
			if len(list) > maxPropertyOptions {
				return domain.PropertySpec{}, fmt.Sprintf("at most %d options", maxPropertyOptions)
			}
			seen := map[string]bool{}
			for _, e := range list {
				s, ok := propertyOption(e)
				s = strings.TrimSpace(s)
				if !ok || s == "" || utf8.RuneCountInString(s) > maxPropertyOption || strings.ContainsAny(s, "\n\r") {
					return domain.PropertySpec{}, "an option must be a non-empty single-line scalar"
				}
				if seen[s] {
					return domain.PropertySpec{}, fmt.Sprintf("duplicate option %q", s)
				}
				seen[s] = true
				out.Options = append(out.Options, s)
			}
		}
		return out, ""
	}
	return domain.PropertySpec{}, "an entry is a type name or {type, options?, multi?}"
}

// ValidateProperties checks a whole `properties:` object and returns it
// typed; msg is "" when it is valid.
func ValidateProperties(raw map[string]any) (map[string]domain.PropertySpec, string) {
	if len(raw) > maxPropertyKeys {
		return nil, fmt.Sprintf("at most %d properties", maxPropertyKeys)
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys) // the first error is deterministic
	out := make(map[string]domain.PropertySpec, len(raw))
	for _, k := range keys {
		if !propertyKey(k) {
			return nil, fmt.Sprintf("key %q cannot carry a type", k)
		}
		p, msg := parsePropertySpec(raw[k])
		if msg != "" {
			return nil, fmt.Sprintf("%s: %s", k, msg)
		}
		out[k] = p
	}
	return out, ""
}

// patchProperties validates and applies `properties` (caller holds setMu).
func patchProperties(b *domain.BookSettings, p SettingsPatch) error {
	if p.Properties == nil {
		return nil
	}
	props, msg := ValidateProperties(*p.Properties)
	if msg != "" {
		return fmt.Errorf("%w: properties: %s", domain.ErrValidation, msg)
	}
	if len(props) == 0 {
		props = nil
	}
	b.Properties = props
	return nil
}

// propertiesView is the read side: the stored entries that still
// validate (never null).
func propertiesView(b domain.BookSettings) map[string]domain.PropertySpec {
	out := map[string]domain.PropertySpec{}
	for k, p := range b.Properties {
		if !propertyKey(k) {
			continue
		}
		raw := map[string]any{"type": p.Type}
		if len(p.Options) > 0 {
			opts := make([]any, len(p.Options))
			for i, o := range p.Options {
				opts[i] = o
			}
			raw["options"] = opts
		}
		if p.Multi {
			raw["multi"] = true
		}
		if q, msg := parsePropertySpec(raw); msg == "" {
			out[k] = q
		}
	}
	return out
}
