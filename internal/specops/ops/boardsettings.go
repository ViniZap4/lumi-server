package ops

// board.settings.set: one key of the Obsidian Kanban settings block
// (`%% kanban:settings ```{…}``` %%`), SPEC-OPS §7.5. The block is the
// plugin's own JSON, so only allow-listed keys are written, and only the
// edited key's bytes change: other keys, their order, unknown keys and the
// file's JSON style are preserved byte for byte.

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// boardSetting is one allow-listed settings key: its JSON type and the
// value an absent key means (setting the default on an absent key is a
// no-op; on a present key it is written explicitly).
type boardSetting struct {
	typ string // boolean | number | string
	def any
}

// boardSettingKeys is the allow-list (owner decision 2026-12-03). Keys are
// the Obsidian Kanban plugin's own names, so Obsidian honours them too.
var boardSettingKeys = map[string]boardSetting{
	// Show the `- [ ]` box on cards. Absent/false = hidden; done is the
	// `**Complete**` lane.
	"show-checkboxes": {typ: "boolean", def: false},
}

// BoardSettingKeys lists the allow-listed keys (sorted).
func BoardSettingKeys() []string {
	out := make([]string, 0, len(boardSettingKeys))
	for k := range boardSettingKeys {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BoardSettings decodes the board's settings block, or nil when it is
// absent or not a JSON object.
func BoardSettings(b *Board) map[string]any {
	o, c, ok := settingsObject(b)
	if !ok {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(b.Text[o:c]), &v) != nil {
		return nil
	}
	return v
}

// ShowCheckboxes reports whether the board's settings turn the card
// checkbox on (`"show-checkboxes": true`). Hidden by default.
func ShowCheckboxes(b *Board) bool {
	v, _ := BoardSettings(b)["show-checkboxes"].(bool)
	return v
}

// settingsObject is the byte range [o, c) of the JSON object inside the
// settings block: the first `{` through the last `}` of its inner lines.
func settingsObject(b *Board) (o, c int, ok bool) {
	if b.Settings[0] < 0 {
		return 0, 0, false
	}
	t := b.Text
	_, _, innerStart := lineAt(t, b.Settings[0])
	innerEnd := b.Settings[1]
	if innerStart >= innerEnd {
		return 0, 0, false
	}
	// The last line is the closing `%%` (or the last line of the file).
	ls, _, _ := lineAt(t, max(innerStart, innerEnd-1))
	if ls > innerStart {
		innerEnd = ls
	}
	inner := t[innerStart:innerEnd]
	oi, ci := strings.IndexByte(inner, '{'), strings.LastIndexByte(inner, '}')
	if oi < 0 || ci <= oi {
		return 0, 0, false
	}
	return innerStart + oi, innerStart + ci + 1, true
}

// jsonMember is one top-level member of an object, offsets relative to it.
type jsonMember struct {
	keyStart, valStart, valEnd int
	key                        string
}

// objectMembers scans the members of a valid JSON object text.
func objectMembers(s string) ([]jsonMember, bool) {
	i := skipJSONSpace(s, 0)
	if i >= len(s) || s[i] != '{' {
		return nil, false
	}
	i = skipJSONSpace(s, i+1)
	var out []jsonMember
	if i < len(s) && s[i] == '}' {
		return out, true
	}
	for i < len(s) {
		ks := i
		ke, ok := scanJSONString(s, i)
		if !ok {
			return nil, false
		}
		var key string
		if json.Unmarshal([]byte(s[ks:ke]), &key) != nil {
			return nil, false
		}
		i = skipJSONSpace(s, ke)
		if i >= len(s) || s[i] != ':' {
			return nil, false
		}
		vs := skipJSONSpace(s, i+1)
		ve, ok := scanJSONValue(s, vs)
		if !ok {
			return nil, false
		}
		out = append(out, jsonMember{keyStart: ks, valStart: vs, valEnd: ve, key: key})
		i = skipJSONSpace(s, ve)
		if i < len(s) && s[i] == ',' {
			i = skipJSONSpace(s, i+1)
			continue
		}
		if i < len(s) && s[i] == '}' {
			return out, true
		}
		return nil, false
	}
	return nil, false
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i
}

// scanJSONString returns the offset after the string starting at s[i].
func scanJSONString(s string, i int) (int, bool) {
	if i >= len(s) || s[i] != '"' {
		return 0, false
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1, true
		}
	}
	return 0, false
}

// scanJSONValue returns the offset after the value starting at s[i].
func scanJSONValue(s string, i int) (int, bool) {
	if i >= len(s) {
		return 0, false
	}
	switch s[i] {
	case '"':
		return scanJSONString(s, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(s); j++ {
			switch s[j] {
			case '"':
				e, ok := scanJSONString(s, j)
				if !ok {
					return 0, false
				}
				j = e - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return j + 1, true
				}
			}
		}
		return 0, false
	}
	j := i
	for j < len(s) && !strings.ContainsRune(",}] \t\r\n", rune(s[j])) {
		j++
	}
	return j, j > i
}

func jsonLiteral(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimRight(buf.String(), "\n")
}

func planBoardSettingsSet(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Key   string          `json:"key"`
		Value json.RawMessage `json:"value"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	spec, ok := boardSettingKeys[a.Key]
	if !ok {
		return nil, errf(ErrInvalidArgs, "key %q is not an allowed board setting (allowed: %s)", a.Key, strings.Join(BoardSettingKeys(), ", "))
	}
	var v any
	if len(a.Value) == 0 || json.Unmarshal(a.Value, &v) != nil {
		return nil, errf(ErrInvalidArgs, "value is required")
	}
	switch spec.typ {
	case "boolean":
		_, ok = v.(bool)
	case "number":
		_, ok = v.(float64)
	case "string":
		_, ok = v.(string)
	}
	if !ok {
		return nil, errf(ErrInvalidArgs, "%s takes a %s", a.Key, spec.typ)
	}
	b, err := needBoard(text, ctx)
	if err != nil {
		return nil, err
	}
	plan := &Plan{Result: map[string]any{"key": a.Key, "value": v}}
	lit := jsonLiteral(v)
	t := b.Text
	eol := b.EOL

	if b.Settings[0] < 0 {
		if v == spec.def {
			return plan, nil
		}
		format := b.Format
		if format == "" {
			format = "board"
		}
		obj := `{"kanban-plugin":` + jsonLiteral(format) + `,` + jsonLiteral(a.Key) + `:` + lit + `}`
		pre := ""
		switch {
		case t == "" || strings.HasSuffix(t, eol+eol):
		case strings.HasSuffix(t, "\n"):
			pre = eol
		default:
			pre = eol + eol
		}
		post := ""
		if strings.HasSuffix(t, "\n") {
			post = eol
		}
		block := pre + "%% kanban:settings" + eol + "```" + eol + obj + eol + "```" + eol + "%%" + post
		plan.Edits = []Edit{{len(t), len(t), block}}
		return plan, nil
	}

	o, c, ok := settingsObject(b)
	if !ok || !json.Valid([]byte(t[o:c])) {
		return nil, errf(ErrUnparseable, "the kanban:settings block holds no JSON object")
	}
	obj := t[o:c]
	ms, ok := objectMembers(obj)
	if !ok {
		return nil, errf(ErrUnparseable, "the kanban:settings block holds no JSON object")
	}
	// JSON.parse keeps the last duplicate: that is the effective one.
	hit := -1
	for i, m := range ms {
		if m.key == a.Key {
			hit = i
		}
	}
	if hit >= 0 {
		m := ms[hit]
		var cur any
		if json.Unmarshal([]byte(obj[m.valStart:m.valEnd]), &cur) == nil && cur == v {
			return plan, nil
		}
		if e, ok := DiffRange(obj[m.valStart:m.valEnd], lit, o+m.valStart); ok {
			plan.Edits = []Edit{e}
		}
		return plan, nil
	}
	if v == spec.def {
		return plan, nil
	}
	if len(ms) == 0 {
		at := o + 1
		plan.Edits = []Edit{{at, at, jsonLiteral(a.Key) + ":" + lit}}
		return plan, nil
	}
	// Copy the file's style from its last member: the whitespace before
	// its key (after `{` or `,`) and its key/value separator.
	last := ms[len(ms)-1]
	lead := obj[:last.keyStart]
	lead = lead[len(strings.TrimRight(lead, " \t\r\n")):]
	ke, _ := scanJSONString(obj, last.keyStart)
	colon := obj[ke:last.valStart]
	at := o + last.valEnd
	plan.Edits = []Edit{{at, at, "," + lead + jsonLiteral(a.Key) + colon + lit}}
	return plan, nil
}
