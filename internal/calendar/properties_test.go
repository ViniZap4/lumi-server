package calendar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

func propsPatch(t *testing.T, raw string) SettingsPatch {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	return SettingsPatch{Properties: &m}
}

// properties: validated on write (the whole object refused), read back
// in the shape it was written, {} clears (SPEC-PROPRIEDADES §2.3).
func TestSettings_Properties(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	v, err := f.svc.Settings(ctx, f.bookA)
	if err != nil || v.Properties == nil || len(v.Properties) != 0 {
		t.Fatalf("default properties %+v %v", v.Properties, err)
	}
	in := `{"cliente":"text","fase":{"type":"select","options":["ideia","feito",3]},"revisores":{"type":"person","multi":true},"relacionado":{"type":"note"},"due":"datetime","aprovado":{"type":"checkbox","multi":false}}`
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, propsPatch(t, in)); err != nil {
		t.Fatal(err)
	}
	v, _ = f.svc.Settings(ctx, f.bookA)
	got, _ := json.Marshal(v.Properties)
	want := `{"aprovado":"checkbox","cliente":"text","due":"datetime","fase":{"type":"select","options":["ideia","feito","3"]},"relacionado":"note","revisores":{"type":"person","multi":true}}`
	if string(got) != want {
		t.Fatalf("round trip\n got %s\nwant %s", got, want)
	}
	// the stored form reads back through domain.BookSettings (jsonb)
	b, _ := f.svc.BookSettings(ctx, f.bookA)
	raw, _ := json.Marshal(b)
	var back domain.BookSettings
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Properties) != 6 || back.Properties["fase"].Options[2] != "3" || !back.Properties["revisores"].Multi {
		t.Fatalf("stored %s → %+v %v", raw, back.Properties, err)
	}

	many := map[string]any{}
	for i := 0; i <= maxPropertyKeys; i++ {
		many[fmt.Sprintf("k%d", i)] = "text"
	}
	manyRaw, _ := json.Marshal(many)
	for i, bad := range []string{
		`{"x":"color"}`,                          // unknown type
		`{"x":"status"}`,                         // registry-only type
		`{"x":{"type":"raw"}}`,                   // never editable
		`{"x":{"type":"text","color":"info"}}`,   // unknown field
		`{"x":{"type":"text","options":["a"]}}`,  // options on text
		`{"x":{"type":"tags","multi":true}}`,     // multi on tags
		`{"x":{"type":"note","multi":"yes"}}`,    // multi not a bool
		`{"x":{"type":"select","options":"a"}}`,  // options not a list
		`{"x":{"type":"select","options":[""]}}`, // empty option
		`{"x":{"type":"select","options":["a","a"]}}`,
		`{"x":{"type":"select","options":[{"a":1}]}}`,
		`{"x":{"type":"list","options":["a\nb"]}}`,
		`{"x":3}`,
		`{"lumi-segredo":"text"}`, // lumi's namespace
		`{"lumi_x":"text"}`,
		`{"Lumi.x":"text"}`,
		`{"lumi":"text"}`,    // hidden
		`{"id":"text"}`,      // immutable
		`{"title":"text"}`,   // the header
		`{"revisão":"date"}`, // non-ASCII
		`{"yes":"text"}`,     // YAML keyword
		`{"a b":"text"}`,     // not a plain key
		string(manyRaw),      // > 200 keys
	} {
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, propsPatch(t, bad)); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("bad %d %s accepted: %v", i, bad, err)
		}
	}
	// a refused patch keeps the stored schema
	if v, _ = f.svc.Settings(ctx, f.bookA); len(v.Properties) != 6 {
		t.Fatalf("after refusals %+v", v.Properties)
	}
	// absent keeps, {} clears
	tz := "America/Sao_Paulo"
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Timezone: &tz}); err != nil || len(v.Properties) != 6 {
		t.Fatalf("absent %+v %v", v.Properties, err)
	}
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, propsPatch(t, `{}`)); err != nil || len(v.Properties) != 0 {
		t.Fatalf("cleared %+v %v", v.Properties, err)
	}
	if b, _ := f.svc.BookSettings(ctx, f.bookA); b.Properties != nil {
		t.Fatalf("cleared but stored %+v", b.Properties)
	}
}

// A stored entry that no longer validates is dropped on read, the rest
// stays (the read rule, like explorer.folders).
func TestSettings_PropertiesReadDropsInvalid(t *testing.T) {
	b := domain.BookSettings{Properties: map[string]domain.PropertySpec{
		"cliente": {Type: "text"},
		"cor":     {Type: "color"},
		"lumi-x":  {Type: "text"},
		"fase":    {Type: "text", Options: []string{"a"}},
	}}
	got := propertiesView(b)
	if len(got) != 1 || got["cliente"].Type != "text" {
		t.Fatalf("view %+v", got)
	}
}
