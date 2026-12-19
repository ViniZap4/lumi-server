package specops

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// specDir finds a lumi-spec checkout: $LUMI_SPEC_DIR, else ../spec next
// to the server (the umbrella layout). "" when there is none (the
// server's own CI checks out the server alone).
func specDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("LUMI_SPEC_DIR"); d != "" {
		return d
	}
	d, err := filepath.Abs(filepath.Join("..", "..", "..", "spec"))
	if err != nil {
		return ""
	}
	if _, err := os.Stat(filepath.Join(d, "ops", "registry.json")); err != nil {
		return ""
	}
	return d
}

// TestVendoredSpecInSync fails when internal/specops drifts from the
// lumi-spec checkout: run scripts/sync-spec.sh.
func TestVendoredSpecInSync(t *testing.T) {
	spec := specDir(t)
	if spec == "" {
		t.Skip("no lumi-spec checkout next to the server (set LUMI_SPEC_DIR to check the vendored copy)")
	}
	pairs := map[string]string{
		"registry.json": filepath.Join(spec, "ops", "registry.json"),
	}
	srcOps, _ := filepath.Glob(filepath.Join(spec, "go", "ops", "*.go"))
	want := map[string]bool{}
	for _, f := range srcOps {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		pairs["ops/"+filepath.Base(f)] = f
		want[filepath.Base(f)] = true
	}
	srcVec, _ := filepath.Glob(filepath.Join(spec, "ops", "vectors", "*.json"))
	for _, f := range srcVec {
		pairs["testdata/vectors/"+filepath.Base(f)] = f
	}
	srcP2, _ := filepath.Glob(filepath.Join(spec, "vectors", "projects2", "*.json"))
	for _, f := range srcP2 {
		pairs["testdata/projects2/"+filepath.Base(f)] = f
	}
	srcKS, _ := filepath.Glob(filepath.Join(spec, "go", "kindstyle", "*.go"))
	wantKS := map[string]bool{}
	for _, f := range srcKS {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		pairs["kindstyle/"+filepath.Base(f)] = f
		wantKS[filepath.Base(f)] = true
	}
	pairs["testdata/kindstyle/tone.cases.json"] = filepath.Join(spec, "vectors", "kindstyle", "tone.cases.json")
	srcEv, _ := filepath.Glob(filepath.Join(spec, "go", "events", "*.go"))
	wantEv := map[string]bool{}
	for _, f := range srcEv {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		pairs["events/"+filepath.Base(f)] = f
		wantEv[filepath.Base(f)] = true
	}
	pairs["testdata/events/signature.json"] = filepath.Join(spec, "vectors", "events", "signature.json")
	srcFF, _ := filepath.Glob(filepath.Join(spec, "go", "fedfiles", "*.go"))
	wantFF := map[string]bool{}
	for _, f := range srcFF {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		pairs["fedfiles/"+filepath.Base(f)] = f
		wantFF[filepath.Base(f)] = true
	}
	srcFFV, _ := filepath.Glob(filepath.Join(spec, "vectors", "fedfiles", "*.json"))
	for _, f := range srcFFV {
		pairs["testdata/fedfiles/"+filepath.Base(f)] = f
	}
	for local, src := range pairs {
		a, err := os.ReadFile(local)
		if err != nil {
			t.Errorf("%s: %v (run scripts/sync-spec.sh)", local, err)
			continue
		}
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(local, "kindstyle/") || strings.HasPrefix(local, "fedfiles/") {
			// the one rewritten import (scripts/sync-spec.sh)
			b = bytes.ReplaceAll(b, []byte(`"github.com/ViniZap4/lumi-spec/go/ops"`), []byte(`"github.com/ViniZap4/lumi-server/internal/specops/ops"`))
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs from %s (run scripts/sync-spec.sh)", local, src)
		}
	}
	haveKS, _ := filepath.Glob(filepath.Join("kindstyle", "*.go"))
	for _, f := range haveKS {
		if !strings.HasSuffix(f, "_test.go") && !wantKS[filepath.Base(f)] {
			t.Errorf("%s no longer exists in lumi-spec (run scripts/sync-spec.sh)", f)
		}
	}
	haveFF, _ := filepath.Glob(filepath.Join("fedfiles", "*.go"))
	for _, f := range haveFF {
		if !strings.HasSuffix(f, "_test.go") && !wantFF[filepath.Base(f)] {
			t.Errorf("%s no longer exists in lumi-spec (run scripts/sync-spec.sh)", f)
		}
	}
	haveEv, _ := filepath.Glob(filepath.Join("events", "*.go"))
	for _, f := range haveEv {
		if !strings.HasSuffix(f, "_test.go") && !wantEv[filepath.Base(f)] {
			t.Errorf("%s no longer exists in lumi-spec (run scripts/sync-spec.sh)", f)
		}
	}
	have, _ := filepath.Glob(filepath.Join("ops", "*.go"))
	for _, f := range have {
		if !want[filepath.Base(f)] {
			t.Errorf("%s no longer exists in lumi-spec (run scripts/sync-spec.sh)", f)
		}
	}
}

func TestRegistryLoads(t *testing.T) {
	r, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if r.Contract != "lumi-ops/1" || len(r.Names()) < 46 {
		t.Fatalf("registry %s with %d ops", r.Contract, len(r.Names()))
	}
	single, multi := ops.Planners()
	for _, n := range append(single, multi...) {
		o, ok := r.Op(n)
		if !ok {
			t.Errorf("planner %s is not in the registry", n)
			continue
		}
		if o.Executor != ExecutorPlanner {
			t.Errorf("%s: executor %s", n, o.Executor)
		}
		// vault-scope planners (agenda.read) are multi-note planners over the book
		if (o.Scope == ScopeMulti || o.Scope == ScopeVault) != ops.IsMulti(n) {
			t.Errorf("%s: scope %s disagrees with the planner table", n, o.Scope)
		}
	}
	for _, n := range r.Names() {
		o, _ := r.Op(n)
		if o.Executor == ExecutorPlanner && !contains(single, n) && !contains(multi, n) {
			t.Errorf("%s has no planner", n)
		}
	}
}

func contains(xs []string, s string) bool {
	i := sort.SearchStrings(xs, s)
	return i < len(xs) && xs[i] == s
}

// Every vector's args validate against the registry (the spec's own
// runner floor), and a few invalid shapes are refused.
func TestRegistryValidatesVectorArgs(t *testing.T) {
	r := MustDefault()
	files, _ := filepath.Glob(filepath.Join("testdata", "vectors", "*.json"))
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "vector.schema.json") {
			continue
		}
		var doc struct {
			Vectors []struct {
				Name string          `json:"name"`
				Op   string          `json:"op"`
				Args json.RawMessage `json:"args"`
				A    *struct {
					Op   string          `json:"op"`
					Args json.RawMessage `json:"args"`
				} `json:"a"`
				Expect struct {
					Error *struct {
						Code string `json:"code"`
					} `json:"error"`
				} `json:"expect"`
			} `json:"vectors"`
		}
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, v := range doc.Vectors {
			name, args := v.Op, v.Args
			if v.A != nil {
				name, args = v.A.Op, v.A.Args
			}
			o, ok := r.Op(name)
			if !ok {
				t.Errorf("%s: op %s not in registry", v.Name, name)
				continue
			}
			if errs := o.ValidateArgs(args); len(errs) > 0 && (v.Expect.Error == nil || (v.Expect.Error.Code != "invalid_args" && v.Expect.Error.Code != "immutable_key")) {
				t.Errorf("%s: args invalid: %v", v.Name, errs)
			}
			n++
		}
	}
	if n < 120 {
		t.Fatalf("only %d vectors", n)
	}
	o, _ := r.Op("card.move")
	for _, bad := range []string{`{}`, `{"card":{"h":"zz"}}`, `{"card":{"id":"abc123"},"bogus":1}`, `[1]`, `{"card":`} {
		if errs := o.ValidateArgs(json.RawMessage(bad)); len(errs) == 0 {
			t.Errorf("card.move accepted %s", bad)
		}
	}
	if errs := o.ValidateArgs(json.RawMessage(`{"card":{"id":"abc123"},"to_lane":"Feito"}`)); len(errs) > 0 {
		t.Errorf("valid card.move refused: %v", errs)
	}
}
