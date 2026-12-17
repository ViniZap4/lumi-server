package admin

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ViniZap4/lumi-server/internal/openapi"
)

// Every response the handler tests of this package receive through
// harness.do is a sample: after the tests run, TestMain checks each one
// against docs/openapi/admin-v1.yaml. A status the operation does not
// document, or a body that does not match the documented schema, fails
// the package (LUMI-346).

type sample struct {
	method, path, contentType string
	status                    int
	body                      []byte
}

var samples struct {
	sync.Mutex
	list []sample
}

func recordSample(method, path string, status int, contentType string, body []byte) {
	samples.Lock()
	defer samples.Unlock()
	samples.list = append(samples.list, sample{method: method, path: path, status: status,
		contentType: contentType, body: append([]byte(nil), body...)})
}

func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		if fails := checkSamples(); len(fails) > 0 {
			fmt.Fprintf(os.Stderr, "--- FAIL: OpenAPI samples (docs/openapi/admin-v1.yaml)\n    %s\n", strings.Join(fails, "\n    "))
			code = 1
		}
	}
	os.Exit(code)
}

// checkSamples validates the recorded responses; it returns one line per
// mismatch.
func checkSamples() []string {
	d, err := openapi.Load(specPath(&testing.T{}))
	if err != nil {
		return []string{err.Error()}
	}
	samples.Lock()
	list := append([]sample(nil), samples.list...)
	samples.Unlock()
	var fails []string
	seen := map[string]bool{}
	checked := map[string]bool{}
	for _, s := range list {
		path, _, _ := strings.Cut(s.path, "?")
		tpl, op, ok := d.Match(s.method, path)
		if !ok {
			continue // unknown paths (the 404 catch-all) are not operations
		}
		key := s.method + " " + tpl
		checked[key] = true
		if err := checkSample(d, op, s); err != nil {
			line := fmt.Sprintf("%s %s -> %d: %v", s.method, path, s.status, err)
			if !seen[line] {
				seen[line] = true
				fails = append(fails, line)
			}
		}
	}
	sort.Strings(fails)
	if os.Getenv("LUMI_OPENAPI_VERBOSE") != "" {
		keys := make([]string, 0, len(checked))
		for k := range checked {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(os.Stderr, "OpenAPI samples: %d responses over %d operations\n  %s\n", len(list), len(keys), strings.Join(keys, "\n  "))
	}
	return fails
}

func checkSample(d *openapi.Doc, op map[string]any, s sample) error {
	resp, ok := d.Response(op, s.status)
	if !ok {
		return fmt.Errorf("status %d is not documented", s.status)
	}
	if len(s.body) == 0 {
		if openapi.HasContent(resp) && s.status != 204 {
			return fmt.Errorf("documented a body, got none")
		}
		return nil
	}
	mt := strings.TrimSpace(strings.Split(s.contentType, ";")[0])
	if !openapi.HasContent(resp) {
		return fmt.Errorf("documented no body, got %s", mt)
	}
	schema := openapi.Schema(resp, mt)
	if schema == nil {
		return fmt.Errorf("content type %q is not documented", mt)
	}
	if mt != "application/json" {
		return nil
	}
	return d.ValidateJSON(schema, s.body)
}

// TestOpenAPI_SampleCheckCatchesDrift proves the sample check fails on a
// body that breaks the schema and on an undocumented status.
func TestOpenAPI_SampleCheckCatchesDrift(t *testing.T) {
	d := loadSpec(t)
	_, op, ok := d.Match("GET", "/admin/v1/users/6f1c1f4e-8a43-4f39-9d1e-3a3f7b0c2a11")
	if !ok {
		t.Fatal("GET /admin/v1/users/{id} not documented")
	}
	bad := sample{method: "GET", path: "/admin/v1/users/x", status: 200, contentType: "application/json",
		body: []byte(`{"id":"not-a-uuid"}`)}
	if err := checkSample(d, op, bad); err == nil {
		t.Fatal("a body that breaks the schema passed")
	}
	if err := checkSample(d, op, sample{method: "GET", status: 418, contentType: "application/json", body: []byte(`{}`)}); err == nil {
		t.Fatal("an undocumented status passed")
	}
	good := sample{method: "GET", status: 404, contentType: "application/json", body: []byte(`{"error":"not_found"}`)}
	if err := checkSample(d, op, good); err != nil {
		t.Fatal(err)
	}
	wrong := sample{method: "GET", status: 404, contentType: "application/json", body: []byte(`{"error":"nope"}`)}
	if err := checkSample(d, op, wrong); err == nil {
		t.Fatal("an undocumented error code passed")
	}
}
