// Package specops holds the server's vendored copy of the lumi-spec ops
// layer (docs/SPEC-OPS.md): the registry (registry.json), the Go reference
// planners (ops/, a byte-for-byte copy of lumi-spec go/ops) and the
// conformance vectors (testdata/vectors). The JSON Schema subset validator
// is the server's own (argschema.go, ported from lumi-spec's registry check). scripts/sync-spec.sh refreshes the copy and
// sync_test.go fails when it drifts from a spec checkout.
//
// This file is the server's own: it loads the registry and compiles each
// op's args schema for the executor's validation (SPEC-OPS §3, §10.2).
package specops

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
)

//go:embed registry.json
var registryJSON []byte

// Registry scopes and executors (SPEC-OPS §3).
const (
	ScopeNote  = "note"
	ScopeMulti = "multi"
	ScopeVault = "vault"

	ExecutorPlanner = "planner"
	ExecutorServer  = "server"
)

// Op is one registry entry.
type Op struct {
	Name        string   `json:"name"`
	Version     int      `json:"version"`
	Summary     string   `json:"summary"`
	SummaryPT   string   `json:"summary_pt"`
	Caps        []string `json:"caps"`
	Read        bool     `json:"read"`
	Destructive bool     `json:"destructive"`
	Idempotent  bool     `json:"idempotent"`
	Kinds       []string `json:"kinds"`
	Scope       string   `json:"scope"`
	Executor    string   `json:"executor"`

	schema *argSchema
}

// AppliesTo reports whether the op applies to a note of kind.
func (o *Op) AppliesTo(kind string) bool {
	if len(o.Kinds) == 0 {
		return true
	}
	for _, k := range o.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// ValidateArgs checks raw args against the op's JSON Schema. An empty
// raw means {}. It returns the violations (empty when valid).
func (o *Op) ValidateArgs(raw json.RawMessage) []string {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	v, err := decodeArgs(raw)
	if err != nil {
		return []string{err.Error()}
	}
	if err := o.schema.validate(o.schema.root, v, "args"); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// Registry is the loaded lumi-ops registry.
type Registry struct {
	Contract string
	Version  string
	ops      map[string]*Op
}

// Op returns the registry entry for name.
func (r *Registry) Op(name string) (*Op, bool) {
	o, ok := r.ops[name]
	return o, ok
}

// Names lists every op, sorted.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.ops))
	for n := range r.ops {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

var (
	defaultOnce sync.Once
	defaultReg  *Registry
	defaultErr  error
)

// Default is the embedded registry, loaded and compiled once.
func Default() (*Registry, error) {
	defaultOnce.Do(func() { defaultReg, defaultErr = Load(registryJSON) })
	return defaultReg, defaultErr
}

// MustDefault is Default for wiring code; the embedded registry is
// checked by tests, so a failure is a build defect.
func MustDefault() *Registry {
	r, err := Default()
	if err != nil {
		panic(err)
	}
	return r
}

// Load parses a registry document and compiles every op's args schema
// with the registry's shared $defs.
func Load(data []byte) (*Registry, error) {
	var doc struct {
		Contract string            `json:"contract"`
		Version  string            `json:"version"`
		Defs     json.RawMessage   `json:"$defs"`
		Ops      []json.RawMessage `json:"ops"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("specops: registry: %w", err)
	}
	if doc.Contract != "lumi-ops/1" {
		return nil, fmt.Errorf("specops: registry contract %q, want lumi-ops/1", doc.Contract)
	}
	r := &Registry{Contract: doc.Contract, Version: doc.Version, ops: make(map[string]*Op, len(doc.Ops))}
	for i, raw := range doc.Ops {
		var o Op
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, fmt.Errorf("specops: registry op %d: %w", i, err)
		}
		var withArgs struct {
			Args map[string]json.RawMessage `json:"args"`
		}
		if err := json.Unmarshal(raw, &withArgs); err != nil {
			return nil, fmt.Errorf("specops: registry op %s args: %w", o.Name, err)
		}
		args := withArgs.Args
		if args == nil {
			args = map[string]json.RawMessage{}
		}
		if len(doc.Defs) > 0 {
			args["$defs"] = doc.Defs
		}
		schemaDoc, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		s, err := compileArgSchema(schemaDoc)
		if err != nil {
			return nil, fmt.Errorf("specops: registry op %s schema: %w", o.Name, err)
		}
		o.schema = s
		if _, dup := r.ops[o.Name]; dup {
			return nil, fmt.Errorf("specops: registry op %s listed twice", o.Name)
		}
		op := o
		r.ops[o.Name] = &op
	}
	return r, nil
}
