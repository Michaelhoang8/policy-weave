package engine

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"runtime/debug"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed guardrails.rego
var source string

// Set by the reproducible local build command from all Go/Rego/module inputs.
var BuildFingerprint = "unbound-development-build"

func SourceHash() string { hash := sha256.Sum256([]byte(source)); return hex.EncodeToString(hash[:]) }

func RuntimeVersion() string {
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range build.Deps {
			if dependency.Path == "github.com/open-policy-agent/opa" {
				return dependency.Version
			}
		}
	}
	return "unknown"
}

type Engine struct{ prepared rego.PreparedEvalQuery }

func New(ctx context.Context) (*Engine, error) {
	caps := ast.CapabilitiesForThisVersion()
	// Only the pure builtins exercised by this fixed source are available. There
	// is no caller-supplied Rego and no HTTP, DNS, filesystem, environment or time builtin.
	allowed := map[string]bool{"eq": true, "equal": true, "neq": true, "gt": true, "gte": true, "lt": true, "lte": true, "count": true, "is_array": true, "is_string": true, "is_object": true, "object.get": true, "endswith": true, "contains": true, "sort": true, "internal.member_2": true, "internal.member_3": true}
	builtins := make([]*ast.Builtin, 0, len(caps.Builtins))
	for _, builtin := range caps.Builtins {
		if allowed[builtin.Name] {
			builtins = append(builtins, builtin)
		}
	}
	caps.Builtins = builtins
	query, err := rego.New(rego.Query("data.weave.result"), rego.Module("guardrails.rego", source), rego.Capabilities(caps), rego.Strict(true), rego.StrictBuiltinErrors(true)).PrepareForEval(ctx)
	if err != nil {
		return nil, err
	}
	return &Engine{prepared: query}, nil
}

func (e *Engine) Evaluate(ctx context.Context, input any) (map[string]any, error) {
	if err := Validate(input); err != nil {
		return nil, err
	}
	result, err := e.prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, err
	}
	if len(result) != 1 || len(result[0].Expressions) != 1 {
		return nil, errors.New("policy returned no unique result")
	}
	value, ok := result[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return nil, errors.New("policy result has wrong shape")
	}
	// Copy the generic result so the returned envelope owns its data.
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var owned map[string]any
	if err = json.Unmarshal(payload, &owned); err != nil {
		return nil, err
	}
	return map[string]any{"engine": "opa-rego", "opa_version": RuntimeVersion(), "source_sha256": SourceHash(), "build_fingerprint": BuildFingerprint, "result": owned}, nil
}
