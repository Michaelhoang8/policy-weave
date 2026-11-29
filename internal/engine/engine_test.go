package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
)

func fixture(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../fixtures/facts/baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]any
	if err = decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestActualOPAFindings(t *testing.T) {
	policy, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := policy.Evaluate(context.Background(), fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	findings := result["result"].(map[string]any)["findings"].([]any)
	if len(findings) != 5 {
		t.Fatalf("got %d findings", len(findings))
	}
}

func TestInvalidFactsNeverReturnClean(t *testing.T) {
	mutations := map[string]func(map[string]any){
		"missing-schema":       func(x map[string]any) { delete(x, "schema") },
		"null-resources":       func(x map[string]any) { x["resources"] = nil },
		"unknown-field":        func(x map[string]any) { x["unexpected"] = true },
		"wrong-control":        func(x map[string]any) { x["controls"].(map[string]any)["PW-IAM-001"] = "true" },
		"fractional-port":      func(x map[string]any) { x["scope"].(map[string]any)["admin_ports"] = []any{json.Number("22.0")} },
		"wildcard-subject":     func(x map[string]any) { x["scope"].(map[string]any)["subjects"] = []any{"repo:*"} },
		"duplicate-address":    func(x map[string]any) { items := x["resources"].([]any); x["resources"] = append(items, items[0]) },
		"unsupported-resource": func(x map[string]any) { x["resources"].([]any)[0].(map[string]any)["type"] = "aws_unknown" },
		"null-trust":           func(x map[string]any) { x["resources"].([]any)[2].(map[string]any)["trust"] = nil },
		"wildcard-trust-action": func(x map[string]any) {
			x["resources"].([]any)[2].(map[string]any)["trust"].([]any)[0].(map[string]any)["Action"] = "sts:*"
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			input := fixture(t)
			mutate(input)
			if Validate(input) == nil {
				t.Fatal("invalid facts accepted")
			}
		})
	}
}

func TestWildcardPrincipalDoesNotInvokeObjectBuiltinOnString(t *testing.T) {
	input := fixture(t)
	statement := input["resources"].([]any)[2].(map[string]any)["trust"].([]any)[0].(map[string]any)
	statement["Principal"] = "*"
	policy, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := policy.Evaluate(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range result["result"].(map[string]any)["findings"].([]any) {
		if item.(map[string]any)["rule"] == "PW-IAM-001" {
			found = true
		}
	}
	if !found {
		t.Fatal("wildcard principal not reported")
	}
}

func TestCancelledEvaluation(t *testing.T) {
	policy, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = policy.Evaluate(ctx, fixture(t)); err == nil {
		t.Fatal("cancelled evaluation completed")
	}
}
