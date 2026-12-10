package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// doc builds a document shaped like the generated artifact, with the one
// property this tool widens.
func doc() map[string]any {
	return map[string]any{
		"openapi": "3.1.0",
		"components": map[string]any{
			"schemas": map[string]any{
				"apiv1.UIPaymentRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"amount":   map[string]any{"type": "string"},
						"currency": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

func amountType(t *testing.T, d map[string]any) any {
	t.Helper()
	components, ok := d["components"].(map[string]any)
	if !ok {
		t.Fatal("no components object")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		t.Fatal("no components.schemas object")
	}
	s, ok := schemas["apiv1.UIPaymentRequest"].(map[string]any)
	if !ok {
		t.Fatal("no apiv1.UIPaymentRequest schema")
	}
	props, ok := s["properties"].(map[string]any)
	if !ok {
		t.Fatal("the schema has no properties")
	}
	p, ok := props["amount"].(map[string]any)
	if !ok {
		t.Fatal("the schema has no amount property")
	}
	return p["type"]
}

func TestTheUnionReplacesTheSingleType(t *testing.T) {
	d := doc()
	if err := setType(d, "apiv1.UIPaymentRequest", "amount", []any{"string", "number"}); err != nil {
		t.Fatalf("setType: %v", err)
	}
	got := amountType(t, d)
	want := []any{"string", "number"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("amount type is %#v, want %#v", got, want)
	}
}

func TestTheNeighbouringPropertyIsLeftAlone(t *testing.T) {
	d := doc()
	if err := setType(d, "apiv1.UIPaymentRequest", "amount", []any{"string", "number"}); err != nil {
		t.Fatalf("setType: %v", err)
	}
	props := d["components"].(map[string]any)["schemas"].(map[string]any)["apiv1.UIPaymentRequest"].(map[string]any)["properties"].(map[string]any)
	currency := props["currency"].(map[string]any)
	if currency["type"] != "string" {
		t.Fatalf("currency type became %#v; the tool must touch only the named property", currency["type"])
	}
}

func TestApplyingItTwiceChangesNothingTheSecondTime(t *testing.T) {
	d := doc()
	for i := range 2 {
		if err := setType(d, "apiv1.UIPaymentRequest", "amount", []any{"string", "number"}); err != nil {
			t.Fatalf("setType pass %d: %v", i+1, err)
		}
	}
	want := []any{"string", "number"}
	if got := amountType(t, d); !reflect.DeepEqual(got, want) {
		t.Fatalf("after two passes amount type is %#v, want %#v", got, want)
	}
}

// A step the generator renamed must stop the build. The whole reason this
// tool exists is that a union silently not applied publishes a contract
// the service does not honour, so every one of these must be an error
// rather than a skip.
func TestAMissingStepIsRefusedRatherThanSkipped(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(map[string]any)
		schema  string
		prop    string
		wantErr string
	}{
		{
			name:    "no components object",
			mutate:  func(d map[string]any) { delete(d, "components") },
			wantErr: "no components object",
		},
		{
			name:    "components is not an object",
			mutate:  func(d map[string]any) { d["components"] = "nonsense" },
			wantErr: "no components object",
		},
		{
			name: "no schemas object",
			mutate: func(d map[string]any) {
				d["components"] = map[string]any{}
			},
			wantErr: "no components.schemas object",
		},
		{
			name: "the schema was renamed",
			mutate: func(d map[string]any) {
				schemas := d["components"].(map[string]any)["schemas"].(map[string]any)
				schemas["apiv1.Renamed"] = schemas["apiv1.UIPaymentRequest"]
				delete(schemas, "apiv1.UIPaymentRequest")
			},
			wantErr: `no schema "apiv1.UIPaymentRequest"`,
		},
		{
			name: "the schema has no properties",
			mutate: func(d map[string]any) {
				schemas := d["components"].(map[string]any)["schemas"].(map[string]any)
				schemas["apiv1.UIPaymentRequest"] = map[string]any{"type": "object"}
			},
			wantErr: "has no properties",
		},
		{
			name: "the property was renamed",
			mutate: func(d map[string]any) {
				props := d["components"].(map[string]any)["schemas"].(map[string]any)["apiv1.UIPaymentRequest"].(map[string]any)["properties"].(map[string]any)
				props["total"] = props["amount"]
				delete(props, "amount")
			},
			wantErr: `has no property "amount"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := doc()
			tc.mutate(d)
			err := setType(d, "apiv1.UIPaymentRequest", "amount", []any{"string", "number"})
			if err == nil {
				t.Fatal("a missing step was accepted; the union would be dropped in silence")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error is %q, which does not say %q", err, tc.wantErr)
			}
		})
	}
}

func TestRunWidensBothPublishedDocuments(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, unions[0].Dir)
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}

	jb, err := json.MarshalIndent(doc(), "", "    ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "swagger.json"), jb, 0o644); err != nil {
		t.Fatal(err)
	}
	yb, err := yaml.Marshal(doc())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "swagger.yaml"), yb, 0o644); err != nil {
		t.Fatal(err)
	}

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })

	if err := run(); err != nil {
		t.Fatalf("run: %v", err)
	}

	// Both artifacts are published, so both must carry the union; a
	// consumer reading the YAML must not get a narrower contract than
	// one reading the JSON.
	for _, tc := range []struct {
		file      string
		unmarshal func([]byte, any) error
	}{
		{"swagger.json", json.Unmarshal},
		{"swagger.yaml", yaml.Unmarshal},
	} {
		t.Run(tc.file, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join(target, tc.file))
			if err != nil {
				t.Fatal(err)
			}
			out := map[string]any{}
			if err := tc.unmarshal(b, &out); err != nil {
				t.Fatalf("%s did not parse after rewriting: %v", tc.file, err)
			}
			got, ok := amountType(t, out).([]any)
			if !ok {
				t.Fatalf("amount type is %#v, not a union", amountType(t, out))
			}
			if len(got) != 2 {
				t.Fatalf("amount type is %#v, want exactly two members", got)
			}
			seen := map[string]bool{}
			for _, v := range got {
				s, ok := v.(string)
				if !ok {
					t.Fatalf("union member %#v is not a string", v)
				}
				seen[s] = true
			}
			if !seen["string"] || !seen["number"] {
				t.Fatalf("union is %#v, want string and number", got)
			}
		})
	}
}

func TestRunReportsAMissingDocumentRatherThanPassing(t *testing.T) {
	dir := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(cwd) })

	if err := run(); err == nil {
		t.Fatal("run accepted a tree with no generated documents at all")
	}
}
