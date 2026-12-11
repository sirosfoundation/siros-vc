package apiv1

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/goccy/go-yaml"
)

// PaymentAmount accepts a JSON number or a numeric string, so the published
// schema has to say both. swag writes only "string", the Go underlying
// type, and no annotation can widen it - see
// developer_tools/scripts/swagger_union_types for why. That command runs
// after `swag init`; these guard the committed artifacts so the union
// cannot silently stop being applied.
//
// BOTH artifacts are checked, because the tool writes both and a consumer
// may read either. Guarding only swagger.json would leave swagger.yaml
// free to revert to "string" with the suite still green, and a YAML
// consumer would go on rejecting a numeric amount the service accepts.

// amountType pulls components.schemas["apiv1.UIPaymentRequest"].
// properties.amount.type out of an already-decoded document, failing the
// test rather than panicking when a step is missing.
func amountType(t *testing.T, name string, doc map[string]any) any {
	t.Helper()

	components, ok := doc["components"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no components object", name)
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no components.schemas object", name)
	}
	schema, ok := schemas["apiv1.UIPaymentRequest"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no apiv1.UIPaymentRequest schema; did swag rename it?", name)
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%s: apiv1.UIPaymentRequest has no properties", name)
	}
	property, ok := properties["amount"].(map[string]any)
	if !ok {
		t.Fatalf("%s: apiv1.UIPaymentRequest has no amount property", name)
	}
	return property["type"]
}

// assertUnion checks the type is exactly the two accepted JSON types, in
// either order, and nothing else.
func assertUnion(t *testing.T, name string, got any) {
	t.Helper()

	list, ok := got.([]any)
	if !ok {
		t.Fatalf("%s: amount.type is %v, want the array [\"string\",\"number\"]; run `make swagger-verifier`", name, got)
	}
	want := map[string]bool{"string": true, "number": true}
	if len(list) != len(want) {
		t.Fatalf("%s: amount.type is %v, want exactly string and number", name, list)
	}
	for _, entry := range list {
		named, ok := entry.(string)
		if !ok {
			t.Errorf("%s: amount.type contains %v, which is not a type name", name, entry)
			continue
		}
		if !want[named] {
			t.Errorf("%s: amount.type contains %q, which PaymentAmount does not accept", name, named)
		}
		delete(want, named)
	}
	for missing := range want {
		t.Errorf("%s: amount.type omits %q, which PaymentAmount accepts", name, missing)
	}
}

func TestPublishedPaymentAmountAcceptsStringAndNumber(t *testing.T) {
	for _, tc := range []struct {
		file      string
		unmarshal func([]byte, any) error
	}{
		{"swagger.json", json.Unmarshal},
		{"swagger.yaml", yaml.Unmarshal},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "docs", "verifier", tc.file)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("reading %s: %v", path, err)
			}
			doc := map[string]any{}
			if err := tc.unmarshal(b, &doc); err != nil {
				t.Fatalf("parsing %s: %v", path, err)
			}
			assertUnion(t, tc.file, amountType(t, tc.file, doc))
		})
	}
}
