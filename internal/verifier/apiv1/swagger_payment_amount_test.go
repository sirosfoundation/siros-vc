package apiv1

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// PaymentAmount accepts a JSON number or a numeric string, so the published
// schema has to say both. swag writes only "string", the Go underlying type,
// and no annotation can widen it - see
// developer_tools/scripts/swagger_union_types for why. That command runs
// after `swag init`; this guards the committed artifact so the union cannot
// silently stop being applied.
func TestPublishedPaymentAmountAcceptsStringAndNumber(t *testing.T) {
	path := filepath.Join("..", "..", "..", "docs", "verifier", "swagger.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]struct {
					Type json.RawMessage `json:"type"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}

	schema, ok := doc.Components.Schemas["apiv1.UIPaymentRequest"]
	if !ok {
		t.Fatal("no apiv1.UIPaymentRequest schema; did swag rename it?")
	}
	prop, ok := schema.Properties["amount"]
	if !ok {
		t.Fatal("apiv1.UIPaymentRequest has no amount property")
	}

	var types []string
	if err := json.Unmarshal(prop.Type, &types); err != nil {
		t.Fatalf("amount.type is %s, want the array [\"string\",\"number\"]; run `make swagger-verifier`: %v", prop.Type, err)
	}
	want := map[string]bool{"string": true, "number": true}
	if len(types) != len(want) {
		t.Fatalf("amount.type is %v, want exactly string and number", types)
	}
	for _, got := range types {
		if !want[got] {
			t.Errorf("amount.type contains %q, which PaymentAmount does not accept", got)
		}
		delete(want, got)
	}
	for missing := range want {
		t.Errorf("amount.type omits %q, which PaymentAmount accepts", missing)
	}
}
