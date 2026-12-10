// Command swagger_union_types widens generated schema properties that accept
// more than one JSON type.
//
// swag derives a property's type from the Go field's underlying type, so a
// type with a custom UnmarshalJSON that takes several JSON types is published
// as whichever one it is built on. PaymentAmount is the case this exists for:
// it accepts a JSON number or a numeric string and keeps the literal text
// either way, so a decimal is neither rounded nor rewritten on the way to
// TS12's transaction_data, where 4.3.1 requires a JSON number. Published as
// "string" alone, a strict validator rejects {"amount": 49.99}, which the
// service accepts, and a generated client offers only the string form.
//
// It cannot be said in an annotation: BuildCustomSchemaV3 takes the first
// entry of a swaggertype tag and ignores the rest, so `swaggertype:"string,
// number"` still yields "string", and Extendable.WithExt forces an x- prefix
// on every extension key, so neither "type" nor "oneOf" is reachable that
// way. Checked against the pinned swag v2.0.0-rc6 and sv-tools/openapi v0.4.0.
//
// The output is OpenAPI 3.1, where "type" may be an array, so the union is
// expressible in the artifact even though swag will not write it.
//
// Run after `swag init`; it rewrites both swagger.json and swagger.yaml in
// place and is idempotent. A property it cannot find is an error, so a
// rename upstream fails the build rather than silently dropping the union.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/goccy/go-yaml"
)

// unions lists every property to widen, by document, schema and property
// name, with the JSON types it accepts. Order is the published order.
var unions = []struct {
	Dir      string
	Schema   string
	Property string
	Types    []string
}{
	{"docs/verifier", "apiv1.UIPaymentRequest", "amount", []string{"string", "number"}},
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "swagger_union_types:", err)
		os.Exit(1)
	}
}

func run() error {
	for _, u := range unions {
		types := make([]any, 0, len(u.Types))
		for _, t := range u.Types {
			types = append(types, t)
		}

		jsonPath := filepath.Join(u.Dir, "swagger.json")
		doc := map[string]any{}
		if err := readDoc(jsonPath, &doc, json.Unmarshal); err != nil {
			return err
		}
		if err := setType(doc, u.Schema, u.Property, types); err != nil {
			return fmt.Errorf("%s: %w", jsonPath, err)
		}
		if err := writeJSON(jsonPath, doc); err != nil {
			return err
		}

		yamlPath := filepath.Join(u.Dir, "swagger.yaml")
		ydoc := map[string]any{}
		if err := readDoc(yamlPath, &ydoc, yaml.Unmarshal); err != nil {
			return err
		}
		if err := setType(ydoc, u.Schema, u.Property, types); err != nil {
			return fmt.Errorf("%s: %w", yamlPath, err)
		}
		if err := writeYAML(yamlPath, ydoc); err != nil {
			return err
		}
		fmt.Printf("  %s %s.%s -> %v\n", u.Dir, u.Schema, u.Property, u.Types)
	}
	return nil
}

func readDoc(path string, into any, unmarshal func([]byte, any) error) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return unmarshal(b, into)
}

// setType walks components.schemas.<schema>.properties.<property> and
// replaces its "type". Every step is checked: a missing one means the
// generator renamed something, and a union silently not applied is the
// failure this tool exists to prevent.
func setType(doc map[string]any, schema, property string, types []any) error {
	components, ok := doc["components"].(map[string]any)
	if !ok {
		return fmt.Errorf("no components object")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		return fmt.Errorf("no components.schemas object")
	}
	s, ok := schemas[schema].(map[string]any)
	if !ok {
		return fmt.Errorf("no schema %q", schema)
	}
	props, ok := s["properties"].(map[string]any)
	if !ok {
		return fmt.Errorf("schema %q has no properties", schema)
	}
	p, ok := props[property].(map[string]any)
	if !ok {
		return fmt.Errorf("schema %q has no property %q", schema, property)
	}
	p["type"] = types
	return nil
}

func writeJSON(path string, doc map[string]any) error {
	b, err := json.MarshalIndent(doc, "", "    ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func writeYAML(path string, doc map[string]any) error {
	b, err := yaml.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
