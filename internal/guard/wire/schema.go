package wire

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	schemaDraft = "https://json-schema.org/draft/2020-12/schema"
	schemaBase  = "https://www.heawoodhq.com/contracts/v1/"
)

var schemaFiles = []string{
	"rpc.schema.json",
	"events.schema.json",
	"decisions.schema.json",
	"errors.schema.json",
}

// Validator checks values against one loaded copy of the v1 schemas.
type Validator struct {
	files map[string][]byte
	defs  map[string]*jsonschema.Resolved
}

// LoadValidator loads and resolves the four schema files from fsys.
// base is the directory inside fsys that holds them, such as "v1" or ".".
func LoadValidator(fsys fs.FS, base string) (*Validator, error) {
	if base == "" {
		base = "."
	}
	files := make(map[string][]byte, len(schemaFiles))
	for _, name := range schemaFiles {
		raw, err := fs.ReadFile(fsys, path.Join(base, name))
		if err != nil {
			return nil, err
		}
		var header struct {
			Schema string `json:"$schema"`
			ID     string `json:"$id"`
		}
		if err := json.Unmarshal(raw, &header); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if header.Schema != schemaDraft {
			return nil, fmt.Errorf("%s: $schema is %q, want %q", name, header.Schema, schemaDraft)
		}
		if header.ID != schemaBase+name {
			return nil, fmt.Errorf("%s: $id is %q, want %q", name, header.ID, schemaBase+name)
		}
		files[name] = raw
	}
	v := &Validator{files: files, defs: map[string]*jsonschema.Resolved{}}
	for _, name := range schemaFiles {
		if _, err := v.resolveFile(name); err != nil {
			return nil, fmt.Errorf("validate schema %s: %w", name, err)
		}
	}
	return v, nil
}

func (v *Validator) loader() jsonschema.Loader {
	return func(u *url.URL) (*jsonschema.Schema, error) {
		rawURL := u.String()
		if !strings.HasPrefix(rawURL, schemaBase) {
			return nil, fmt.Errorf("remote schema reference is not allowed: %s", rawURL)
		}
		name := path.Base(strings.TrimPrefix(rawURL, schemaBase))
		raw, ok := v.files[name]
		if !ok {
			return nil, fmt.Errorf("unknown local schema: %s", rawURL)
		}
		var schema jsonschema.Schema
		if err := json.Unmarshal(raw, &schema); err != nil {
			return nil, err
		}
		return &schema, nil
	}
}

func (v *Validator) resolveFile(name string) (*jsonschema.Resolved, error) {
	raw, ok := v.files[name]
	if !ok {
		return nil, fmt.Errorf("unknown schema file %s", name)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, err
	}
	return schema.Resolve(&jsonschema.ResolveOptions{Loader: v.loader()})
}

func (v *Validator) resolveDef(file, def string) (*jsonschema.Resolved, error) {
	key := file + "#/$defs/" + def
	if r, ok := v.defs[key]; ok {
		return r, nil
	}
	wrapper := jsonschema.Schema{
		Schema: schemaDraft,
		Ref:    schemaBase + file + "#/$defs/" + def,
	}
	r, err := wrapper.Resolve(&jsonschema.ResolveOptions{BaseURI: schemaBase + "runtime.schema.json", Loader: v.loader()})
	if err != nil {
		return nil, err
	}
	v.defs[key] = r
	return r, nil
}

// ValidateSchema validates value against one named definition.
func (v *Validator) ValidateSchema(file, def string, value any) *Failure {
	r, err := v.resolveDef(file, def)
	if err != nil {
		return Fail(StageSchema, "schema_setup", err)
	}
	if err := r.Validate(value); err != nil {
		return Fail(StageSchema, "schema_invalid", err)
	}
	return nil
}
