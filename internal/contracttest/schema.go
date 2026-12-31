package contracttest

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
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

type schemaSet struct {
	dir   string
	files map[string][]byte
	defs  map[string]*jsonschema.Resolved
}

func loadSchemaSet(dir string) (*schemaSet, error) {
	files := make(map[string][]byte, len(schemaFiles))
	for _, name := range schemaFiles {
		raw, err := os.ReadFile(filepath.Join(dir, name))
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
	s := &schemaSet{dir: dir, files: files, defs: map[string]*jsonschema.Resolved{}}

	for _, name := range schemaFiles {
		if _, err := s.resolveFile(name); err != nil {
			return nil, fmt.Errorf("validate schema %s: %w", name, err)
		}
	}
	return s, nil
}

func (s *schemaSet) loader() jsonschema.Loader {
	return func(u *url.URL) (*jsonschema.Schema, error) {
		rawURL := u.String()
		if !strings.HasPrefix(rawURL, schemaBase) {
			return nil, fmt.Errorf("remote schema reference is not allowed: %s", rawURL)
		}
		name := path.Base(strings.TrimPrefix(rawURL, schemaBase))
		raw, ok := s.files[name]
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

func (s *schemaSet) resolveFile(name string) (*jsonschema.Resolved, error) {
	raw, ok := s.files[name]
	if !ok {
		return nil, fmt.Errorf("unknown schema file %s", name)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, err
	}
	return schema.Resolve(&jsonschema.ResolveOptions{Loader: s.loader()})
}

func (s *schemaSet) resolveDef(file, def string) (*jsonschema.Resolved, error) {
	key := file + "#/$defs/" + def
	if r, ok := s.defs[key]; ok {
		return r, nil
	}
	wrapper := jsonschema.Schema{
		Schema: schemaDraft,
		Ref:    schemaBase + file + "#/$defs/" + def,
	}
	r, err := wrapper.Resolve(&jsonschema.ResolveOptions{BaseURI: schemaBase + "contracttest.schema.json", Loader: s.loader()})
	if err != nil {
		return nil, err
	}
	s.defs[key] = r
	return r, nil
}

func (s *schemaSet) validate(file, def string, value any) *Failure {
	r, err := s.resolveDef(file, def)
	if err != nil {
		return fail(StageSchema, "schema_setup", err)
	}
	if err := r.Validate(value); err != nil {
		return fail(StageSchema, "schema_invalid", err)
	}
	return nil
}
