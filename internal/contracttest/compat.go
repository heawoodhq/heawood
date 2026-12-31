package contracttest

import (
	"bufio"
	"os"

	"github.com/heawoodhq/heawood/internal/guard/wire"
)

// The corpus runner and the runtime server share one wire validator. These
// aliases keep the runner focused on corpus layout while the wire package owns
// framing, schema and semantic rules.

type Stage = wire.Stage

const (
	StageFrame    = wire.StageFrame
	StageProtocol = wire.StageProtocol
	StageSchema   = wire.StageSchema
	StageSemantic = wire.StageSemantic
)

type Failure = wire.Failure

func fail(stage Stage, code string, err error) *Failure { return wire.Fail(stage, code, err) }

func ReadFrame(r *bufio.Reader) ([]byte, error) { return wire.ReadFrame(r) }

func ParseFrame(raw []byte) (any, *Failure) { return wire.ParseFrame(raw) }

func checkProtocol(value any) *Failure { return wire.CheckProtocol(value) }

func semanticRequest(value any) *Failure { return wire.SemanticRequest(value) }

func checkErrorResponseID(req, resp any) *Failure { return wire.CheckErrorResponseID(req, resp) }

func asObject(v any) (map[string]any, bool) { return wire.AsObject(v) }

func asArray(v any) ([]any, bool) { return wire.AsArray(v) }

func asString(v any) (string, bool) { return wire.AsString(v) }

type schemaSet struct {
	*wire.Validator
}

func loadSchemaSet(dir string) (*schemaSet, error) {
	v, err := wire.LoadValidator(os.DirFS(dir), ".")
	if err != nil {
		return nil, err
	}
	return &schemaSet{Validator: v}, nil
}

func (s *schemaSet) validate(file, def string, value any) *Failure {
	return s.Validator.ValidateSchema(file, def, value)
}

func validateReply(s *schemaSet, request, reply any) *Failure {
	return s.Validator.ValidateReply(request, reply)
}
