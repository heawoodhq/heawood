// Package contracttest validates the frozen guard v1 wire contract corpus.
// It does not import evaluator internals.
package contracttest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxFrameBytes is the maximum size of one JSON frame excluding LF.
	MaxFrameBytes = 1 << 20
	// MaxDepth is the maximum nesting depth of one JSON frame.
	MaxDepth = 32
)

// Stage names the contract layer that rejected an input.
type Stage string

const (
	StageFrame    Stage = "frame"
	StageProtocol Stage = "protocol"
	StageSchema   Stage = "schema"
	StageSemantic Stage = "semantic"
)

// Failure is a rejection at a named contract layer with a stable code.
type Failure struct {
	Stage Stage
	Code  string
	Err   error
}

func (f *Failure) Error() string {
	if f.Err != nil {
		return fmt.Sprintf("%s/%s: %v", f.Stage, f.Code, f.Err)
	}
	return fmt.Sprintf("%s/%s", f.Stage, f.Code)
}

func (f *Failure) Unwrap() error { return f.Err }

func fail(stage Stage, code string, err error) *Failure {
	return &Failure{Stage: stage, Code: code, Err: err}
}

// ReadFrame reads one LF-terminated frame, enforcing MaxFrameBytes before
// keeping more than the bound in memory. The returned bytes exclude LF.
func ReadFrame(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if len(buf)+len(chunk) > MaxFrameBytes {
				return nil, fail(StageFrame, "frame_too_large", nil)
			}
			buf = append(buf, chunk...)
			continue
		}
		if err == io.EOF {
			if len(buf) == 0 && len(chunk) == 0 {
				return nil, io.EOF
			}
			if len(buf)+len(chunk) > MaxFrameBytes {
				return nil, fail(StageFrame, "frame_too_large", nil)
			}
			buf = append(buf, chunk...)
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
		frameLen := len(buf) + len(chunk) - 1
		if frameLen > MaxFrameBytes {
			return nil, fail(StageFrame, "frame_too_large", nil)
		}
		buf = append(buf, chunk[:len(chunk)-1]...)
		return buf, nil
	}
}

var maxSafeInteger = big.NewRat(9007199254740991, 1)

// ParseFrame validates framing rules directly on raw bytes before decoding.
// It returns JSON values with numbers preserved as json.Number.
func ParseFrame(raw []byte) (any, *Failure) {
	if len(raw) > MaxFrameBytes {
		return nil, fail(StageFrame, "frame_too_large", nil)
	}
	if len(raw) == 0 {
		return nil, fail(StageFrame, "frame_empty", nil)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, fail(StageFrame, "frame_bom", nil)
	}
	if !utf8.Valid(raw) {
		return nil, fail(StageFrame, "frame_invalid_utf8", nil)
	}
	if err := checkSurrogates(raw); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, fail(StageFrame, "frame_malformed_json", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil, fail(StageFrame, "frame_not_object", nil)
	}
	if delim == '[' {
		return nil, fail(StageFrame, "frame_batch", nil)
	}
	if delim != '{' {
		return nil, fail(StageFrame, "frame_malformed_json", nil)
	}
	value, f := parseObjectContents(dec, 1)
	if f != nil {
		return nil, f
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fail(StageFrame, "frame_trailing_tokens", err)
	}
	return value, nil
}

func parseObjectContents(dec *json.Decoder, depth int) (map[string]any, *Failure) {
	out := make(map[string]any)
	seen := make(map[string]bool)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fail(StageFrame, "frame_malformed_json", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fail(StageFrame, "frame_malformed_json", nil)
		}
		if seen[key] {
			return nil, fail(StageFrame, "frame_duplicate_key", nil)
		}
		seen[key] = true
		value, f := parseValue(dec, depth+1)
		if f != nil {
			return nil, f
		}
		out[key] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return nil, fail(StageFrame, "frame_malformed_json", err)
	}
	return out, nil
}

func parseArrayContents(dec *json.Decoder, depth int) ([]any, *Failure) {
	var out []any
	for dec.More() {
		value, f := parseValue(dec, depth+1)
		if f != nil {
			return nil, f
		}
		out = append(out, value)
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim(']') {
		return nil, fail(StageFrame, "frame_malformed_json", err)
	}
	return out, nil
}

func parseValue(dec *json.Decoder, depth int) (any, *Failure) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fail(StageFrame, "frame_malformed_json", err)
	}
	switch v := tok.(type) {
	case json.Delim:
		if depth > MaxDepth {
			return nil, fail(StageFrame, "frame_depth_exceeded", nil)
		}
		switch v {
		case '{':
			return parseObjectContents(dec, depth)
		case '[':
			return parseArrayContents(dec, depth)
		default:
			return nil, fail(StageFrame, "frame_malformed_json", nil)
		}
	case json.Number:
		if !validNumber(v) {
			return nil, fail(StageFrame, "frame_unsafe_number", nil)
		}
		return normalizeNumber(v), nil
	case string, bool, nil:
		return v, nil
	default:
		return nil, fail(StageFrame, "frame_malformed_json", nil)
	}
}

func validNumber(n json.Number) bool {
	r, ok := new(big.Rat).SetString(strings.TrimSpace(string(n)))
	if !ok {
		return false
	}
	abs := new(big.Rat).Abs(r)
	return abs.Cmp(maxSafeInteger) <= 0
}

func normalizeNumber(n json.Number) any {
	s := strings.TrimSpace(string(n))
	if !strings.ContainsAny(s, ".eE") {
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return i
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return float64(0)
	}
	return f
}

// checkSurrogates rejects unpaired UTF-16 surrogate escapes inside strings.
func checkSurrogates(raw []byte) *Failure {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(raw) {
			return fail(StageFrame, "frame_malformed_json", nil)
		}
		if raw[i+1] != 'u' {
			i++
			continue
		}
		if i+5 >= len(raw) {
			return fail(StageFrame, "frame_malformed_json", nil)
		}
		r, ok := hex4(raw[i+2 : i+6])
		if !ok {
			return fail(StageFrame, "frame_malformed_json", nil)
		}
		if r >= 0xD800 && r <= 0xDBFF {
			if i+11 >= len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
				return fail(StageFrame, "frame_invalid_surrogate", nil)
			}
			r2, ok := hex4(raw[i+8 : i+12])
			if !ok || r2 < 0xDC00 || r2 > 0xDFFF {
				return fail(StageFrame, "frame_invalid_surrogate", nil)
			}
			i += 11
			continue
		}
		if r >= 0xDC00 && r <= 0xDFFF {
			return fail(StageFrame, "frame_invalid_surrogate", nil)
		}
		i += 5
	}
	return nil
}

func hex4(b []byte) (uint32, bool) {
	var v uint32
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint32(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint32(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}
