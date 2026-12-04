package license

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// maxEntLimit is the largest limit value Entitlements accepts: 2^53−1, the
// largest integer every client that parses JSON numbers as doubles reads
// exactly (SPEC-013).
const maxEntLimit = 1<<53 - 1

// Ent is the decoded ent claim (SPEC-013): the limits and features of the
// token's plan, copied by the issuer from its catalog. It is customer-visible
// data, never an access decision; Verify neither reads nor checks it.
//
// Default rule (SPEC-013 D12). An absent ent claim, an error from
// Entitlements, a limit name absent from Limits, an absent or empty Limits,
// and an absent or empty Features all mean the same thing: use the client's
// built-in default for the token's plan (Claims.Plan); never unlimited, never
// zero. Consequently a plan cannot express "zero features" in v1: an empty
// Features list means the plan default.
type Ent struct {
	// Limits maps a limit name to its value, 0..2^53−1. nil when the claim
	// has no limits member.
	Limits map[string]int64 `json:"limits,omitempty"`

	// Features lists the feature names the plan enables. nil when the claim
	// has no features member.
	Features []string `json:"features,omitempty"`
}

// Entitlements decodes the token's ent claim (SPEC-013). Verify never calls it
// and never fails because of ent, so a malformed or unexpected ent never
// breaks verification.
//
// Results:
//   - ent absent or JSON null: (Ent{}, false, nil);
//   - ent a valid object: its members, ok = true (also for "{}", whose members
//     are both nil). Unknown top-level keys are ignored;
//   - ent malformed: an error. Malformed means ent is not an object; limits is
//     present but not an object whose values are integers in 0..2^53−1
//     (negative, fractional, exponent-form, out-of-range, string and null
//     values are errors); or features is present but not an array of strings.
//     A null limits or features member is malformed.
//
// Default rule (SPEC-013 D12): ok = false, a non-nil error, a limit name that
// is absent, and an empty or absent limits or features member all mean the
// client's built-in default for the token's plan (Claims.Plan); never
// unlimited, never zero. A plan cannot express "zero features" in v1. ok
// reports only whether the claim was present; ok = true with empty members
// still means the plan default.
func (c Claims) Entitlements() (Ent, bool, error) {
	raw := bytes.TrimSpace(c.Ent)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return Ent{}, false, nil
	}
	if raw[0] != '{' {
		return Ent{}, false, errors.New("license: ent: not a JSON object")
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return Ent{}, false, fmt.Errorf("license: ent: %w", err)
	}

	var e Ent
	if l, ok := members["limits"]; ok {
		limits, err := parseEntLimits(l)
		if err != nil {
			return Ent{}, false, err
		}
		e.Limits = limits
	}
	if f, ok := members["features"]; ok {
		features, err := parseEntFeatures(f)
		if err != nil {
			return Ent{}, false, err
		}
		e.Features = features
	}
	return e, true, nil
}

// parseEntLimits decodes the limits member: an object whose values are JSON
// integers in 0..2^53−1, written without fraction or exponent.
func parseEntLimits(raw json.RawMessage) (map[string]int64, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, errors.New("license: ent: limits is not a JSON object")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("license: ent: limits: %w", err)
	}
	out := make(map[string]int64, len(m))
	for name, v := range m {
		n, err := parseEntLimit(bytes.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("license: ent: limit %q: %w", name, err)
		}
		out[name] = n
	}
	return out, nil
}

// parseEntLimit accepts only a non-negative JSON integer literal (digits, no
// sign, fraction or exponent) no greater than maxEntLimit.
func parseEntLimit(v []byte) (int64, error) {
	if len(v) == 0 {
		return 0, errors.New("empty value")
	}
	if v[0] == '-' {
		return 0, fmt.Errorf("negative value %s", v)
	}
	for _, b := range v {
		if b < '0' || b > '9' {
			return 0, fmt.Errorf("value %s is not an integer", v)
		}
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil || n > maxEntLimit {
		return 0, fmt.Errorf("value %s exceeds %d", v, int64(maxEntLimit))
	}
	return n, nil
}

// parseEntFeatures decodes the features member: an array whose elements are
// all JSON strings (null elements are rejected, not read as "").
func parseEntFeatures(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return nil, errors.New("license: ent: features is not a JSON array")
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		return nil, fmt.Errorf("license: ent: features: %w", err)
	}
	out := make([]string, 0, len(elems))
	for i, el := range elems {
		el = bytes.TrimSpace(el)
		var s string
		if len(el) == 0 || el[0] != '"' || json.Unmarshal(el, &s) != nil {
			return nil, fmt.Errorf("license: ent: features[%d] is not a string", i)
		}
		out = append(out, s)
	}
	return out, nil
}
