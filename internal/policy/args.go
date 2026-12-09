package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"
)

// Limits on what the firewall will translate. Tool arguments come from the
// model, which an attacker may steer; a deeply nested or huge document must not
// cost unbounded time on the decision path.
const (
	maxArgDepth  = 16
	maxArgValues = 10_000
)

// ErrArgs wraps every argument translation failure.
var ErrArgs = errors.New("tool arguments cannot be evaluated")

// ArgsToRecord translates tool arguments (a JSON object) into a Cedar record.
//
//	string  → String
//	integer → Long (must fit in int64)
//	other number → Decimal when Cedar can represent it (≤ 4 decimal places),
//	               otherwise String with the number's JSON text
//	bool    → Boolean
//	array   → Set (duplicates collapse: Cedar sets are sets)
//	object  → Record
//	null    → the key is left out (Cedar has no null; use `has` in policies)
//
// Empty input yields an empty record. A top level that is not an object, a
// document past the limits, or invalid JSON is an error.
func ArgsToRecord(raw json.RawMessage) (cedar.Record, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return cedar.NewRecord(nil), nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return cedar.Record{}, fmt.Errorf("%w: %v", ErrArgs, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return cedar.Record{}, fmt.Errorf("%w: trailing data after the arguments object", ErrArgs)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return cedar.Record{}, fmt.Errorf("%w: arguments must be a JSON object", ErrArgs)
	}
	budget := maxArgValues
	val, err := toValue(obj, 1, &budget)
	if err != nil {
		return cedar.Record{}, err
	}
	return val.(cedar.Record), nil
}

func toValue(v any, depth int, budget *int) (cedar.Value, error) {
	if depth > maxArgDepth {
		return nil, fmt.Errorf("%w: nested deeper than %d levels", ErrArgs, maxArgDepth)
	}
	if *budget--; *budget < 0 {
		return nil, fmt.Errorf("%w: more than %d values", ErrArgs, maxArgValues)
	}
	switch x := v.(type) {
	case string:
		return cedar.String(x), nil
	case bool:
		return cedar.Boolean(x), nil
	case json.Number:
		return numberValue(x), nil
	case []any:
		vals := make([]cedar.Value, 0, len(x))
		for _, e := range x {
			if e == nil {
				continue
			}
			cv, err := toValue(e, depth+1, budget)
			if err != nil {
				return nil, err
			}
			vals = append(vals, cv)
		}
		return cedar.NewSet(vals...), nil
	case map[string]any:
		m := make(cedar.RecordMap, len(x))
		for k, e := range x {
			if e == nil {
				continue
			}
			cv, err := toValue(e, depth+1, budget)
			if err != nil {
				return nil, err
			}
			m[cedar.String(k)] = cv
		}
		return cedar.NewRecord(m), nil
	default:
		return nil, fmt.Errorf("%w: unexpected JSON value %T", ErrArgs, v)
	}
}

func numberValue(n json.Number) cedar.Value {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return cedar.Long(i)
		}
		return cedar.String(s)
	}
	if d, err := cedar.ParseDecimal(s); err == nil {
		return d
	}
	return cedar.String(s)
}
