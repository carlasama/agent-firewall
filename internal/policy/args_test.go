package policy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	cedar "github.com/cedar-policy/cedar-go"
)

func TestArgsToRecordNumbers(t *testing.T) {
	r, err := ArgsToRecord(json.RawMessage(`{"i":42,"neg":-7,"big":123456789012345678901234,"d":1.25,"long_frac":0.123456,"exp":1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	get := func(k string) cedar.Value { v, _ := r.Get(cedar.String(k)); return v }
	if get("i") != cedar.Long(42) || get("neg") != cedar.Long(-7) {
		t.Errorf("integers: %v %v", get("i"), get("neg"))
	}
	if get("big") != cedar.String("123456789012345678901234") {
		t.Errorf("overflowing integer should become a string, got %#v", get("big"))
	}
	if _, ok := get("d").(cedar.Decimal); !ok {
		t.Errorf("1.25 should be a decimal, got %#v", get("d"))
	}
	if get("long_frac") != cedar.String("0.123456") {
		t.Errorf("more than 4 decimal places should become a string, got %#v", get("long_frac"))
	}
	if get("exp") != cedar.String("1e3") {
		t.Errorf("exponent form should become a string, got %#v", get("exp"))
	}
}

func TestArgsToRecordLimits(t *testing.T) {
	deep := strings.Repeat(`{"a":`, maxArgDepth+1) + `1` + strings.Repeat(`}`, maxArgDepth+1)
	if _, err := ArgsToRecord(json.RawMessage(deep)); !errors.Is(err, ErrArgs) {
		t.Errorf("deep nesting: err = %v", err)
	}
	ok := strings.Repeat(`{"a":`, maxArgDepth-1) + `1` + strings.Repeat(`}`, maxArgDepth-1)
	if _, err := ArgsToRecord(json.RawMessage(ok)); err != nil {
		t.Errorf("nesting at the limit: %v", err)
	}

	var b strings.Builder
	b.WriteString(`{"xs":[`)
	for i := range maxArgValues + 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('1')
	}
	b.WriteString(`]}`)
	if _, err := ArgsToRecord(json.RawMessage(b.String())); !errors.Is(err, ErrArgs) {
		t.Errorf("too many values: err = %v", err)
	}
}

func TestArgsToRecordNullsDropped(t *testing.T) {
	r, err := ArgsToRecord(json.RawMessage(`{"a":null,"b":[null,"x"],"c":{"d":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Get("a"); ok {
		t.Error("null key kept")
	}
	if b, _ := r.Get("b"); b.(cedar.Set).Len() != 1 {
		t.Errorf("null kept in set: %v", b)
	}
}
