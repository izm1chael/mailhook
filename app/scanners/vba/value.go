package vba

import (
	"strconv"
	"strings"
)

// Limits bounds one module's interpretation. The defaults are the hard limits
// from the attachment-analysis design.
type Limits struct {
	Tokens           int // lexical tokens per module
	Steps            int // executed statements per module
	Strings          int // string values produced per module
	StringBytes      int // bytes per produced string
	TotalStringBytes int // bytes across all produced strings
	Array            int // elements per array value
	Depth            int // user-function call depth
	Loops            int // loop iterations per module
	Vars             int // variables across all scopes
}

// DefaultLimits returns the hard interpreter limits.
func DefaultLimits() Limits {
	return Limits{
		Tokens:           200000,
		Steps:            500000,
		Strings:          4096,
		StringBytes:      64 << 10,
		TotalStringBytes: 4 << 20,
		Array:            10000,
		Depth:            8,
		Loops:            10000,
		Vars:             512,
	}
}

// maxConsts is the lattice width: a value is either Unknown or holds at most
// this many concrete constants.
const maxConsts = 4

// Value is one element of the abstract value lattice: Unknown (top), a set of
// at most maxConsts concrete strings, or an array of values. Encoded records
// provenance: the value was produced by (or looks like) base64/hex data.
type Value struct {
	Unknown bool
	Consts  []string
	Array   []Value
	IsArray bool
	Encoded bool
}

// unknownValue is the lattice top.
func unknownValue() Value { return Value{Unknown: true} }

// constant builds a single-constant value.
func constant(s string) Value { return Value{Consts: []string{s}} }

// joinValues merges two values on control-flow edges. Both branches must be
// known for a constant result; different constants are unioned up to the
// lattice width, beyond which the value degrades to Unknown.
func joinValues(a, b Value) Value {
	if a.Unknown || b.Unknown {
		return unknownValue()
	}
	if a.IsArray || b.IsArray {
		return unknownValue()
	}
	out := Value{Consts: append([]string(nil), a.Consts...), Encoded: a.Encoded || b.Encoded}
	for _, s := range b.Consts {
		if !containsString(out.Consts, s) {
			if len(out.Consts) >= maxConsts {
				return unknownValue()
			}
			out.Consts = append(out.Consts, s)
		}
	}
	return out
}

// single returns the value when it is exactly one known constant.
func (v Value) single() (string, bool) {
	if v.Unknown || v.IsArray || len(v.Consts) != 1 {
		return "", false
	}
	return v.Consts[0], true
}

// numeric returns the value as an integer when exactly one constant parses as
// a number.
func (v Value) numeric() (int64, bool) {
	s, ok := v.single()
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 0, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// boolean interprets a constant as a VBA condition. ok is false for Unknown.
func (v Value) boolean() (truth, ok bool) {
	s, single := v.single()
	if !single {
		return false, false
	}
	if strings.EqualFold(s, "true") {
		return true, true
	}
	if strings.EqualFold(s, "false") || s == "" {
		return false, true
	}
	if n, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
		return n != 0, true
	}
	return true, true
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
