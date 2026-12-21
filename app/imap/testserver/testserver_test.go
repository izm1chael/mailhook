package testserver

import "testing"

func TestLiteralLength(t *testing.T) {
	cases := []struct {
		line string
		want int
		ok   bool
	}{
		{"A1 FETCH 1 BODY[] {42}\r\n", 42, true},
		{"A1 FETCH 1 BODY[] {42+}\r\n", 42, true},
		{"A1 FETCH 1 BODY[] {0}\r\n", 0, true},
		{"A1 NOOP\r\n", 0, false},
		{"A1 FETCH 1 BODY[] {-1}\r\n", 0, false},
		{"A1 FETCH 1 BODY[] {9223372036854775808}\r\n", 0, false}, // > MaxInt64
		{"A1 FETCH 1 BODY[] {abc}\r\n", 0, false},
	}
	for _, tc := range cases {
		got, ok := literalLength(tc.line)
		if got != tc.want || ok != tc.ok {
			t.Errorf("literalLength(%q) = %d, %v, want %d, %v", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}
