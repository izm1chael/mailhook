// Package vba implements a bounded abstract interpreter for Visual Basic for
// Applications macro source. It never executes macro code: the interpreter
// only tracks a small lattice of constant strings (plus unknown values) so
// that behaviour such as download-and-execute chains can be recognised
// statically. Every loop, call and allocation is capped.
package vba

import "strings"

// tokKind classifies a lexical token.
type tokKind uint8

const (
	tokEOF tokKind = iota
	tokNewline
	tokIdent
	tokNumber
	tokString
	tokOp
)

// token is one lexical unit. text is the decoded value for strings, the
// canonical decimal representation for hex/octal numbers, and the raw
// spelling otherwise.
type token struct {
	kind tokKind
	text string
	line int
}

// lexer turns VBA source into tokens. It is deliberately tolerant: malformed
// constructs become operator tokens instead of errors, so the parser always
// has a bounded stream to work on.
type lexer struct {
	src      string
	pos      int
	line     int
	max      int
	tokens   []token
	overflow bool
}

// lex tokenises src, emitting at most max tokens. A truncated stream is still
// valid for the permissive parser.
func lex(src string, max int) []token {
	l := &lexer{src: src, line: 1, max: max}
	if max <= 0 {
		return []token{{kind: tokEOF, line: 1}}
	}
	for l.pos < len(l.src) {
		if len(l.tokens) >= l.max-1 {
			l.overflow = true
			break
		}
		l.next()
	}
	l.tokens = append(l.tokens, token{kind: tokEOF, line: l.line})
	return l.tokens
}

func (l *lexer) emit(k tokKind, text string, line int) {
	l.tokens = append(l.tokens, token{kind: k, text: text, line: line})
}

func (l *lexer) next() {
	c := l.src[l.pos]
	switch {
	case c == ' ' || c == '\t' || c == '\f' || c == '\v':
		l.pos++
	case c == '\r':
		l.pos++
		if l.pos < len(l.src) && l.src[l.pos] == '\n' {
			l.pos++
		}
		l.emit(tokNewline, "\n", l.line)
		l.line++
	case c == '\n':
		l.pos++
		l.emit(tokNewline, "\n", l.line)
		l.line++
	case c == ':':
		l.pos++
		l.emit(tokNewline, ":", l.line)
	case c == '\'':
		l.skipLineComment()
	case c == '_' && l.continuation():
		l.skipContinuation()
	case c == '"':
		l.lexString()
	case c == '&' && l.pos+1 < len(l.src) && (l.src[l.pos+1] == 'H' || l.src[l.pos+1] == 'h' || l.src[l.pos+1] == 'O' || l.src[l.pos+1] == 'o'):
		l.lexRadixNumber()
	case c >= '0' && c <= '9':
		l.lexNumber()
	case c == '[':
		l.lexBracketIdent()
	case isIdentStart(c):
		l.lexIdent()
	case c == '#':
		l.lexDateLiteral()
	default:
		l.lexOp()
	}
}

func (l *lexer) skipLineComment() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
		l.pos++
	}
}

// continuation reports whether the underscore at pos is a line-continuation
// marker: only whitespace (and an optional trailing comment) may follow it
// before the end of the line.
func (l *lexer) continuation() bool {
	i := l.pos + 1
	for i < len(l.src) && (l.src[i] == ' ' || l.src[i] == '\t') {
		i++
	}
	if i < len(l.src) && l.src[i] == '\'' {
		for i < len(l.src) && l.src[i] != '\n' && l.src[i] != '\r' {
			i++
		}
	}
	return i >= len(l.src) || l.src[i] == '\n' || l.src[i] == '\r'
}

func (l *lexer) skipContinuation() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
		l.pos++
	}
	for l.pos < len(l.src) && (l.src[l.pos] == '\n' || l.src[l.pos] == '\r') {
		if l.src[l.pos] == '\n' {
			l.line++
		}
		l.pos++
	}
}

// maxStringLiteral caps one decoded string literal (64 KiB).
const maxStringLiteral = 64 << 10

func (l *lexer) lexString() {
	line := l.line
	l.pos++ // opening quote
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '"' {
			if l.pos+1 < len(l.src) && l.src[l.pos+1] == '"' {
				if b.Len() < maxStringLiteral {
					b.WriteByte('"')
				}
				l.pos += 2
				continue
			}
			l.pos++
			break
		}
		if c == '\n' || c == '\r' {
			break // unterminated literal: end at the line break
		}
		if b.Len() < maxStringLiteral {
			b.WriteByte(c)
		}
		l.pos++
	}
	l.emit(tokString, b.String(), line)
}

func (l *lexer) lexRadixNumber() {
	line := l.line
	base := uint64(16)
	if l.src[l.pos+1] == 'O' || l.src[l.pos+1] == 'o' {
		base = 8
	}
	l.pos += 2
	var v uint64
	digits := 0
	for l.pos < len(l.src) {
		d, ok := digitVal(l.src[l.pos], base)
		if !ok {
			break
		}
		if digits < 16 {
			v = v*base + uint64(d)
		}
		digits++
		l.pos++
	}
	l.consumeNumberSuffix()
	if digits == 0 {
		l.emit(tokOp, "&", line)
		return
	}
	l.emit(tokNumber, strconvUint(v), line)
}

func (l *lexer) lexNumber() {
	line := l.line
	start := l.pos
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	if l.pos < len(l.src) && l.src[l.pos] == '.' && l.pos+1 < len(l.src) && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' {
		l.pos++
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
	}
	if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
		j := l.pos + 1
		if j < len(l.src) && (l.src[j] == '+' || l.src[j] == '-') {
			j++
		}
		if j < len(l.src) && l.src[j] >= '0' && l.src[j] <= '9' {
			l.pos = j
			for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
				l.pos++
			}
		}
	}
	l.consumeNumberSuffix()
	l.emit(tokNumber, l.src[start:l.pos], line)
}

func (l *lexer) consumeNumberSuffix() {
	if l.pos < len(l.src) {
		switch l.src[l.pos] {
		case '%', '!', '#', '@', '^':
			l.pos++
		}
	}
}

func (l *lexer) lexDateLiteral() {
	line := l.line
	l.pos++
	start := l.pos
	for l.pos < len(l.src) && l.src[l.pos] != '#' && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
		l.pos++
	}
	text := l.src[start:l.pos]
	if l.pos < len(l.src) && l.src[l.pos] == '#' {
		l.pos++
	}
	l.emit(tokNumber, text, line)
}

func (l *lexer) lexBracketIdent() {
	line := l.line
	l.pos++
	start := l.pos
	for l.pos < len(l.src) && l.src[l.pos] != ']' && l.src[l.pos] != '\n' && l.src[l.pos] != '\r' {
		l.pos++
	}
	text := l.src[start:l.pos]
	if l.pos < len(l.src) && l.src[l.pos] == ']' {
		l.pos++
	}
	l.emit(tokIdent, text, line)
}

func (l *lexer) lexIdent() {
	line := l.line
	start := l.pos
	for l.pos < len(l.src) && isIdentPart(l.src[l.pos]) {
		l.pos++
	}
	word := l.src[start:l.pos]
	// "Rem" starts a comment only at the beginning of a statement.
	if strings.EqualFold(word, "rem") && l.atStatementStart() {
		l.skipLineComment()
		return
	}
	l.emit(tokIdent, word, line)
}

func (l *lexer) atStatementStart() bool {
	if len(l.tokens) == 0 {
		return true
	}
	last := l.tokens[len(l.tokens)-1]
	return last.kind == tokNewline
}

func (l *lexer) lexOp() {
	line := l.line
	if l.pos+1 < len(l.src) {
		two := l.src[l.pos : l.pos+2]
		switch two {
		case "<=", ">=", "<>", "=<", "=>", ":=", "==":
			l.pos += 2
			l.emit(tokOp, two, line)
			return
		}
	}
	l.emit(tokOp, string(l.src[l.pos]), line)
	l.pos++
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

func digitVal(c byte, base uint64) (int, bool) {
	var v int
	switch {
	case c >= '0' && c <= '9':
		v = int(c - '0')
	case c >= 'a' && c <= 'f':
		v = int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		v = int(c-'A') + 10
	default:
		return 0, false
	}
	if uint64(v) >= base {
		return 0, false
	}
	return v, true
}

func strconvUint(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
