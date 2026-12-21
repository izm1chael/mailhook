// Package pdfjs statically deobfuscates the JavaScript subset used by PDF
// documents. It evaluates only whitelisted, side-effect-free string
// expressions; eval() is unwrapped textually up to a bounded depth and never
// executed.
package pdfjs

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits bounds one blob's analysis.
type Limits struct {
	Tokens           int
	Steps            int
	StringBytes      int
	TotalStringBytes int
	Array            int
	EvalDepth        int
}

// DefaultLimits returns the hard limits from the attachment-analysis design.
func DefaultLimits() Limits {
	return Limits{
		Tokens:           50000,
		Steps:            50000,
		StringBytes:      256 << 10,
		TotalStringBytes: 1 << 20,
		Array:            4096,
		EvalDepth:        5,
	}
}

// Result is the deobfuscation outcome for one blob.
type Result struct {
	Strings    []string // recovered string values, in discovery order
	Eval       bool
	EvalDepth  int
	Obfuscated int // whitelisted transform calls applied to constants
	Steps      int
	Truncated  bool
}

// ---- tokens ----

type tokKind uint8

const (
	tokEOF tokKind = iota
	tokIdent
	tokString
	tokNumber
	tokPunct
	tokRegex
)

type jsToken struct {
	kind tokKind
	text string
}

type jsLexer struct {
	src     string
	pos     int
	toks    []jsToken
	max     int
	prev    jsToken
	hasPrev bool
}

func lexJS(src string, max int) []jsToken {
	l := &jsLexer{src: src, max: max}
	for l.pos < len(l.src) && len(l.toks) < l.max {
		l.next()
	}
	return append(l.toks, jsToken{kind: tokEOF})
}

func (l *jsLexer) emit(k tokKind, text string) {
	t := jsToken{kind: k, text: text}
	l.toks = append(l.toks, t)
	l.prev, l.hasPrev = t, true
}

func (l *jsLexer) next() {
	c := l.src[l.pos]
	switch {
	case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
		l.pos++
	case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/':
		for l.pos < len(l.src) && l.src[l.pos] != '\n' {
			l.pos++
		}
	case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '*':
		l.pos += 2
		for l.pos+1 < len(l.src) && !(l.src[l.pos] == '*' && l.src[l.pos+1] == '/') {
			l.pos++
		}
		if l.pos+1 < len(l.src) {
			l.pos += 2
		}
	case c == '/' && l.regexAllowed():
		l.lexRegex()
	case c == '"' || c == '\'':
		l.lexString(c)
	case c >= '0' && c <= '9':
		l.lexNumber()
	case isJSIdentStart(c):
		l.lexIdent()
	default:
		l.lexPunct()
	}
}

func (l *jsLexer) regexAllowed() bool {
	if !l.hasPrev {
		return true
	}
	switch l.prev.kind {
	case tokIdent:
		switch l.prev.text {
		case "return", "typeof", "case", "in", "of", "new", "delete", "void", "instanceof":
			return true
		}
		return false
	case tokNumber, tokString, tokRegex:
		return false
	}
	switch l.prev.text {
	case "(", "[", "{", ",", ";", "=", ":", "!", "&", "|", "?", "+", "-", "*", "%", "<", ">", "==", "!=", "&&", "||":
		return true
	}
	return false
}

func (l *jsLexer) lexRegex() {
	start := l.pos
	l.pos++ // opening slash
	inClass := false
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\\' {
			l.pos += 2
			continue
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			l.pos++
			for l.pos < len(l.src) && isJSIdentPart(l.src[l.pos]) {
				l.pos++
			}
			break
		} else if c == '\n' {
			break
		}
		l.pos++
	}
	l.emit(tokRegex, l.src[start:l.pos])
}

func (l *jsLexer) lexString(quote byte) {
	l.pos++
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == quote {
			l.pos++
			break
		}
		if c == '\\' && l.pos+1 < len(l.src) {
			l.pos++
			e := l.src[l.pos]
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'v':
				b.WriteByte('\v')
			case '0':
				b.WriteByte(0)
			case 'x':
				if l.pos+2 < len(l.src) {
					if v, err := strconv.ParseUint(l.src[l.pos+1:l.pos+3], 16, 8); err == nil {
						b.WriteByte(byte(v))
						l.pos += 2
					}
				}
			case 'u':
				if l.pos+4 < len(l.src) {
					// A \uXXXX escape is exactly four hex digits, so parse it as a
					// 16-bit value: it always fits in a rune.
					if v, err := strconv.ParseUint(l.src[l.pos+1:l.pos+5], 16, 16); err == nil {
						b.WriteRune(rune(v))
						l.pos += 4
					}
				}
			default:
				b.WriteByte(e)
			}
			l.pos++
			continue
		}
		if c == '\n' {
			break
		}
		b.WriteByte(c)
		l.pos++
	}
	l.emit(tokString, b.String())
}

func (l *jsLexer) lexNumber() {
	start := l.pos
	if l.src[l.pos] == '0' && l.pos+1 < len(l.src) && (l.src[l.pos+1] == 'x' || l.src[l.pos+1] == 'X') {
		l.pos += 2
		for l.pos < len(l.src) && isHexDigit(l.src[l.pos]) {
			l.pos++
		}
		l.emit(tokNumber, l.src[start:l.pos])
		return
	}
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	if l.pos < len(l.src) && l.src[l.pos] == '.' {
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
	l.emit(tokNumber, l.src[start:l.pos])
}

func (l *jsLexer) lexIdent() {
	start := l.pos
	for l.pos < len(l.src) && isJSIdentPart(l.src[l.pos]) {
		l.pos++
	}
	l.emit(tokIdent, l.src[start:l.pos])
}

var jsPunct2 = []string{"==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "=>", "::"}

func (l *jsLexer) lexPunct() {
	if l.pos+1 < len(l.src) {
		two := l.src[l.pos : l.pos+2]
		for _, p := range jsPunct2 {
			if two == p {
				l.pos += 2
				l.emit(tokPunct, two)
				return
			}
		}
	}
	l.emit(tokPunct, string(l.src[l.pos]))
	l.pos++
}

func isJSIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// ---- values ----

type value struct {
	unknown bool
	str     string
	num     float64
	isNum   bool
	arr     []value
	isArr   bool
}

func unknownValue() value      { return value{unknown: true} }
func strValue(s string) value  { return value{str: s} }
func numValue(n float64) value { return value{num: n, isNum: true} }

func (v value) asString() (string, bool) {
	switch {
	case v.unknown:
		return "", false
	case v.isArr:
		return "", false
	case v.isNum:
		return formatJSNumber(v.num), true
	default:
		return v.str, true
	}
}

func formatJSNumber(n float64) string {
	if n == math.Trunc(n) && math.Abs(n) < 1e15 {
		return strconv.FormatInt(int64(n), 10)
	}
	return strconv.FormatFloat(n, 'g', -1, 64)
}

// ---- evaluator ----

type jsParser struct {
	toks []jsToken
	pos  int
}

func (p *jsParser) peek() jsToken { return p.toks[minInt(p.pos, len(p.toks)-1)] }

func (p *jsParser) next() jsToken {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *jsParser) accept(text string) bool {
	if p.peek().text == text {
		p.pos++
		return true
	}
	return false
}

// node types.
type nodeStr struct{ s string }
type nodeNum struct{ raw string }
type nodeIdent struct{ name string }
type nodeArray struct{ elems []any }
type nodeCall struct {
	callee any
	args   []any
}
type nodeMember struct {
	recv any
	name string
}
type nodeIndex struct {
	recv any
	idx  any
}
type nodeBinary struct {
	op   string
	l, r any
}
type nodeUnary struct {
	op string
	x  any
}

func parseJSExpr(p *jsParser) any {
	left := parseJSUnary(p)
	if left == nil {
		return nil
	}
	for {
		t := p.peek()
		if t.kind == tokPunct && (t.text == "+" || t.text == "-" || t.text == "*" || t.text == "/" || t.text == "%" || t.text == "==" || t.text == "!=") {
			p.next()
			right := parseJSUnary(p)
			if right == nil {
				return left
			}
			left = nodeBinary{op: t.text, l: left, r: right}
			continue
		}
		return left
	}
}

func parseJSUnary(p *jsParser) any {
	t := p.peek()
	if t.kind == tokPunct && (t.text == "!" || t.text == "-" || t.text == "+") {
		p.next()
		x := parseJSUnary(p)
		return nodeUnary{op: t.text, x: x}
	}
	return parseJSPostfix(p)
}

func parseJSPostfix(p *jsParser) any {
	base := parseJSPrimary(p)
	if base == nil {
		return nil
	}
	for {
		t := p.peek()
		if t.kind != tokPunct {
			return base
		}
		switch t.text {
		case "(":
			p.next()
			var args []any
			for {
				if p.peek().kind == tokEOF || p.accept(")") {
					break
				}
				if p.accept(",") {
					continue
				}
				e := parseJSExpr(p)
				if e == nil {
					p.next()
					continue
				}
				args = append(args, e)
				if len(args) >= 64 {
					for p.peek().kind != tokEOF && p.peek().text != ")" {
						p.next()
					}
					p.accept(")")
					break
				}
			}
			base = nodeCall{callee: base, args: args}
		case ".":
			p.next()
			name := p.next()
			base = nodeMember{recv: base, name: name.text}
		case "[":
			p.next()
			idx := parseJSExpr(p)
			p.accept("]")
			base = nodeIndex{recv: base, idx: idx}
		default:
			return base
		}
	}
}

func parseJSPrimary(p *jsParser) any {
	t := p.peek()
	switch t.kind {
	case tokString:
		p.next()
		return nodeStr{s: t.text}
	case tokNumber:
		p.next()
		return nodeNum{raw: t.text}
	case tokIdent:
		p.next()
		return nodeIdent{name: t.text}
	case tokPunct:
		switch t.text {
		case "(":
			p.next()
			e := parseJSExpr(p)
			p.accept(")")
			return e
		case "[":
			p.next()
			var elems []any
			for {
				if p.peek().kind == tokEOF || p.accept("]") {
					break
				}
				if p.accept(",") {
					continue
				}
				e := parseJSExpr(p)
				if e == nil {
					p.next()
					continue
				}
				elems = append(elems, e)
			}
			return nodeArray{elems: elems}
		}
	}
	return nil
}

// analyzer evaluates expressions under the limits.
type analyzer struct {
	limits     Limits
	env        map[string]value
	strings    []string
	seen       map[string]struct{}
	steps      int
	strBytes   int
	obfuscated int
	sawEval    bool
	evalDepth  int
	truncated  bool
}

func newAnalyzer(limits Limits) *analyzer {
	return &analyzer{limits: limits, env: make(map[string]value), seen: make(map[string]struct{})}
}

// Analyze deobfuscates one JavaScript blob.
func Analyze(src string, limits Limits) Result {
	a := newAnalyzer(limits)
	if limits.Tokens <= 0 {
		limits = DefaultLimits()
		a.limits = limits
	}
	if len(src) > limits.StringBytes*4 {
		src = src[:limits.StringBytes*4]
		a.truncated = true
	}
	a.runSource(src, 0)
	res := Result{
		Strings:    a.strings,
		Eval:       a.sawEval,
		EvalDepth:  a.evalDepth,
		Obfuscated: a.obfuscated,
		Steps:      a.steps,
		Truncated:  a.truncated,
	}
	return res
}

func (a *analyzer) exhausted() bool {
	if a.steps >= a.limits.Steps {
		a.truncated = true
		return true
	}
	return false
}

func (a *analyzer) recordString(s string) {
	if s == "" {
		return
	}
	if len(s) > a.limits.StringBytes {
		s = s[:a.limits.StringBytes]
		a.truncated = true
	}
	if a.strBytes+len(s) > a.limits.TotalStringBytes {
		a.truncated = true
		return
	}
	if _, ok := a.seen[s]; ok {
		return
	}
	if len(a.seen) >= 512 {
		a.truncated = true
		return
	}
	a.seen[s] = struct{}{}
	a.strBytes += len(s)
	a.strings = append(a.strings, s)
}

func (a *analyzer) runSource(src string, depth int) {
	toks := lexJS(src, a.limits.Tokens)
	p := &jsParser{toks: toks}
	for p.peek().kind != tokEOF && !a.exhausted() {
		t := p.peek()
		if t.kind == tokPunct {
			switch t.text {
			case ";", "{", "}":
				p.next()
				continue
			}
		}
		// var/let/const name = expr
		if t.kind == tokIdent && (t.text == "var" || t.text == "let" || t.text == "const") {
			p.next()
			if name := p.next(); name.kind == tokIdent {
				if p.accept("=") {
					a.env[name.text] = a.eval(parseJSExpr(p), depth)
				}
			}
			continue
		}
		// name = expr
		if t.kind == tokIdent && p.toks[minInt(p.pos+1, len(p.toks)-1)].text == "=" {
			name := p.next()
			p.next()
			a.env[name.text] = a.eval(parseJSExpr(p), depth)
			continue
		}
		e := parseJSExpr(p)
		if e == nil {
			p.next()
			continue
		}
		a.eval(e, depth)
	}
}

func (a *analyzer) eval(n any, depth int) value {
	if n == nil || a.exhausted() {
		return unknownValue()
	}
	a.steps++
	switch x := n.(type) {
	case nodeStr:
		a.recordString(x.s)
		return strValue(x.s)
	case nodeNum:
		if v, err := strconv.ParseFloat(x.raw, 64); err == nil {
			return numValue(v)
		}
		if strings.HasPrefix(x.raw, "0x") || strings.HasPrefix(x.raw, "0X") {
			if v, err := strconv.ParseInt(x.raw[2:], 16, 64); err == nil {
				// Numeric values are only used as indexes and char codes;
				// bound them to the 32-bit range so later int conversions
				// are exact on all architectures.
				if v > math.MaxInt32 {
					return unknownValue()
				}
				if v < math.MinInt32 {
					return unknownValue()
				}
				return numValue(float64(v))
			}
		}
		return unknownValue()
	case nodeIdent:
		if v, ok := a.env[x.name]; ok {
			return v
		}
		return unknownValue()
	case nodeArray:
		arr := make([]value, 0, len(x.elems))
		for _, e := range x.elems {
			if len(arr) >= a.limits.Array {
				a.truncated = true
				break
			}
			arr = append(arr, a.eval(e, depth))
		}
		return value{isArr: true, arr: arr}
	case nodeUnary:
		v := a.eval(x.x, depth)
		switch x.op {
		case "!":
			if s, ok := v.asString(); ok {
				return numValue(boolToNum(s == "" || s == "0" || s == "false"))
			}
		case "-":
			if v.isNum {
				return numValue(-v.num)
			}
		case "+":
			return v
		}
		return unknownValue()
	case nodeBinary:
		l := a.eval(x.l, depth)
		r := a.eval(x.r, depth)
		v := binaryJS(x.op, l, r)
		if s, ok := v.asString(); ok {
			a.recordString(s)
		}
		return v
	case nodeIndex:
		recv := a.eval(x.recv, depth)
		idx := a.eval(x.idx, depth)
		v := indexValue(recv, idx)
		if s, ok := v.asString(); ok {
			a.recordString(s)
		}
		return v
	case nodeMember:
		recv := a.eval(x.recv, depth)
		return a.memberValue(recv, x.name, depth)
	case nodeCall:
		return a.evalCall(x, depth)
	}
	return unknownValue()
}

func boolToNum(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func binaryJS(op string, l, r value) value {
	ls, lok := l.asString()
	rs, rok := r.asString()
	switch op {
	case "+":
		if lok && rok {
			// Numeric addition when both sides are numbers, concatenation
			// otherwise (matching JS).
			if l.isNum && r.isNum {
				return numValue(l.num + r.num)
			}
			return strValue(ls + rs)
		}
		return unknownValue()
	case "-", "*", "/", "%":
		if l.isNum && r.isNum {
			switch op {
			case "-":
				return numValue(l.num - r.num)
			case "*":
				return numValue(l.num * r.num)
			case "/":
				if r.num != 0 {
					return numValue(l.num / r.num)
				}
			case "%":
				if r.num != 0 {
					return numValue(math.Mod(l.num, r.num))
				}
			}
		}
		if lok && rok {
			ln, e1 := strconv.ParseFloat(ls, 64)
			rn, e2 := strconv.ParseFloat(rs, 64)
			if e1 == nil && e2 == nil {
				switch op {
				case "-":
					return numValue(ln - rn)
				case "*":
					return numValue(ln * rn)
				}
			}
		}
		return unknownValue()
	case "==":
		if lok && rok {
			return numValue(boolToNum(ls == rs))
		}
	case "!=":
		if lok && rok {
			return numValue(boolToNum(ls != rs))
		}
	}
	return unknownValue()
}

func indexValue(recv, idx value) value {
	if recv.isArr {
		if n, ok := idx.asString(); ok {
			if i, err := strconv.Atoi(n); err == nil && i >= 0 && i < len(recv.arr) {
				return recv.arr[i]
			}
		}
		return unknownValue()
	}
	if s, ok := recv.asString(); ok {
		if n, ok := idx.asString(); ok {
			if i, err := strconv.Atoi(n); err == nil && i >= 0 && i < len(s) {
				return strValue(string(s[i]))
			}
		}
	}
	return unknownValue()
}

func (a *analyzer) memberValue(recv value, name string, depth int) value {
	// Method references are values only so that the following call node can
	// classify them; encode as "recv::method" in a string.
	if s, ok := recv.asString(); ok {
		return strValue(s + "::" + name)
	}
	if recv.isArr {
		return strValue("array::" + name)
	}
	return unknownValue()
}

func (a *analyzer) evalCall(x nodeCall, depth int) value {
	switch callee := x.callee.(type) {
	case nodeIdent:
		args := make([]value, 0, len(x.args))
		for _, e := range x.args {
			args = append(args, a.eval(e, depth))
		}
		return a.callNamed(callee.name, args, depth)
	case nodeMember:
		if id, ok := callee.recv.(nodeIdent); ok && id.name == "String" && callee.name == "fromCharCode" {
			args := make([]value, 0, len(x.args))
			for _, e := range x.args {
				args = append(args, a.eval(e, depth))
			}
			return a.fromCharCode(args)
		}
		recv := a.eval(callee.recv, depth)
		args := make([]value, 0, len(x.args))
		for _, e := range x.args {
			args = append(args, a.eval(e, depth))
		}
		return a.callMember(recv, callee.name, args, depth)
	default:
		a.eval(x.callee, depth)
		for _, e := range x.args {
			a.eval(e, depth)
		}
		return unknownValue()
	}
}

func argString(args []value, i int) (string, bool) {
	if i >= len(args) {
		return "", false
	}
	return args[i].asString()
}

func argNum(args []value, i int) (float64, bool) {
	if i >= len(args) {
		return 0, false
	}
	if args[i].isNum {
		return args[i].num, true
	}
	if s, ok := args[i].asString(); ok {
		if n, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			return n, true
		}
	}
	return 0, false
}

func (a *analyzer) transform(n int) {
	a.obfuscated += n
}

func (a *analyzer) callNamed(name string, args []value, depth int) value {
	switch name {
	case "unescape", "decodeURIComponent", "decodeURI", "escape":
		if s, ok := argString(args, 0); ok {
			a.transform(1)
			var out string
			if name == "unescape" || name == "escape" {
				out = jsUnescape(s)
			} else {
				out = jsDecodeURIComponent(s)
			}
			a.recordString(out)
			return strValue(out)
		}
	case "atob":
		if s, ok := argString(args, 0); ok {
			a.transform(1)
			if b, err := base64Decode(s); err == nil {
				text := string(b)
				a.recordString(text)
				return strValue(text)
			}
		}
	case "parseInt":
		if s, ok := argString(args, 0); ok {
			radix := 10
			if n, ok := argNum(args, 1); ok {
				radix = int(n)
			}
			if radix < 2 || radix > 36 {
				radix = 10
			}
			a.transform(1)
			if n, err := strconv.ParseInt(strings.TrimSpace(s), radix, 64); err == nil {
				// Every use of a numeric value below is an index or a char
				// code; bound it to the 32-bit range so the later int
				// conversions are exact on all architectures.
				if n > math.MaxInt32 {
					return unknownValue()
				}
				if n < math.MinInt32 {
					return unknownValue()
				}
				return numValue(float64(n))
			}
		}
	case "parseFloat":
		if s, ok := argString(args, 0); ok {
			if n, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
				return numValue(n)
			}
		}
	case "String":
		if len(args) == 1 {
			if s, ok := args[0].asString(); ok {
				return strValue(s)
			}
		}
	case "Number":
		if n, ok := argNum(args, 0); ok {
			return numValue(n)
		}
	case "eval":
		a.sawEval = true
		if depth+1 > a.limits.EvalDepth {
			a.truncated = true
			return unknownValue()
		}
		if depth+1 > a.evalDepth {
			a.evalDepth = depth + 1
		}
		if s, ok := argString(args, 0); ok {
			a.runSource(s, depth+1)
			// The inner source's last expression value is not tracked; the
			// recovered strings are the product.
			return unknownValue()
		}
		return unknownValue()
	case "String.fromCharCode":
		return a.fromCharCode(args)
	}
	return unknownValue()
}

// fromCharCode builds a string from numeric code units.
func (a *analyzer) fromCharCode(args []value) value {
	var b strings.Builder
	for _, arg := range args {
		if n, ok := argNum([]value{arg}, 0); ok {
			r := rune(int(n) & 0xFFFF)
			if utf8.ValidRune(r) {
				b.WriteRune(r)
			}
		}
	}
	a.transform(1)
	a.recordString(b.String())
	return strValue(b.String())
}

func (a *analyzer) callMember(recv value, name string, args []value, depth int) value {
	if recv.isArr {
		return a.applyArrayMethod(recv, name, args)
	}
	if s, ok := recv.asString(); ok {
		// Values read through memberValue carry a "base::method" marker; a
		// direct call carries the base string itself.
		base, method := s, name
		if b, m, found := strings.Cut(s, "::"); found {
			base, method = b, m
		}
		if method == name {
			return a.applyStringMethod(base, name, args)
		}
	}
	return unknownValue()
}

func (a *analyzer) applyStringMethod(s, name string, args []value) value {
	switch name {
	case "replace":
		if find, ok := argString(args, 0); ok {
			if repl, ok := argString(args, 1); ok {
				a.transform(1)
				out := strings.Replace(s, find, repl, 1)
				a.recordString(out)
				return strValue(out)
			}
		}
	case "split":
		sep, _ := argString(args, 0)
		parts := strings.Split(s, sep)
		if len(parts) > a.limits.Array {
			parts = parts[:a.limits.Array]
			a.truncated = true
		}
		arr := make([]value, 0, len(parts))
		for _, p := range parts {
			arr = append(arr, strValue(p))
		}
		a.transform(1)
		return value{isArr: true, arr: arr}
	case "concat":
		out := s
		for _, arg := range args {
			if p, ok := arg.asString(); ok {
				out += p
			}
		}
		return strValue(out)
	case "substring", "substr", "slice":
		start, ok := argNum(args, 0)
		if !ok {
			return unknownValue()
		}
		if name == "slice" && start < 0 {
			start = float64(len(s)) + start
		}
		if start < 0 {
			start = 0
		}
		if start > float64(len(s)) {
			start = float64(len(s))
		}
		end := float64(len(s))
		if n, ok := argNum(args, 1); ok {
			if name == "substr" {
				end = start + n
			} else {
				end = n
				if name == "slice" && end < 0 {
					end = float64(len(s)) + end
				}
			}
		}
		if end < start {
			end = start
		}
		if end > float64(len(s)) {
			end = float64(len(s))
		}
		out := s[int(start):int(end)]
		a.recordString(out)
		return strValue(out)
	case "charAt":
		if n, ok := argNum(args, 0); ok && int(n) >= 0 && int(n) < len(s) {
			return strValue(string(s[int(n)]))
		}
	case "charCodeAt":
		if n, ok := argNum(args, 0); ok && int(n) >= 0 && int(n) < len(s) {
			return numValue(float64(s[int(n)]))
		}
	case "indexOf":
		if needle, ok := argString(args, 0); ok {
			return numValue(float64(strings.Index(s, needle)))
		}
	case "toLowerCase":
		return strValue(strings.ToLower(s))
	case "toUpperCase":
		return strValue(strings.ToUpper(s))
	case "toString":
		return strValue(s)
	}
	return unknownValue()
}

func (a *analyzer) applyArrayMethod(arr value, name string, args []value) value {
	switch name {
	case "join":
		sep, _ := argString(args, 0)
		parts := make([]string, 0, len(arr.arr))
		for _, el := range arr.arr {
			if s, ok := el.asString(); ok {
				parts = append(parts, s)
			}
		}
		out := strings.Join(parts, sep)
		a.transform(1)
		a.recordString(out)
		return strValue(out)
	case "reverse":
		out := make([]value, len(arr.arr))
		for i := range arr.arr {
			out[len(arr.arr)-1-i] = arr.arr[i]
		}
		a.transform(1)
		return value{isArr: true, arr: out}
	case "slice":
		start := 0
		if n, ok := argNum(args, 0); ok {
			start = int(n)
		}
		if start < 0 {
			start = 0
		}
		if start > len(arr.arr) {
			start = len(arr.arr)
		}
		return value{isArr: true, arr: arr.arr[start:]}
	}
	return unknownValue()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
