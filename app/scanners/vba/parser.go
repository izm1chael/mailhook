package vba

import "strings"

// ---- AST ----

type proc struct {
	name   string
	params []string
	body   []any
	line   int
}

type exprLit struct{ v Value }
type exprVar struct{ name string }
type exprMember struct {
	recv any
	name string
}
type exprCall struct {
	callee any
	args   []any
}
type exprIndex struct {
	recv any
	args []any
}
type exprUnary struct {
	op string
	x  any
}
type exprBinary struct {
	op   string
	l, r any
}
type exprArray struct{ elems []any }

type stmtBase struct{ line int }

type stmtAssign struct {
	stmtBase
	target any
	value  any
}
type stmtDecl struct {
	stmtBase
	names  []string
	values []any
}
type stmtCall struct {
	stmtBase
	call any
}
type ifBranch struct {
	cond any
	body []any
}
type stmtIf struct {
	stmtBase
	branches []ifBranch
	elseBody []any
}
type stmtFor struct {
	stmtBase
	v        string
	from, to any
	step     any
	body     []any
}
type stmtForEach struct {
	stmtBase
	v    string
	iter any
	body []any
}
type stmtDo struct {
	stmtBase
	preCond   any
	preUntil  bool
	postCond  any
	postUntil bool
	body      []any
}
type stmtWhile struct {
	stmtBase
	cond any
	body []any
}
type stmtWith struct {
	stmtBase
	recv any
	body []any
}
type selectCase struct {
	values []any
	isElse bool
	body   []any
}
type stmtSelect struct {
	stmtBase
	subject  any
	cases    []selectCase
	elseBody []any
}
type stmtExit struct {
	stmtBase
	kind string
}
type stmtGoto struct{ stmtBase }
type stmtOnError struct {
	stmtBase
	resumeNext bool
}
type stmtRaw struct {
	stmtBase
	exprs []any
}

// ---- parser ----

// maxArgs bounds the arguments parsed for one call.
const maxArgs = 64

type parser struct {
	toks      []token
	pos       int
	procs     map[string]*proc
	procOrder []*proc
}

func newParser(toks []token) *parser {
	return &parser{toks: toks, procs: make(map[string]*proc)}
}

func (p *parser) peek() token { return p.peekN(0) }

func (p *parser) peekN(n int) token {
	if p.pos+n >= len(p.toks) {
		return token{kind: tokEOF}
	}
	return p.toks[p.pos+n]
}

func (p *parser) next() token {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *parser) atEOF() bool { return p.peek().kind == tokEOF }

func (p *parser) skipNewlines() {
	for p.peek().kind == tokNewline {
		p.pos++
	}
}

func (p *parser) atLineEnd() bool {
	k := p.peek().kind
	return k == tokNewline || k == tokEOF
}

func (p *parser) skipLine() {
	for !p.atLineEnd() {
		p.pos++
	}
	if p.peek().kind == tokNewline {
		p.pos++
	}
}

// word returns the lower-case spelling of the identifier at offset n, or "".
func (p *parser) word(n int) string {
	t := p.peekN(n)
	if t.kind != tokIdent {
		return ""
	}
	return strings.ToLower(t.text)
}

func (p *parser) acceptWord(w string) bool {
	if p.word(0) == strings.ToLower(w) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) acceptOp(op string) bool {
	t := p.peek()
	if t.kind == tokOp && t.text == op {
		p.pos++
		return true
	}
	return false
}

func (p *parser) acceptIdent() (string, bool) {
	t := p.peek()
	if t.kind != tokIdent {
		return "", false
	}
	p.pos++
	return t.text, true
}

// peekStop reports the stop phrase at the cursor (for example "end if" or
// "next") and how many tokens it spans.
func (p *parser) peekStop(stops map[string]bool) (string, int) {
	if len(stops) == 0 {
		return "", 0
	}
	if w1, w2 := p.word(0), p.word(1); w1 != "" && w2 != "" {
		phrase := w1 + " " + w2
		if stops[phrase] {
			return phrase, 2
		}
	}
	if w := p.word(0); w != "" && stops[w] {
		return w, 1
	}
	return "", 0
}

// parseBlock parses statements until one of the stop phrases is seen (and
// consumes it), EOF, or a hard parse failure. The returned stop is "" at EOF.
func (p *parser) parseBlock(stops map[string]bool) ([]any, string) {
	var body []any
	for {
		p.skipNewlines()
		if p.atEOF() {
			return body, "eof"
		}
		if phrase, n := p.peekStop(stops); phrase != "" {
			p.pos += n
			return body, phrase
		}
		start := p.pos
		st := p.parseStatement()
		if p.pos == start {
			p.pos++ // guarantee progress on unparsable input
		}
		if st != nil {
			body = append(body, st)
		}
		if len(body) > 100000 {
			return body, "limit"
		}
	}
}

// parseModule parses all procedures and module-level statements.
func (p *parser) parseModule() ([]any, map[string]*proc, []*proc) {
	top, _ := p.parseBlock(map[string]bool{"end sub": true, "end function": true, "end property": true})
	return top, p.procs, p.procOrder
}

func (p *parser) parseStatement() any {
	return p.parseStatementStopping(nil)
}

// parseStatementStopping is parseStatement with additional one-word stop
// words used for single-line If bodies.
func (p *parser) parseStatementStopping(stopWords map[string]bool) any {
	line := p.peek().line
	t := p.peek()
	if t.kind == tokNewline {
		p.pos++
		return nil
	}
	if t.kind == tokNumber && p.peekN(1).kind == tokNewline && p.peekN(1).text == ":" {
		p.pos += 2 // numeric label
		return nil
	}
	if t.kind != tokIdent {
		if t.kind == tokOp && t.text == "#" {
			p.skipLine()
			return nil
		}
		if st := p.parseAssignmentOrCall(stopWords); st != nil {
			return st
		}
		p.skipLine()
		return nil
	}

	kw := strings.ToLower(t.text)
	// Modifiers before a procedure, declare or const statement.
	if (kw == "public" || kw == "private" || kw == "friend" || kw == "static") &&
		(p.word(1) == "sub" || p.word(1) == "function" || p.word(1) == "property" ||
			p.word(1) == "declare" || p.word(1) == "const") {
		p.pos++
		return p.parseStatementStopping(stopWords)
	}
	switch kw {
	case "attribute", "option", "defint", "deflng", "defstr", "defbool", "defvar", "defdbl", "defsng", "defdate", "defobj":
		p.skipLine()
		return nil
	case "declare":
		p.skipLine()
		return nil
	case "sub", "function", "property":
		return p.parseProc(kw)
	case "dim", "static", "global", "redim", "private", "public":
		return p.parseDecl()
	case "const":
		return p.parseConst()
	case "if":
		return p.parseIf()
	case "for":
		return p.parseFor()
	case "do":
		return p.parseDo()
	case "while":
		return p.parseWhile()
	case "with":
		return p.parseWith()
	case "select":
		return p.parseSelect()
	case "exit":
		p.pos++
		kind := p.word(0)
		p.skipLine()
		return &stmtExit{stmtBase: stmtBase{line: line}, kind: kind}
	case "goto", "gosub", "return":
		p.skipLine()
		return &stmtGoto{stmtBase: stmtBase{line: line}}
	case "on":
		p.pos++
		if p.acceptWord("error") {
			if p.acceptWord("resume") {
				p.acceptWord("next")
				p.skipLine()
				return &stmtOnError{stmtBase: stmtBase{line: line}, resumeNext: true}
			}
			p.skipLine()
			return &stmtOnError{stmtBase: stmtBase{line: line}}
		}
		p.skipLine()
		return nil
	case "set", "let":
		p.pos++
		return p.parseAssignmentOrCall(stopWords)
	case "call":
		p.pos++
		callee := p.parsePostfixFrom(p.parsePrimary())
		var args []any
		if callee != nil {
			if c, ok := callee.(exprCall); ok {
				return &stmtCall{stmtBase: stmtBase{line: line}, call: c}
			}
			if p.acceptOp("(") {
				args = p.parseArgList(")")
			}
		}
		if callee == nil {
			p.skipLine()
			return nil
		}
		return &stmtCall{stmtBase: stmtBase{line: line}, call: exprCall{callee: callee, args: args}}
	case "type", "enum":
		for !p.atEOF() {
			if p.word(0) == "end" && p.word(1) == kw {
				p.pos += 2
				return nil
			}
			p.pos++
		}
		return nil
	case "else", "elseif", "end", "next", "loop", "wend", "case", "rem", "stop":
		p.skipLine()
		return nil
	}
	// A "name:" label: identifier followed by the colon newline token.
	if p.peekN(1).kind == tokNewline && p.peekN(1).text == ":" {
		p.pos += 2
		return nil
	}
	return p.parseAssignmentOrCall(stopWords)
}

func (p *parser) parseDecl() any {
	line := p.peek().line
	p.pos++ // keyword
	var names []string
	for {
		name, ok := p.acceptIdent()
		if !ok {
			break
		}
		names = append(names, name)
		if p.acceptOp("(") { // array bounds
			p.skipBalanced("(", ")")
		}
		if p.acceptWord("as") {
			for !p.atLineEnd() && !(p.peek().kind == tokOp && p.peek().text == ",") {
				p.pos++
			}
		}
		if p.acceptOp(",") {
			continue
		}
		break
	}
	p.skipLine()
	if len(names) == 0 {
		return nil
	}
	return &stmtDecl{stmtBase: stmtBase{line: line}, names: names}
}

func (p *parser) parseConst() any {
	line := p.peek().line
	p.pos++
	var names []string
	var values []any
	for {
		name, ok := p.acceptIdent()
		if !ok {
			break
		}
		names = append(names, name)
		if p.acceptOp("=") {
			values = append(values, p.parseExpr())
		} else {
			values = append(values, nil)
		}
		if p.acceptOp(",") {
			continue
		}
		break
	}
	p.skipLine()
	if len(names) == 0 {
		return nil
	}
	return &stmtDecl{stmtBase: stmtBase{line: line}, names: names, values: values}
}

func (p *parser) parseIf() any {
	line := p.peek().line
	p.pos++ // if
	cond := p.parseExpr()
	p.acceptWord("then")
	if !p.atLineEnd() {
		// Single-line If: one statement, optionally followed by Else.
		stops := map[string]bool{"else": true}
		thenStmt := p.parseStatementStopping(stops)
		branches := []ifBranch{{cond: cond, body: compact(thenStmt)}}
		var elseBody []any
		if p.acceptWord("else") {
			elseBody = compact(p.parseStatementStopping(nil))
		}
		p.skipLine()
		return &stmtIf{stmtBase: stmtBase{line: line}, branches: branches, elseBody: elseBody}
	}
	p.skipNewlines()

	var branches []ifBranch
	var elseBody []any
	cur := cond
	for {
		body, stop := p.parseBlock(map[string]bool{"elseif": true, "else": true, "end if": true})
		branches = append(branches, ifBranch{cond: cur, body: body})
		switch stop {
		case "elseif":
			cur = p.parseExpr()
			p.acceptWord("then")
			p.skipNewlines()
		case "else":
			p.skipNewlines()
			elseBody, _ = p.parseBlock(map[string]bool{"end if": true})
			return &stmtIf{stmtBase: stmtBase{line: line}, branches: branches, elseBody: elseBody}
		default:
			return &stmtIf{stmtBase: stmtBase{line: line}, branches: branches, elseBody: elseBody}
		}
	}
}

func compact(s any) []any {
	if s == nil {
		return nil
	}
	return []any{s}
}

func (p *parser) parseFor() any {
	line := p.peek().line
	p.pos++ // for
	if p.acceptWord("each") {
		v, _ := p.acceptIdent()
		p.acceptWord("in")
		iter := p.parseExpr()
		body, _ := p.parseBlock(map[string]bool{"next": true})
		p.skipOptionalNextVar()
		return &stmtForEach{stmtBase: stmtBase{line: line}, v: v, iter: iter, body: body}
	}
	v, _ := p.acceptIdent()
	if !p.acceptOp("=") {
		p.skipLine()
		return nil
	}
	from := p.parseExpr()
	if !p.acceptWord("to") {
		p.skipLine()
		return nil
	}
	to := p.parseExpr()
	var step any
	if p.acceptWord("step") {
		step = p.parseExpr()
	}
	body, _ := p.parseBlock(map[string]bool{"next": true})
	p.skipOptionalNextVar()
	return &stmtFor{stmtBase: stmtBase{line: line}, v: v, from: from, to: to, step: step, body: body}
}

func (p *parser) skipOptionalNextVar() {
	if p.peek().kind == tokIdent && !p.atLineEnd() {
		p.pos++
	}
}

func (p *parser) parseDo() any {
	line := p.peek().line
	p.pos++ // do
	var pre any
	preUntil := false
	if p.acceptWord("while") {
		pre = p.parseExpr()
	} else if p.acceptWord("until") {
		pre = p.parseExpr()
		preUntil = true
	}
	body, _ := p.parseBlock(map[string]bool{"loop": true})
	var post any
	postUntil := false
	if p.acceptWord("while") {
		post = p.parseExpr()
	} else if p.acceptWord("until") {
		post = p.parseExpr()
		postUntil = true
	}
	return &stmtDo{stmtBase: stmtBase{line: line}, preCond: pre, preUntil: preUntil, postCond: post, postUntil: postUntil, body: body}
}

func (p *parser) parseWhile() any {
	line := p.peek().line
	p.pos++
	cond := p.parseExpr()
	body, _ := p.parseBlock(map[string]bool{"wend": true})
	return &stmtWhile{stmtBase: stmtBase{line: line}, cond: cond, body: body}
}

func (p *parser) parseWith() any {
	line := p.peek().line
	p.pos++
	recv := p.parseExpr()
	body, _ := p.parseBlock(map[string]bool{"end with": true})
	return &stmtWith{stmtBase: stmtBase{line: line}, recv: recv, body: body}
}

func (p *parser) parseSelect() any {
	line := p.peek().line
	p.pos++
	p.acceptWord("case")
	subject := p.parseExpr()
	var cases []selectCase
	var elseBody []any
	needCase := true
	for {
		p.skipNewlines()
		if p.atEOF() {
			break
		}
		if p.word(0) == "end" && p.word(1) == "select" {
			p.pos += 2
			break
		}
		if needCase {
			if !p.acceptWord("case") {
				p.skipLine() // tolerate garbage between cases
				continue
			}
		}
		needCase = true
		if p.acceptWord("else") {
			elseBody, _ = p.parseBlock(map[string]bool{"end select": true})
			break
		}
		var values []any
		for {
			if e := p.parseExpr(); e != nil {
				values = append(values, e)
			}
			if !p.acceptOp(",") {
				break
			}
		}
		body, stop := p.parseBlock(map[string]bool{"case": true, "end select": true})
		cases = append(cases, selectCase{values: values, body: body})
		switch stop {
		case "end select":
			needCase = true
		case "case":
			// parseBlock consumed the keyword; the value list follows.
			needCase = false
		default:
			needCase = true
		}
	}
	return &stmtSelect{stmtBase: stmtBase{line: line}, subject: subject, cases: cases, elseBody: elseBody}
}

func (p *parser) parseProc(kind string) any {
	line := p.peek().line
	p.pos++ // sub/function/property
	if kind == "property" {
		if p.word(0) == "get" || p.word(0) == "let" || p.word(0) == "set" {
			p.pos++
		}
	}
	name, _ := p.acceptIdent()
	var params []string
	if p.acceptOp("(") {
		depth := 1
		expectParam := true
		for !p.atEOF() && depth > 0 {
			t := p.peek()
			switch {
			case t.kind == tokOp && t.text == "(":
				depth++
				p.pos++
			case t.kind == tokOp && t.text == ")":
				depth--
				p.pos++
			case t.kind == tokOp && t.text == ",":
				expectParam = true
				p.pos++
			case depth == 1 && expectParam && t.kind == tokIdent:
				w := strings.ToLower(t.text)
				switch w {
				case "optional", "byval", "byref", "paramarray":
					p.pos++
				default:
					params = append(params, t.text)
					expectParam = false
					p.pos++
				}
			default:
				p.pos++
			}
			if len(params) > 64 {
				break
			}
		}
	}
	p.skipLine()
	body, _ := p.parseBlock(map[string]bool{"end " + kind: true})
	np := &proc{name: name, params: params, body: body, line: line}
	key := strings.ToUpper(name)
	if name != "" {
		if _, exists := p.procs[key]; !exists {
			p.procs[key] = np
			p.procOrder = append(p.procOrder, np)
		}
	}
	return nil
}

// parseAssignmentOrCall parses `lvalue = expr` or a paren-less call.
func (p *parser) parseAssignmentOrCall(stopWords map[string]bool) any {
	line := p.peek().line
	start := p.pos
	lhs := p.parsePostfixFrom(p.parsePrimary())
	if lhs == nil {
		p.pos = start
		return nil
	}
	if p.peek().kind == tokOp && p.peek().text == "=" {
		p.pos++
		rhs := p.parseExpr()
		return &stmtAssign{stmtBase: stmtBase{line: line}, target: lhs, value: rhs}
	}
	// Call statement: `foo a, b` or `foo(a)`.
	if c, ok := lhs.(exprCall); ok {
		return &stmtCall{stmtBase: stmtBase{line: line}, call: c}
	}
	var args []any
	for !p.atLineEnd() {
		if stopWords != nil && p.peek().kind == tokIdent && stopWords[strings.ToLower(p.peek().text)] {
			break
		}
		if p.acceptOp(",") {
			continue
		}
		e := p.parseExpr()
		if e == nil {
			p.pos++
			continue
		}
		args = append(args, e)
		if len(args) >= maxArgs {
			break
		}
	}
	return &stmtCall{stmtBase: stmtBase{line: line}, call: exprCall{callee: lhs, args: args}}
}

// ---- expressions ----

var binaryPrecedence = map[string]int{
	"or": 1, "xor": 2, "and": 3,
	"=": 4, "<>": 4, "<": 4, ">": 4, "<=": 4, ">=": 4, "=<": 4, "=>": 4, "like": 4, "is": 4,
	"&": 5,
	"+": 6, "-": 6,
	"mod": 7, "\\": 7,
	"*": 8, "/": 8,
	"^": 9,
}

// parseExpr parses one expression. The parser naturally stops at statement
// keywords because they are not operators.
func (p *parser) parseExpr() any {
	return p.parseBinary(1)
}

func (p *parser) parseBinary(minPrec int) any {
	left := p.parseUnary()
	if left == nil {
		return nil
	}
	for {
		t := p.peek()
		var op string
		switch t.kind {
		case tokIdent:
			op = strings.ToLower(t.text)
		case tokOp:
			op = t.text
		default:
			return left
		}
		prec, ok := binaryPrecedence[op]
		if !ok || prec < minPrec {
			return left
		}
		p.pos++
		right := p.parseBinary(prec + 1)
		if right == nil {
			return left
		}
		left = exprBinary{op: op, l: left, r: right}
	}
}

func (p *parser) parseUnary() any {
	t := p.peek()
	if t.kind == tokIdent {
		switch strings.ToLower(t.text) {
		case "not":
			p.pos++
			return exprUnary{op: "not", x: p.parseUnary()}
		case "new":
			p.pos++
			return p.parsePostfixFrom(p.parsePrimary())
		}
	}
	if t.kind == tokOp && (t.text == "-" || t.text == "+") {
		p.pos++
		x := p.parseUnary()
		if x == nil {
			return exprLit{v: constant("0")}
		}
		if t.text == "-" {
			return exprUnary{op: "-", x: x}
		}
		return x
	}
	return p.parsePostfixFrom(p.parsePrimary())
}

func (p *parser) parsePrimary() any {
	t := p.peek()
	switch t.kind {
	case tokString:
		p.pos++
		return exprLit{v: constant(t.text)}
	case tokNumber:
		p.pos++
		return exprLit{v: constant(normalizeNumber(t.text))}
	case tokIdent:
		p.pos++
		switch strings.ToLower(t.text) {
		case "true":
			return exprLit{v: constant("true")}
		case "false":
			return exprLit{v: constant("false")}
		case "nothing", "null", "empty":
			return exprLit{v: constant("")}
		}
		return exprVar{name: t.text}
	case tokOp:
		switch t.text {
		case "(":
			p.pos++
			e := p.parseExpr()
			p.acceptOp(")")
			return e
		case ".":
			p.pos++
			if name, ok := p.acceptIdent(); ok {
				return exprMember{recv: nil, name: name}
			}
			return nil
		}
	}
	return nil
}

func (p *parser) parsePostfixFrom(base any) any {
	if base == nil {
		return nil
	}
	for {
		t := p.peek()
		if t.kind != tokOp {
			return base
		}
		switch t.text {
		case "(":
			p.pos++
			args := p.parseArgList(")")
			base = exprCall{callee: base, args: args}
		case ".":
			p.pos++
			name, ok := p.acceptIdent()
			if !ok {
				return base
			}
			base = exprMember{recv: base, name: name}
		case "!":
			p.pos++
			name, ok := p.acceptIdent()
			if !ok {
				return base
			}
			base = exprMember{recv: base, name: name}
		default:
			return base
		}
	}
}

// parseArgList parses comma-separated arguments up to close. Named arguments
// (`name:=value`) keep only the value.
func (p *parser) parseArgList(close string) []any {
	var args []any
	for {
		p.skipNewlines()
		t := p.peek()
		if t.kind == tokEOF || (t.kind == tokOp && t.text == close) {
			if t.kind == tokOp {
				p.pos++
			}
			return args
		}
		if t.kind == tokOp && t.text == "," {
			p.pos++
			continue
		}
		// Named argument: ident := expr
		if t.kind == tokIdent && p.peekN(1).kind == tokOp && p.peekN(1).text == ":=" {
			p.pos += 2
		}
		e := p.parseExpr()
		if e == nil {
			p.pos++
			continue
		}
		args = append(args, e)
		if len(args) >= maxArgs {
			for !p.atEOF() && !(p.peek().kind == tokOp && p.peek().text == close) {
				p.pos++
			}
			if p.peek().kind == tokOp {
				p.pos++
			}
			return args
		}
	}
}

// skipBalanced skips from an already consumed opener to its matching closer.
func (p *parser) skipBalanced(open, close string) {
	depth := 1
	for !p.atEOF() && depth > 0 {
		t := p.next()
		if t.kind != tokOp {
			continue
		}
		switch t.text {
		case open:
			depth++
		case close:
			depth--
		}
	}
}

// normalizeNumber canonicalises a numeric literal: hex/octal already arrive as
// decimal text from the lexer; type suffixes are stripped here.
func normalizeNumber(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "%!#@^")
	return s
}
