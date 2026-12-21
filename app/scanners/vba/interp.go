package vba

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Module is one unit of VBA source (a CFB module stream or a whole
// vbaProject.bin when the project directory cannot be parsed).
type Module struct {
	Name string
	Code string
}

// Result is the outcome of analysing a set of modules.
type Result struct {
	Findings  []Finding
	Modules   int
	Steps     int
	Truncated bool
	Recovered int // modules that panicked and were recovered
}

// Analyze interprets every module under the hard default limits. Module
// boundaries are recovery points: a panic or exhausted budget in one module
// never stops the next one.
func Analyze(ctx context.Context, modules []Module) Result {
	var res Result
	for _, mod := range modules {
		if ctx.Err() != nil {
			break
		}
		res.Modules++
		func() {
			defer func() {
				if recover() != nil {
					res.Recovered++
				}
			}()
			limits := DefaultLimits()
			toks := lex(mod.Code, limits.Tokens)
			p := newParser(toks)
			top, procs, order := p.parseModule()
			m := newMachine(ctx, mod.Name, procs, limits)
			m.execBlock(top)
			for _, pr := range order {
				if ctx.Err() != nil || m.exhausted() {
					break
				}
				m.runEntry(pr)
			}
			if m.obfuscations >= 4 {
				m.note(TokenObfuscation, strconv.Itoa(m.obfuscations)+" obfuscation constructs")
			}
			res.Findings = append(res.Findings, m.order...)
			res.Steps += m.steps
			if m.truncated {
				res.Truncated = true
			}
		}()
	}
	return res
}

type ctrl int

const (
	ctrlNone ctrl = iota
	ctrlBreakFor
	ctrlBreakDo
	ctrlExitProc
	ctrlGoto
)

type traceState struct {
	download bool
	exec     bool
	encoded  bool
}

type machine struct {
	ctx       context.Context
	limits    Limits
	module    string
	procs     map[string]*proc
	scopes    []map[string]Value
	varCount  int
	with      []Value
	findings  map[string]Finding
	order     []Finding
	steps     int
	loops     int
	strings   int
	strBytes  int
	depth     int
	line      int
	curProc   string
	ret       Value
	ctrl      ctrl
	trace     traceState
	truncated bool

	obfuscations int
	obfuscNote   bool
	encodedSeen  bool
}

const maxFindingsPerModule = 64

func newMachine(ctx context.Context, module string, procs map[string]*proc, limits Limits) *machine {
	m := &machine{
		ctx:      ctx,
		limits:   limits,
		module:   module,
		procs:    procs,
		findings: make(map[string]Finding),
		ret:      unknownValue(),
	}
	m.pushScope()
	return m
}

// exhausted reports whether the step budget or the caller's context is done.
func (m *machine) exhausted() bool {
	if m.steps >= m.limits.Steps {
		m.truncated = true
		return true
	}
	if m.steps%1024 == 0 && m.ctx != nil && m.ctx.Err() != nil {
		return true
	}
	return false
}

func (m *machine) pushScope() {
	m.scopes = append(m.scopes, make(map[string]Value))
}

func (m *machine) popScope() {
	if len(m.scopes) == 0 {
		return
	}
	last := m.scopes[len(m.scopes)-1]
	m.varCount -= len(last)
	m.scopes = m.scopes[:len(m.scopes)-1]
}

func (m *machine) lookup(name string) Value {
	key := strings.ToUpper(name)
	for i := len(m.scopes) - 1; i >= 0; i-- {
		if v, ok := m.scopes[i][key]; ok {
			return v
		}
	}
	return unknownValue()
}

func (m *machine) assign(name string, v Value) {
	key := strings.ToUpper(name)
	for i := len(m.scopes) - 1; i >= 0; i-- {
		if _, ok := m.scopes[i][key]; ok {
			m.scopes[i][key] = v
			return
		}
	}
	if m.varCount >= m.limits.Vars || len(m.scopes) == 0 {
		m.truncated = true
		return
	}
	m.scopes[len(m.scopes)-1][key] = v
	m.varCount++
}

// note records one finding, de-duplicated per token and capped per module.
func (m *machine) note(token, ev string) {
	if len(m.order) >= maxFindingsPerModule {
		return
	}
	if _, ok := m.findings[token]; ok {
		return
	}
	f := Finding{
		Token:    token,
		Severity: SeverityOf(token),
		Module:   m.module,
		Line:     m.line,
		Evidence: evidence(ev),
	}
	m.findings[token] = f
	m.order = append(m.order, f)
}

// chargeString accounts for one produced string against the string limits.
func (m *machine) chargeString(s string) (string, bool) {
	if len(s) > m.limits.StringBytes {
		s = s[:m.limits.StringBytes]
		m.truncated = true
	}
	if m.strings >= m.limits.Strings || m.strBytes+len(s) > m.limits.TotalStringBytes {
		m.truncated = true
		return "", false
	}
	m.strings++
	m.strBytes += len(s)
	return s, true
}

// valueString charges a constant and returns a single-constant value.
func (m *machine) valueString(s string) Value {
	m.inspectConstant(s)
	charged, ok := m.chargeString(s)
	if !ok {
		return unknownValue()
	}
	return constant(charged)
}

// inspectConstant applies the string-indicator detectors to one constant.
func (m *machine) inspectConstant(s string) {
	if s == "" {
		return
	}
	if hasCredentialIndicator(s) {
		m.note(TokenCredentialAccess, s)
	}
	if hasSandboxIndicator(s) {
		m.note(TokenSandboxEvasion, s)
	}
	if hasScheduledTaskIndicator(s) {
		m.note(TokenScheduledTask, s)
	}
	if hasWMIIndicator(s) {
		m.note(TokenWMI, s)
	}
	for _, ind := range extractIndicators(s) {
		m.note(ind.token, ind.value)
	}
}

func (m *machine) obfuscate(n int, what string) {
	m.obfuscations += n
	if m.obfuscations >= 4 && !m.obfuscNote {
		m.obfuscNote = true
		m.note(TokenObfuscation, what)
	}
}

// ---- execution ----

func (m *machine) runEntry(pr *proc) {
	if pr == nil {
		return
	}
	m.line = pr.line
	if isAutoExecName(pr.name) {
		m.note(TokenAutoExec, pr.name)
	}
	m.trace = traceState{}
	m.ctrl = ctrlNone
	m.ret = unknownValue()
	m.pushScope()
	for _, param := range pr.params {
		m.assign(param, unknownValue())
	}
	prevProc := m.curProc
	m.curProc = pr.name
	m.execBlock(pr.body)
	m.curProc = prevProc
	m.popScope()
	m.ctrl = ctrlNone
}

func (m *machine) execBlock(body []any) {
	for _, s := range body {
		if m.ctrl != ctrlNone || m.exhausted() {
			return
		}
		m.execStmt(s)
	}
}

func stmtLine(s any) int {
	if l, ok := s.(interface{ Line() int }); ok {
		return l.Line()
	}
	return 0
}

func (b stmtBase) Line() int { return b.line }

func (m *machine) execStmt(s any) {
	m.steps++
	if line := stmtLine(s); line > 0 {
		m.line = line
	}
	switch st := s.(type) {
	case *stmtAssign:
		v := m.eval(st.value)
		m.assignTarget(st.target, v)
	case *stmtDecl:
		for i, name := range st.names {
			v := unknownValue()
			if i < len(st.values) && st.values[i] != nil {
				v = m.eval(st.values[i])
			}
			m.assign(name, v)
		}
	case *stmtCall:
		m.eval(st.call)
	case *stmtIf:
		matched := false
		for _, br := range st.branches {
			truth, ok := m.eval(br.cond).boolean()
			if ok {
				if truth && !matched {
					m.execBlock(br.body)
					matched = true
				}
				continue
			}
			// Unknown condition: execute the branch conservatively.
			if !matched {
				m.execBlock(br.body)
				matched = true
			}
		}
		if !matched {
			m.execBlock(st.elseBody)
		}
	case *stmtFor:
		m.execFor(st)
	case *stmtForEach:
		iter := m.eval(st.iter)
		if iter.IsArray && len(iter.Array) > 0 {
			for _, el := range iter.Array {
				if m.ctrl != ctrlNone || m.loopBudget() {
					break
				}
				m.loops++
				m.assign(st.v, el)
				m.execBlock(st.body)
				m.clearLoopCtrl()
			}
		} else {
			m.assign(st.v, unknownValue())
			m.execBlock(st.body)
			m.clearLoopCtrl()
		}
	case *stmtDo:
		m.execDo(st)
	case *stmtWhile:
		for {
			if m.loopBudget() || m.ctrl != ctrlNone {
				break
			}
			truth, ok := m.eval(st.cond).boolean()
			if ok && !truth {
				break
			}
			m.loops++
			m.execBlock(st.body)
			if m.ctrl != ctrlNone {
				m.clearLoopCtrl()
				break
			}
			if !ok { // unknown condition: one conservative iteration
				break
			}
		}
	case *stmtWith:
		m.with = append(m.with, m.eval(st.recv))
		m.execBlock(st.body)
		if len(m.with) > 0 {
			m.with = m.with[:len(m.with)-1]
		}
		m.clearLoopCtrl()
	case *stmtSelect:
		m.execSelect(st)
	case *stmtExit:
		switch strings.ToLower(st.kind) {
		case "for":
			m.ctrl = ctrlBreakFor
		case "do":
			m.ctrl = ctrlBreakDo
		default:
			m.ctrl = ctrlExitProc
		}
	case *stmtGoto:
		m.ctrl = ctrlGoto
	case *stmtOnError:
		// Errors are already modelled as Unknown values; resume-next needs
		// no further state.
	case *stmtRaw:
		for _, e := range st.exprs {
			m.eval(e)
		}
	}
}

func (m *machine) loopBudget() bool {
	if m.loops >= m.limits.Loops {
		m.truncated = true
		return true
	}
	return m.exhausted()
}

func (m *machine) clearLoopCtrl() {
	if m.ctrl == ctrlBreakFor || m.ctrl == ctrlBreakDo {
		m.ctrl = ctrlNone
	}
}

func (m *machine) execFor(st *stmtFor) {
	from := m.eval(st.from)
	to := m.eval(st.to)
	step := constant("1")
	if st.step != nil {
		step = m.eval(st.step)
	}
	fv, fok := from.numeric()
	tv, tok := to.numeric()
	sv, sok := step.numeric()
	if !fok || !tok || !sok || sv == 0 {
		m.assign(st.v, unknownValue())
		m.execBlock(st.body)
		m.clearLoopCtrl()
		return
	}
	for i := fv; (sv > 0 && i <= tv) || (sv < 0 && i >= tv); i += sv {
		if m.loopBudget() {
			break
		}
		m.loops++
		m.assign(st.v, constant(strconv.FormatInt(i, 10)))
		m.execBlock(st.body)
		if m.ctrl == ctrlBreakFor || m.ctrl == ctrlBreakDo {
			m.ctrl = ctrlNone
			break
		}
		if m.ctrl != ctrlNone {
			break
		}
		if sv > 0 && i > tv-sv { // overflow guard
			break
		}
	}
}

func (m *machine) execDo(st *stmtDo) {
	for {
		if m.loopBudget() || m.ctrl != ctrlNone {
			break
		}
		if st.preCond != nil {
			truth, ok := m.eval(st.preCond).boolean()
			if st.preUntil {
				truth = !truth
			}
			if ok && !truth {
				break
			}
			if !ok {
				m.execBlock(st.body)
				m.clearLoopCtrl()
				break
			}
		}
		m.loops++
		m.execBlock(st.body)
		if m.ctrl == ctrlBreakDo || m.ctrl == ctrlBreakFor {
			m.ctrl = ctrlNone
			break
		}
		if m.ctrl != ctrlNone {
			break
		}
		if st.postCond != nil {
			truth, ok := m.eval(st.postCond).boolean()
			if st.postUntil {
				truth = !truth
			}
			if ok && !truth {
				break
			}
			if !ok {
				break
			}
		}
	}
}

func (m *machine) execSelect(st *stmtSelect) {
	subject := m.eval(st.subject)
	sv, sknown := subject.single()
	matched := false
	for _, c := range st.cases {
		match := false
		if !sknown {
			match = true // conservative
		}
		for _, ve := range c.values {
			v := m.eval(ve)
			if s, ok := v.single(); ok && sknown && strings.EqualFold(s, sv) {
				match = true
				break
			}
			if !sknown {
				match = true
			}
		}
		if match && !matched {
			m.execBlock(c.body)
			matched = true
		}
	}
	if !matched {
		m.execBlock(st.elseBody)
	}
}

func (m *machine) assignTarget(target any, v Value) {
	switch t := target.(type) {
	case exprVar:
		if strings.EqualFold(t.name, m.curProc) {
			m.ret = v
		}
		m.assign(t.name, m.maybeEncoded(v))
	case exprMember:
		recv := m.memberReceiver(t.recv)
		name := t.name
		if s, ok := recv.single(); ok {
			m.assign(s+"."+name, v)
		} else {
			m.assign("."+name, v)
		}
	case exprIndex:
		recv := m.eval(t.recv)
		idx := m.evalArgs(t.args)
		if recv.IsArray && len(idx) > 0 {
			if n, ok := idx[0].numeric(); ok && n >= 0 && n < int64(len(recv.Array)) {
				recv.Array[n] = v
				if vv, ok := t.recv.(exprVar); ok {
					m.assign(vv.name, recv)
				}
			}
		}
	}
}

// maybeEncoded marks long base64/hex literals as encoded origin data.
func (m *machine) maybeEncoded(v Value) Value {
	s, ok := v.single()
	if !ok {
		return v
	}
	if !base64LooksEncoded(s) && !hexLooksEncoded(s) {
		return v
	}
	v.Encoded = true
	m.encodedSeen = true
	m.note(TokenEncoded, s)
	return v
}

func (m *machine) memberReceiver(recv any) Value {
	if recv == nil {
		if len(m.with) > 0 {
			return m.with[len(m.with)-1]
		}
		return unknownValue()
	}
	return m.eval(recv)
}

func (m *machine) evalArgs(args []any) []Value {
	out := make([]Value, 0, len(args))
	for _, a := range args {
		out = append(out, m.eval(a))
	}
	return out
}

// ---- expression evaluation ----

var builtinConstants = map[string]string{
	"vbcrlf": "\r\n", "vbnewline": "\r\n", "vbcr": "\r", "vblf": "\n",
	"vbtab": "\t", "vbnullstring": "", "vbquote": "\"", "vbnullchar": "\x00",
	"vbobjecterror": "-2147221504",
}

func (m *machine) eval(e any) Value {
	switch x := e.(type) {
	case nil:
		return unknownValue()
	case exprLit:
		if s, ok := x.v.single(); ok {
			m.inspectConstant(s)
		}
		return x.v
	case exprVar:
		if s, ok := builtinConstants[strings.ToLower(x.name)]; ok {
			return m.valueString(s)
		}
		return m.lookup(x.name)
	case exprMember:
		recv := m.memberReceiver(x.recv)
		return m.memberValue(recv, x.name)
	case exprCall:
		return m.evalCall(x)
	case exprIndex:
		recv := m.eval(x.recv)
		idx := m.evalArgs(x.args)
		if recv.IsArray && len(idx) > 0 {
			if n, ok := idx[0].numeric(); ok && n >= 0 && n < int64(len(recv.Array)) {
				return recv.Array[n]
			}
		}
		return unknownValue()
	case exprUnary:
		v := m.eval(x.x)
		switch x.op {
		case "-":
			if n, ok := v.numeric(); ok {
				return constant(strconv.FormatInt(-n, 10))
			}
		case "not":
			if n, ok := v.numeric(); ok {
				return constant(strconv.FormatInt(^n, 10))
			}
			if t, ok := v.boolean(); ok {
				return constant(strconv.FormatBool(!t))
			}
		}
		return unknownValue()
	case exprBinary:
		return m.evalBinary(x)
	case exprArray:
		vals := m.evalArgs(x.elems)
		if len(vals) > m.limits.Array {
			vals = vals[:m.limits.Array]
			m.truncated = true
		}
		return Value{IsArray: true, Array: vals}
	}
	return unknownValue()
}

func (m *machine) memberValue(recv Value, name string) Value {
	// Special folder constants are modelled where they matter (startup).
	if strings.EqualFold(name, "Startup") {
		return m.valueString(`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
	}
	if s, ok := recv.single(); ok {
		// Keep the receiver visible to the call classifier: "object.method".
		return constant(strings.ToLower(s) + "." + strings.ToLower(name))
	}
	return unknownValue()
}

func (m *machine) evalBinary(x exprBinary) Value {
	l := m.eval(x.l)
	r := m.eval(x.r)
	op := strings.ToLower(x.op)
	ls, lok := l.single()
	rs, rok := r.single()
	switch op {
	case "&":
		if lok && rok {
			v := m.valueString(ls + rs)
			v.Encoded = l.Encoded || r.Encoded
			return v
		}
		return unknownValue()
	case "+":
		if lok && rok {
			if ln, err1 := strconv.ParseInt(ls, 0, 64); err1 == nil {
				if rn, err2 := strconv.ParseInt(rs, 0, 64); err2 == nil {
					return constant(strconv.FormatInt(ln+rn, 10))
				}
			}
			v := m.valueString(ls + rs)
			v.Encoded = l.Encoded || r.Encoded
			return v
		}
		return unknownValue()
	case "-", "*", "/", "\\", "mod", "^":
		if ln, ok1 := l.numeric(); ok1 {
			if rn, ok2 := r.numeric(); ok2 {
				return constant(strconv.FormatInt(arith(op, ln, rn), 10))
			}
		}
		return unknownValue()
	case "=", "<>", "<", ">", "<=", ">=":
		if lok && rok {
			cmp := strings.Compare(strings.ToLower(ls), strings.ToLower(rs))
			var res bool
			switch op {
			case "=":
				res = cmp == 0
			case "<>":
				res = cmp != 0
			case "<":
				res = cmp < 0
			case ">":
				res = cmp > 0
			case "<=":
				res = cmp <= 0
			case ">=":
				res = cmp >= 0
			}
			return constant(strconv.FormatBool(res))
		}
		return unknownValue()
	case "and", "or", "xor":
		if ln, ok1 := l.numeric(); ok1 {
			if rn, ok2 := r.numeric(); ok2 {
				var n int64
				switch op {
				case "and":
					n = ln & rn
				case "or":
					n = ln | rn
				case "xor":
					n = ln ^ rn
				}
				return constant(strconv.FormatInt(n, 10))
			}
		}
		return unknownValue()
	case "like":
		return unknownValue()
	}
	return unknownValue()
}

func arith(op string, a, b int64) int64 {
	switch op {
	case "-":
		return a - b
	case "*":
		return a * b
	case "/":
		if b != 0 {
			return a / b
		}
	case "\\":
		if b != 0 {
			return a / b
		}
	case "mod":
		if b != 0 {
			return a % b
		}
	case "^":
		n := int64(1)
		if b > 0 && b < 64 {
			for i := int64(0); i < b; i++ {
				n *= a
			}
		}
		return n
	}
	return 0
}

func (m *machine) evalCall(x exprCall) Value {
	args := func() []Value { return m.evalArgs(x.args) }
	switch callee := x.callee.(type) {
	case exprVar:
		return m.callNamed(callee.name, args(), x.args)
	case exprMember:
		recv := m.memberReceiver(callee.recv)
		return m.callMember(recv, callee.name, args(), x.args)
	default:
		m.eval(x.callee)
		args()
		return unknownValue()
	}
}

// ---- named calls ----

func (m *machine) callNamed(name string, args []Value, argExprs []any) Value {
	lname := strings.ToLower(strings.TrimSpace(name))
	if v, ok := m.intrinsic(lname, args); ok {
		return v
	}
	if kind := decoderKind(lname); kind != "" {
		return m.decodeValue(kind, name, args)
	}
	switch lname {
	case "createobject", "getobject":
		if len(args) > 0 {
			if s, ok := args[0].single(); ok {
				return constant(strings.ToLower(s))
			}
		}
		return unknownValue()
	case "shell":
		m.execCommand(args)
		return unknownValue()
	case "open":
		// VBA file statement: Open path For Output As #n. Only writes to
		// startup locations are interesting.
		if len(args) > 0 {
			if s, ok := args[0].single(); ok {
				m.fileWrite(s)
			}
		}
		return unknownValue()
	case "msgbox", "inputbox", "debugprint", "print":
		return unknownValue()
	case "environ", "environ$":
		if len(args) > 0 {
			if s, ok := args[0].single(); ok {
				m.note(TokenEnviron, s)
			} else {
				m.note(TokenEnviron, "Environ()")
			}
		}
		return unknownValue()
	case "array":
		if len(args) > m.limits.Array {
			args = args[:m.limits.Array]
		}
		return Value{IsArray: true, Array: args}
	}
	if pr, ok := m.procs[strings.ToUpper(name)]; ok {
		return m.callUser(pr, args)
	}
	// API-style names and command helpers.
	if looksLikeDownloadName(lname) {
		m.download(name)
	}
	if isExecName(lname) {
		m.execSink(name)
	}
	if isCredentialAPIName(lname) {
		m.note(TokenCredentialAccess, name)
	}
	if isSandboxAPIName(lname) {
		m.note(TokenSandboxEvasion, name)
	}
	return unknownValue()
}

func isExecName(name string) bool {
	switch name {
	case "shellexecute", "shellexecutea", "shellexecutew", "winexec", "createprocess", "createprocessa", "createprocessw", "wscript", "powershell", "mshta", "rundll32":
		return true
	}
	return false
}

func isCredentialAPIName(name string) bool {
	switch name {
	case "cryptunprotectdata", "bcryptdecrypt", "credread", "credenumerate", "vaultcmd", "minidumpwritedump":
		return true
	}
	return false
}

func isSandboxAPIName(name string) bool {
	switch name {
	case "isdebuggerpresent", "checkremotedebuggerpresent", "getcomputername", "getusername":
		return true
	}
	return false
}

// ---- member calls ----

func (m *machine) callMember(recv Value, method string, args []Value, argExprs []any) Value {
	lm := strings.ToLower(strings.TrimSpace(method))
	receivers := recv.Consts
	if recv.Unknown || len(receivers) == 0 {
		receivers = []string{""}
	}
	for _, rc := range receivers {
		lrc := strings.ToLower(rc)
		m.classifyMember(lrc, lm, args)
	}
	// Generic method-name heuristics apply even when the receiver is unknown.
	switch lm {
	case "run", "exec":
		if cmd := joinArgStrings(args); looksCommandLike(cmd) {
			m.execCommand(args)
		}
	case "shellexecute":
		m.execCommand(args)
	case "savetofile", "writeline", "write", "createtextfile":
		m.fileWrite(joinArgStrings(args))
	case "regwrite", "regdelete":
		m.registry(joinArgStrings(args))
	case "open":
		if u := firstURLArg(args); u != "" {
			m.download(u)
		}
	case "send":
		m.download("HTTP send")
	}
	return m.memberResult(lm, args)
}

func (m *machine) classifyMember(recv, method string, args []Value) {
	argText := joinArgStrings(args)
	switch {
	case strings.Contains(recv, "wscript.shell"):
		switch method {
		case "run", "exec":
			m.execCommand(args)
		case "regwrite", "regdelete":
			m.registry(argText)
		case "createshortcut":
			m.fileWrite(argText)
		case "environment", "expandenvironmentstrings":
			m.note(TokenEnviron, method)
		}
	case strings.Contains(recv, "shell.application"):
		switch method {
		case "shellexecute":
			m.execCommand(args)
		case "namespace", "getfolder", "folderitem":
			// File-system pivots; writes are classified on SaveToFile.
		}
	case strings.Contains(recv, "xmlhttp") || strings.Contains(recv, "winhttp"):
		switch method {
		case "open":
			if u := firstURLArg(args); u != "" {
				m.download(u)
			} else {
				m.download("HTTP open")
			}
		case "send":
			m.download("HTTP send")
		}
	case strings.Contains(recv, "adodb.stream") || strings.Contains(recv, "scripting.stream"):
		switch method {
		case "savetofile":
			m.fileWrite(argText)
		}
	case strings.Contains(recv, "scripting.filesystemobject"):
		switch method {
		case "createtextfile", "opentextfile", "copyfile", "movefile", "copyfolder", "movefolder":
			m.fileWrite(argText)
		case "getspecialfolder":
			// handled by memberResult
		}
	case strings.Contains(recv, "schedule.service"):
		m.note(TokenScheduledTask, "Schedule.Service."+method)
	case strings.Contains(recv, "wbemscripting") || strings.Contains(recv, "winmgmts"):
		m.note(TokenWMI, recv+"."+method)
	case strings.Contains(recv, "internetexplorer.application"):
		if method == "navigate" {
			if u := firstURLArg(args); u != "" {
				m.download(u)
			}
		}
	}
}

// memberResult models the few member reads that feed later behaviour.
func (m *machine) memberResult(method string, args []Value) Value {
	switch method {
	case "getspecialfolder":
		if len(args) > 0 {
			if n, ok := args[0].numeric(); ok && n == 7 {
				return m.valueString(`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
			}
		}
	case "buildpath":
		if len(args) >= 2 {
			if a, ok := args[0].single(); ok {
				if b, ok := args[1].single(); ok {
					return m.valueString(strings.TrimRight(a, `\/`) + `\` + b)
				}
			}
		}
	case "readtext", "readall", "responsetext":
		return unknownValue()
	}
	return unknownValue()
}

func joinArgStrings(args []Value) string {
	var parts []string
	for _, a := range args {
		if s, ok := a.single(); ok {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

func firstURLArg(args []Value) string {
	for _, a := range args {
		if s, ok := a.single(); ok {
			if inds := extractIndicators(s); len(inds) > 0 {
				for _, ind := range inds {
					if ind.token == TokenURL {
						return ind.value
					}
				}
			}
		}
	}
	return ""
}

func looksCommandLike(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range []string{"cmd", "powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "http://", "https://", "\\\\"} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// ---- behaviour sinks ----

func (m *machine) execCommand(args []Value) {
	cmd := joinArgStrings(args)
	if cmd == "" {
		m.note(TokenShell, "command execution (unknown command)")
	} else {
		m.note(TokenShell, cmd)
		for _, token := range commandFamily(cmd) {
			m.note(token, cmd)
		}
	}
	encoded := false
	for _, a := range args {
		if a.Encoded {
			encoded = true
			break
		}
	}
	m.trace.exec = true
	if m.trace.download {
		m.note(TokenDownloadExecute, cmd)
	}
	if encoded || m.trace.encoded {
		m.note(TokenEncodedExecute, cmd)
	}
	if cmd != "" {
		m.inspectConstant(cmd)
		if isRegistryRun(cmd) {
			m.note(TokenRegistryRun, cmd)
		}
		if isStartupPath(cmd) {
			m.note(TokenFileWriteStartup, cmd)
		}
	}
}

// execSink records execution of a named API without a parsable command line.
func (m *machine) execSink(ev string) {
	m.note(TokenShell, ev)
	m.trace.exec = true
	if m.trace.download {
		m.note(TokenDownloadExecute, ev)
	}
	if m.trace.encoded {
		m.note(TokenEncodedExecute, ev)
	}
}

func (m *machine) download(ev string) {
	m.trace.download = true
	m.note(TokenDownload, ev)
	if m.trace.exec {
		m.note(TokenDownloadExecute, ev)
	}
}

func (m *machine) fileWrite(path string) {
	if path == "" {
		return
	}
	if isStartupPath(path) {
		m.note(TokenFileWriteStartup, path)
	}
}

func (m *machine) registry(path string) {
	if path == "" {
		return
	}
	if isRegistryRun(path) {
		m.note(TokenRegistryRun, path)
	}
}

// ---- user functions ----

func (m *machine) callUser(pr *proc, args []Value) Value {
	if m.depth >= m.limits.Depth {
		m.truncated = true
		return unknownValue()
	}
	m.depth++
	defer func() { m.depth-- }()

	savedRet, savedCtrl, savedLine, savedProc := m.ret, m.ctrl, m.line, m.curProc
	m.ret = unknownValue()
	m.ctrl = ctrlNone
	m.curProc = pr.name
	m.pushScope()
	for i, param := range pr.params {
		if i < len(args) {
			m.assign(param, args[i])
		} else {
			m.assign(param, unknownValue())
		}
	}
	m.execBlock(pr.body)
	ret := m.ret
	m.popScope()
	m.ret, m.ctrl, m.line, m.curProc = savedRet, savedCtrl, savedLine, savedProc
	return ret
}

// ---- encoded values ----

func (m *machine) decodeValue(kind, name string, args []Value) Value {
	if len(args) == 0 {
		return unknownValue()
	}
	s, ok := args[0].single()
	if !ok {
		return unknownValue()
	}
	var decoded []byte
	switch kind {
	case "base64":
		decoded, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if len(decoded) == 0 {
			decoded, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(s))
		}
	case "hex":
		decoded, _ = hex.DecodeString(strings.TrimSpace(s))
	}
	if len(decoded) == 0 {
		return unknownValue()
	}
	text := string(decoded)
	m.obfuscate(1, name)
	m.encodedSeen = true
	m.trace.encoded = true
	m.note(TokenEncoded, name+" -> "+text)
	v := m.valueString(text)
	v.Encoded = true
	return v
}

// ---- intrinsics ----

func (m *machine) intrinsic(name string, args []Value) (Value, bool) {
	arg := func(i int) Value {
		if i < len(args) {
			return args[i]
		}
		return unknownValue()
	}
	switch name {
	case "chr", "chrw":
		n, ok := arg(0).numeric()
		if !ok || n < 0 || n > 0x10FFFF {
			return unknownValue(), true
		}
		m.obfuscate(1, name)
		return m.valueString(string(rune(n))), true
	case "strreverse":
		if s, ok := arg(0).single(); ok {
			r := []rune(s)
			for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
				r[i], r[j] = r[j], r[i]
			}
			m.obfuscate(2, name)
			return m.valueString(string(r)), true
		}
		return unknownValue(), true
	case "replace":
		if s, ok := arg(0).single(); ok {
			find, ok1 := arg(1).single()
			repl, ok2 := arg(2).single()
			if ok1 && ok2 {
				m.obfuscate(1, name)
				return m.valueString(strings.ReplaceAll(s, find, repl)), true
			}
		}
		return unknownValue(), true
	case "split":
		if s, ok := arg(0).single(); ok {
			delim, dok := arg(1).single()
			if !dok {
				delim = " "
			}
			parts := strings.Split(s, delim)
			if len(parts) > m.limits.Array {
				parts = parts[:m.limits.Array]
			}
			arr := make([]Value, 0, len(parts))
			for _, part := range parts {
				arr = append(arr, m.valueString(part))
			}
			return Value{IsArray: true, Array: arr}, true
		}
		return unknownValue(), true
	case "join":
		if arg(0).IsArray {
			delim, _ := arg(1).single()
			var parts []string
			for _, el := range arg(0).Array {
				if s, ok := el.single(); ok {
					parts = append(parts, s)
				}
			}
			return m.valueString(strings.Join(parts, delim)), true
		}
		return unknownValue(), true
	case "left", "right", "mid":
		s, ok := arg(0).single()
		if !ok {
			return unknownValue(), true
		}
		r := []rune(s)
		if name == "left" {
			n, ok := arg(1).numeric()
			if !ok {
				return unknownValue(), true
			}
			return m.valueString(string(r[:clampLen(n, len(r))])), true
		}
		if name == "right" {
			n, ok := arg(1).numeric()
			if !ok {
				return unknownValue(), true
			}
			n = int64(clampLen(n, len(r)))
			return m.valueString(string(r[len(r)-int(n):])), true
		}
		start, ok := arg(1).numeric()
		if !ok {
			return unknownValue(), true
		}
		begin := clampLen(start-1, len(r))
		end := len(r)
		if n, ok := arg(2).numeric(); ok {
			end = clampLen(int64(begin)+n, len(r))
		}
		return m.valueString(string(r[begin:end])), true
	case "instr":
		hay, ok := arg(0).single()
		if !ok {
			return unknownValue(), true
		}
		needle, ok := arg(1).single()
		if !ok && len(args) > 2 {
			needle, ok = arg(2).single()
		}
		if !ok {
			return unknownValue(), true
		}
		idx := strings.Index(strings.ToLower(hay), strings.ToLower(needle))
		return constant(strconv.Itoa(idx + 1)), true
	case "len":
		if s, ok := arg(0).single(); ok {
			return constant(strconv.Itoa(len([]rune(s)))), true
		}
		return unknownValue(), true
	case "lcase":
		if s, ok := arg(0).single(); ok {
			return m.valueString(strings.ToLower(s)), true
		}
		return unknownValue(), true
	case "ucase":
		if s, ok := arg(0).single(); ok {
			return m.valueString(strings.ToUpper(s)), true
		}
		return unknownValue(), true
	case "trim":
		if s, ok := arg(0).single(); ok {
			return m.valueString(strings.TrimSpace(s)), true
		}
		return unknownValue(), true
	case "ltrim":
		if s, ok := arg(0).single(); ok {
			return m.valueString(strings.TrimLeft(s, " \t\r\n")), true
		}
		return unknownValue(), true
	case "rtrim":
		if s, ok := arg(0).single(); ok {
			return m.valueString(strings.TrimRight(s, " \t\r\n")), true
		}
		return unknownValue(), true
	case "space":
		if n, ok := arg(0).numeric(); ok {
			return m.valueString(strings.Repeat(" ", clampLen(n, m.limits.StringBytes))), true
		}
		return unknownValue(), true
	case "string":
		if n, ok := arg(0).numeric(); ok {
			if c, ok := arg(1).single(); ok && len(c) > 0 {
				return m.valueString(strings.Repeat(c[:1], clampLen(n, m.limits.StringBytes))), true
			}
		}
		return unknownValue(), true
	case "cstr":
		if s, ok := arg(0).single(); ok {
			return m.valueString(s), true
		}
		return unknownValue(), true
	case "cint", "clng", "int", "fix", "abs":
		if n, ok := arg(0).numeric(); ok {
			if name == "abs" && n < 0 {
				n = -n
			}
			return constant(strconv.FormatInt(n, 10)), true
		}
		if s, ok := arg(0).single(); ok {
			if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
				return constant(strconv.FormatInt(int64(f), 10)), true
			}
		}
		return unknownValue(), true
	case "val":
		if s, ok := arg(0).single(); ok {
			return constant(strconv.FormatInt(parseVal(s), 10)), true
		}
		return unknownValue(), true
	case "hex":
		if n, ok := arg(0).numeric(); ok {
			return constant(strings.ToUpper(strconv.FormatInt(n, 16))), true
		}
		return unknownValue(), true
	case "oct":
		if n, ok := arg(0).numeric(); ok {
			return constant(strings.ToUpper(strconv.FormatInt(n, 8))), true
		}
		return unknownValue(), true
	case "asc", "ascw":
		if s, ok := arg(0).single(); ok && s != "" {
			return constant(strconv.Itoa(int([]rune(s)[0]))), true
		}
		return unknownValue(), true
	case "ubound":
		if arg(0).IsArray {
			return constant(strconv.Itoa(len(arg(0).Array) - 1)), true
		}
		return unknownValue(), true
	case "lbound":
		if arg(0).IsArray {
			return constant("0"), true
		}
		return unknownValue(), true
	case "iif":
		if len(args) >= 3 {
			if t, ok := arg(0).boolean(); ok {
				if t {
					return arg(1), true
				}
				return arg(2), true
			}
		}
		return unknownValue(), true
	case "now", "date", "time", "timer", "rnd", "randomize", "doevents", "sleep", "beep":
		return unknownValue(), true
	}
	return unknownValue(), false
}

func clampLen(n int64, max int) int {
	if n <= 0 {
		return 0
	}
	if n > int64(max) {
		return max
	}
	if n > math.MaxInt {
		// Upper bound for the int conversion below. It cannot be reached:
		// n <= max already, and max fits in an int. Making the bound
		// explicit keeps the conversion exact on 32- and 64-bit builds.
		return max
	}
	return int(n)
}

// parseVal mimics VBA Val: parse the leading numeric prefix, stopping at the
// first non-numeric character.
func parseVal(s string) int64 {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) {
		c := s[end]
		if (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' {
			end++
			continue
		}
		break
	}
	if f, err := strconv.ParseFloat(s[:end], 64); err == nil {
		return int64(f)
	}
	return 0
}

// utf16String decodes a UTF-16LE byte string, dropping the trailing NUL.
func utf16String(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
	}
	s := string(utf16.Decode(u))
	return strings.TrimRight(s, "\x00")
}
