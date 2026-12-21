// Command i18ncheck verifies that every UI message key used by MailHook exists
// in the English catalog and reports catalog keys that nothing references.
//
// Template keys are extracted position-aware from the parsed template tree:
// {{t "key"}} / {{tn "key" count}} actions and t('key') calls inside Alpine
// expressions. Go message keys are extracted from the AST: i18n.Key("key") /
// i18n.Msg("key") calls and ErrorKey/MessageKey struct fields. Comment-only
// occurrences are ignored.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"
)

// occurrence records where a key was referenced for the report.
type occurrence struct {
	File string
	Line int
	Col  int
}

func (o occurrence) String() string { return fmt.Sprintf("%s:%d:%d", o.File, o.Line, o.Col) }

type keySet map[string][]occurrence

func (k keySet) add(key string, at occurrence) {
	k[key] = append(k[key], at)
}

func (k keySet) sorted() []string {
	out := make([]string, 0, len(k))
	for key := range k {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// reserved reports keys owned by the runtime rather than by UI copy.
func reserved(key string) bool {
	return strings.HasPrefix(key, "_meta.") || strings.HasPrefix(key, "_date.")
}

func main() {
	root := flag.String("root", ".", "MailHook app directory")
	catalog := flag.String("catalog", "web/i18n/locales/en.json", "English catalog (relative to root)")
	templates := flag.String("templates", "web/templates", "template directory (relative to root)")
	write := flag.Bool("write", false, "add missing English keys to the catalog")
	strict := flag.Bool("strict", false, "also fail on unused catalog keys")
	flag.Parse()
	os.Exit(run(*root, *catalog, *templates, *write, *strict, os.Stdout, os.Stderr))
}

// run is the testable entry point; it returns the process exit code.
func run(root, catalogPath, templateDir string, write, strict bool, stdout, stderr io.Writer) int {
	catalogFile := filepath.Join(root, catalogPath)
	templateRoot := filepath.Join(root, templateDir)

	entries, err := readOrdered(catalogFile)
	if err != nil {
		fmt.Fprintf(stderr, "i18ncheck: read catalog: %v\n", err)
		return 1
	}
	catalogKeys := make(map[string]json.RawMessage, len(entries))
	for _, e := range entries {
		catalogKeys[e.Key] = e.Value
	}

	used := keySet{}
	if err := collectTemplateKeys(templateRoot, used); err != nil {
		fmt.Fprintf(stderr, "i18ncheck: templates: %v\n", err)
		return 1
	}
	if err := collectGoKeys(root, used); err != nil {
		fmt.Fprintf(stderr, "i18ncheck: go sources: %v\n", err)
		return 1
	}

	missing := make([]string, 0)
	for _, key := range used.sorted() {
		if _, ok := catalogKeys[key]; !ok {
			missing = append(missing, key)
		}
	}

	unused := make([]string, 0)
	for _, e := range entries {
		if reserved(e.Key) {
			continue
		}
		if _, ok := used[e.Key]; !ok {
			unused = append(unused, e.Key)
		}
	}

	gaps := localeGaps(filepath.Dir(catalogFile), catalogKeys)

	for _, key := range missing {
		fmt.Fprintf(stdout, "missing in en: %s (%s)\n", key, used[key][0])
	}
	for _, key := range unused {
		fmt.Fprintf(stdout, "unused in en:  %s\n", key)
	}
	for _, gap := range gaps {
		fmt.Fprintln(stdout, gap)
	}

	if write && len(missing) > 0 {
		for _, key := range missing {
			value, _ := json.Marshal(key)
			entries = append(entries, entry{Key: key, Value: value})
		}
		if err := writeOrdered(catalogFile, entries); err != nil {
			fmt.Fprintf(stderr, "i18ncheck: write catalog: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %d placeholder key(s) to %s\n", len(missing), catalogPath)
		missing = nil
	}

	if len(missing) > 0 {
		fmt.Fprintf(stdout, "%d missing key(s); run with -write to add placeholders\n", len(missing))
		return 1
	}
	if strict && len(unused) > 0 {
		fmt.Fprintf(stdout, "%d unused key(s)\n", len(unused))
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d key(s) used, %d in catalog\n", len(used), len(entries))
	return 0
}

// collectTemplateKeys parses every .html template under dir and records t/tn
// message keys from actions and from t('...') calls in text (Alpine strings).
func collectTemplateKeys(dir string, keys keySet) error {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".html") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tmpl, err := template.New(filepath.Base(path)).Funcs(extractorFuncs()).Parse(string(src))
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, t := range tmpl.Templates() {
			if t.Tree == nil || t.Tree.Root == nil {
				continue
			}
			walkTemplate(t.Tree.Root, path, src, keys)
		}
		return nil
	})
}

// extractorFuncs satisfies the parser for MailHook's custom template funcs;
// their bodies are irrelevant because only the syntax tree is inspected.
func extractorFuncs() template.FuncMap {
	noop := func(...any) string { return "" }
	return template.FuncMap{
		"t": noop, "tn": noop, "num": noop, "date": noop,
		"add": func(a, b int) int { return a + b },
		"sub": func(a, b int) int { return a - b },
		"toJSON": func(v any) (string, error) {
			return "", nil
		},
	}
}

func walkTemplate(n parse.Node, file string, src []byte, keys keySet) {
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return
		}
		for _, child := range x.Nodes {
			walkTemplate(child, file, src, keys)
		}
	case *parse.ActionNode:
		walkTemplate(x.Pipe, file, src, keys)
	case *parse.PipeNode:
		if x == nil {
			return
		}
		for _, cmd := range x.Cmds {
			walkTemplate(cmd, file, src, keys)
		}
	case *parse.CommandNode:
		if id, ok := x.Args[0].(*parse.IdentifierNode); ok && (id.Ident == "t" || id.Ident == "tn") && len(x.Args) > 1 {
			if s, ok := x.Args[1].(*parse.StringNode); ok && s.Text != "" {
				keys.add(s.Text, position(file, src, int(s.Pos)))
			}
		}
	case *parse.IfNode:
		walkTemplate(x.Pipe, file, src, keys)
		walkTemplate(x.List, file, src, keys)
		walkTemplate(x.ElseList, file, src, keys)
	case *parse.RangeNode:
		walkTemplate(x.Pipe, file, src, keys)
		walkTemplate(x.List, file, src, keys)
		walkTemplate(x.ElseList, file, src, keys)
	case *parse.WithNode:
		walkTemplate(x.Pipe, file, src, keys)
		walkTemplate(x.List, file, src, keys)
		walkTemplate(x.ElseList, file, src, keys)
	case *parse.TextNode:
		for _, key := range jsKeys(string(x.Text)) {
			keys.add(key, position(file, src, int(x.Pos)))
		}
	}
}

var htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

// jsCall matches t('key') / t("key") inside Alpine expressions. HTML comments
// are removed first so commented-out markup never counts as a usage.
var jsCall = regexp.MustCompile(`\bt\(\s*['"]([A-Za-z0-9_.-]+)['"]`)

func jsKeys(text string) []string {
	text = htmlComment.ReplaceAllString(text, "")
	var out []string
	for _, m := range jsCall.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

// position converts a byte offset in a template file to line/column.
func position(file string, src []byte, offset int) occurrence {
	if offset < 0 {
		offset = 0
	}
	if offset > len(src) {
		offset = len(src)
	}
	line := 1 + bytes.Count(src[:offset], []byte("\n"))
	col := offset - bytes.LastIndex(src[:offset], []byte("\n"))
	return occurrence{File: file, Line: line, Col: col}
}

// collectGoKeys AST-scans non-test Go files for the i18n key convention.
func collectGoKeys(root string, keys keySet) error {
	fset := token.NewFileSet()
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		add := func(lit *ast.BasicLit) {
			if lit == nil || lit.Kind != token.STRING {
				return
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil || value == "" {
				return
			}
			pos := fset.Position(lit.Pos())
			keys.add(value, occurrence{File: pos.Filename, Line: pos.Line, Col: pos.Column})
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "i18n" && (sel.Sel.Name == "Key" || sel.Sel.Name == "Msg") && len(x.Args) > 0 {
						if lit, ok := x.Args[0].(*ast.BasicLit); ok {
							add(lit)
						}
					}
				}
			case *ast.KeyValueExpr:
				name := ""
				switch k := x.Key.(type) {
				case *ast.Ident:
					name = k.Name
				case *ast.BasicLit:
					if k.Kind == token.STRING {
						name, _ = strconv.Unquote(k.Value)
					}
				}
				if name == "ErrorKey" || name == "MessageKey" {
					if lit, ok := x.Value.(*ast.BasicLit); ok {
						add(lit)
					}
				}
			}
			return true
		})
		return nil
	})
}

// localeGaps reports per-locale key counts relative to English (informational:
// non-English catalogs may lag until translators fill them).
func localeGaps(localeDir string, english map[string]json.RawMessage) []string {
	files, err := filepath.Glob(filepath.Join(localeDir, "*.json"))
	if err != nil {
		return nil
	}
	sort.Strings(files)
	var out []string
	for _, file := range files {
		if filepath.Base(file) == "en.json" {
			continue
		}
		entries, err := readOrdered(file)
		if err != nil {
			out = append(out, fmt.Sprintf("locale %s: unreadable: %v", filepath.Base(file), err))
			continue
		}
		have := make(map[string]bool, len(entries))
		for _, e := range entries {
			have[e.Key] = true
		}
		var gap []string
		for key := range english {
			if !reserved(key) && !have[key] {
				gap = append(gap, key)
			}
		}
		sort.Strings(gap)
		out = append(out, fmt.Sprintf("locale %s: %d/%d keys, %d gap(s)", strings.TrimSuffix(filepath.Base(file), ".json"), len(english)-len(gap), len(english), len(gap)))
	}
	return out
}

type entry struct {
	Key   string
	Value json.RawMessage
}

// readOrdered decodes a flat JSON object preserving its key order.
func readOrdered(path string) ([]entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("%s: catalog must be a JSON object", path)
	}
	var entries []entry
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := keyTok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		entries = append(entries, entry{Key: key, Value: raw})
	}
	return entries, nil
}

// writeOrdered rewrites the catalog preserving order and value formatting.
func writeOrdered(path string, entries []entry) error {
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, e := range entries {
		key, err := json.Marshal(e.Key)
		if err != nil {
			return err
		}
		var value any
		if err := json.Unmarshal(e.Value, &value); err != nil {
			return fmt.Errorf("%s: %w", e.Key, err)
		}
		formatted, err := json.MarshalIndent(value, "  ", "  ")
		if err != nil {
			return err
		}
		// Indent continuation lines by the two spaces of the top-level object.
		formatted = bytes.ReplaceAll(formatted, []byte("\n"), []byte("\n  "))
		fmt.Fprintf(&buf, "  %s: %s", key, formatted)
		if i < len(entries)-1 {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("}\n")
	return os.WriteFile(path, buf.Bytes(), 0o644)
}
