package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture creates a minimal MailHook tree under a temp dir.
func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runFixture(t *testing.T, root string, write, strict bool) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(root, "web/i18n/locales/en.json", "web/templates", write, strict, &out, &errOut)
	return code, out.String() + errOut.String()
}

const baseCatalog = `{
  "_meta.locale": "en",
  "_meta.name": "English",
  "_date.short": "Jan 2, 2006"
}`

func TestExtractionIgnoresComments(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": `{
  "_meta.locale": "en",
  "real.action": "Action",
  "real.js": "JS",
  "real.script": "Script"
}`,
		"web/templates/page.html": `{{/* t "ignored.template.comment" */}}
<!-- t('ignored.html.comment') -->
<p>{{t "real.action"}}</p>
<span x-text="t('real.js')"></span>
<script>var x = t('real.script');</script>`,
	})
	code, out := runFixture(t, root, false, false)
	if code != 0 {
		t.Fatalf("exit = %d, out = %s", code, out)
	}
	if strings.Contains(out, "ignored") {
		t.Errorf("comment-only occurrences were extracted: %s", out)
	}
}

func TestMissingKeyExitsNonZeroWithPosition(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": baseCatalog,
		"web/templates/page.html":  "<div>\n  <p>{{t \"missing.key\"}}</p>\n</div>\n",
	})
	code, out := runFixture(t, root, false, false)
	if code != 1 {
		t.Fatalf("exit = %d, want 1 (out = %s)", code, out)
	}
	if !strings.Contains(out, "missing in en: missing.key") {
		t.Errorf("output does not name the missing key: %s", out)
	}
	if !strings.Contains(out, "page.html:2:") {
		t.Errorf("output is not position-aware: %s", out)
	}
}

func TestWriteAddsMissingEnglishKeysInOrder(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": baseCatalog,
		"web/templates/page.html":  `{{t "z.key"}}{{t "a.key"}}`,
	})
	code, out := runFixture(t, root, true, false)
	if code != 0 {
		t.Fatalf("exit = %d, out = %s", code, out)
	}
	data, err := os.ReadFile(filepath.Join(root, "web/i18n/locales/en.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Index(text, `"_meta.locale"`) > strings.Index(text, `"z.key"`) {
		t.Errorf("existing order was not preserved:\n%s", text)
	}
	for _, key := range []string{`"z.key": "z.key"`, `"a.key": "a.key"`} {
		if !strings.Contains(text, key) {
			t.Errorf("catalog missing %s:\n%s", key, text)
		}
	}
	// A second run must be clean: the placeholders now satisfy the checker.
	if code, out := runFixture(t, root, false, false); code != 0 {
		t.Fatalf("second run exit = %d, out = %s", code, out)
	}
}

func TestGoASTScanning(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": baseCatalog,
		"web/handlers/foo.go": `package handlers

// i18n.Key("ignored.comment")
func foo() {
	_ = i18n.Key("go.key")
	_ = i18n.Msg("go.msg")
	_ = map[string]string{"ErrorKey": "go.error", "MessageKey": "go.message"}
	_ = i18n.Key(dynamic)
}`,
	})
	code, out := runFixture(t, root, false, false)
	if code != 1 {
		t.Fatalf("exit = %d, out = %s", code, out)
	}
	for _, key := range []string{"go.key", "go.msg", "go.error", "go.message"} {
		if !strings.Contains(out, key) {
			t.Errorf("missing Go key %q in output: %s", key, out)
		}
	}
	if strings.Contains(out, "ignored.comment") {
		t.Errorf("commented Go key extracted: %s", out)
	}
}

func TestUnusedKeysOnlyFailInStrictMode(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": `{
  "_meta.locale": "en",
  "used.key": "Used",
  "stale.key": "Stale"
}`,
		"web/templates/page.html": `{{t "used.key"}}`,
	})
	code, out := runFixture(t, root, false, false)
	if code != 0 {
		t.Fatalf("non-strict exit = %d, out = %s", code, out)
	}
	if !strings.Contains(out, "unused in en:  stale.key") {
		t.Errorf("unused key not reported: %s", out)
	}
	if code, _ := runFixture(t, root, false, true); code != 1 {
		t.Fatalf("strict exit = %d, want 1", code)
	}
}

func TestLocaleGapsReported(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json": `{"_meta.locale":"en","a.key":"A","b.key":"B"}`,
		"web/i18n/locales/de.json": `{"_meta.locale":"de","a.key":"A"}`,
		"web/templates/page.html":  `{{t "a.key"}}{{t "b.key"}}`,
	})
	code, out := runFixture(t, root, false, false)
	if code != 0 {
		t.Fatalf("exit = %d, out = %s", code, out)
	}
	if !strings.Contains(out, "locale de:") || !strings.Contains(out, "gap(s)") {
		t.Errorf("per-locale gaps not reported: %s", out)
	}
}

func TestInvalidTemplateFails(t *testing.T) {
	root := fixture(t, map[string]string{
		"web/i18n/locales/en.json":  baseCatalog,
		"web/templates/broken.html": `{{t "unterminated}}`,
	})
	if code, _ := runFixture(t, root, false, false); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}
