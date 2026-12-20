package main

import (
	"bytes"
	"io"
	"net/mail"
	"strings"
	"testing"
)

// testGenerator builds a generator with sane defaults for tests.
func testGenerator(t *testing.T, opts genOptions) *generator {
	t.Helper()
	if opts.Seed == 0 {
		opts.Seed = 1
	}
	if opts.From == "" {
		opts.From = "simulator@mailhook.test"
	}
	if opts.FromHeader == "" {
		opts.FromHeader = opts.From
	}
	if len(opts.To) == 0 {
		opts.To = []string{"user1@localhost"}
	}
	if len(opts.Weights) == 0 {
		opts.Weights = defaultWeights
	}
	g, err := newGenerator(opts)
	if err != nil {
		t.Fatalf("newGenerator: %v", err)
	}
	return g
}

func collect(g *generator, n int) []*simMessage {
	out := make([]*simMessage, 0, n)
	for range n {
		out = append(out, g.Next())
	}
	return out
}

// requireValidEML parses a message with net/mail and checks the RFC 5322
// headers mailsim promises to emit.
func requireValidEML(t *testing.T, eml []byte) *mail.Message {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(eml))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v\n---\n%s", err, eml)
	}
	for _, h := range []string{"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type"} {
		if m.Header.Get(h) == "" {
			t.Fatalf("missing %s header\n---\n%s", h, eml)
		}
	}
	if _, err := mail.ParseDate(m.Header.Get("Date")); err != nil {
		t.Fatalf("bad Date %q: %v", m.Header.Get("Date"), err)
	}
	if _, err := mail.ParseAddress(m.Header.Get("From")); err != nil {
		t.Fatalf("bad From %q: %v", m.Header.Get("From"), err)
	}
	if _, err := mail.ParseAddressList(m.Header.Get("To")); err != nil {
		t.Fatalf("bad To %q: %v", m.Header.Get("To"), err)
	}
	id := m.Header.Get("Message-ID")
	if !strings.HasPrefix(id, "<") || !strings.Contains(id, "@") || !strings.HasSuffix(id, ">") {
		t.Fatalf("malformed Message-ID %q", id)
	}
	if _, err := io.ReadAll(m.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	return m
}

func TestGeneratorDeterministic(t *testing.T) {
	opts := genOptions{Seed: 42, SubjectPrefix: "[sim] "}
	a := collect(testGenerator(t, opts), 40)
	b := collect(testGenerator(t, opts), 40)

	if len(a) != len(b) {
		t.Fatalf("length mismatch: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Category != b[i].Category {
			t.Fatalf("message %d category: %q vs %q", i, a[i].Category, b[i].Category)
		}
		if a[i].Subject != b[i].Subject {
			t.Fatalf("message %d subject: %q vs %q", i, a[i].Subject, b[i].Subject)
		}
		if !bytes.Equal(a[i].EML, b[i].EML) {
			t.Fatalf("message %d differs between runs with the same seed", i)
		}
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	a := collect(testGenerator(t, genOptions{Seed: 1}), 5)
	b := collect(testGenerator(t, genOptions{Seed: 2}), 5)
	for i := range a {
		if bytes.Equal(a[i].EML, b[i].EML) {
			t.Fatalf("message %d identical across different seeds", i)
		}
	}
}

func TestAllCategoriesProduceParseableEML(t *testing.T) {
	for _, cat := range allCategories {
		t.Run(cat, func(t *testing.T) {
			g := testGenerator(t, genOptions{
				Seed:    99,
				Weights: []weightedCategory{{cat: cat, weight: 1}},
			})
			for i, msg := range collect(g, 25) {
				if msg.Category != cat {
					t.Fatalf("message %d: category %q, want %q", i, msg.Category, cat)
				}
				requireValidEML(t, msg.EML)
			}
		})
	}
}

func TestUniqueMessageIDs(t *testing.T) {
	g := testGenerator(t, genOptions{Seed: 1234})
	seen := make(map[string]bool)
	for i, msg := range collect(g, 300) {
		m := requireValidEML(t, msg.EML)
		id := m.Header.Get("Message-ID")
		if seen[id] {
			t.Fatalf("message %d: duplicate Message-ID %q", i, id)
		}
		seen[id] = true
	}
}

func TestSubjectPrefixApplied(t *testing.T) {
	const prefix = "[mailsim] "
	g := testGenerator(t, genOptions{Seed: 5, SubjectPrefix: prefix})
	for i, msg := range collect(g, 20) {
		if !strings.HasPrefix(msg.Subject, prefix) {
			t.Fatalf("message %d: subject %q lacks prefix %q", i, msg.Subject, prefix)
		}
	}
}

func TestPhishPoolIncludesPunycodeAndLookalikes(t *testing.T) {
	var punycode, lookalike bool
	for _, d := range phishDomains {
		if strings.HasPrefix(d, "xn--") {
			punycode = true
		}
		if strings.ContainsAny(d, "0123456789") {
			lookalike = true
		}
	}
	if !punycode {
		t.Error("phish domain pool has no punycode domain")
	}
	if !lookalike {
		t.Error("phish domain pool has no brand lookalike")
	}
}

func TestDirMutationProducesParseableEML(t *testing.T) {
	g := testGenerator(t, genOptions{Seed: 77, DirPath: "../../testdata/eml"})
	seen := make(map[string]bool)
	for i, msg := range collect(g, 40) {
		m := requireValidEML(t, msg.EML)
		id := m.Header.Get("Message-ID")
		if seen[id] {
			t.Fatalf("message %d: duplicate mutated Message-ID %q", i, id)
		}
		seen[id] = true
	}
}

func TestTemplateMutationPreservesStructure(t *testing.T) {
	g := testGenerator(t, genOptions{Seed: 8, TemplatePath: "../../testdata/eml/html_smuggling.eml"})
	for i, msg := range collect(g, 10) {
		requireValidEML(t, msg.EML)
		if !bytes.Contains(msg.EML, []byte("Content-Type:")) {
			t.Fatalf("message %d lost its Content-Type header", i)
		}
	}
}

func TestDirAndTemplateAreDeterministic(t *testing.T) {
	opts := genOptions{Seed: 31, DirPath: "../../testdata/eml"}
	a := collect(testGenerator(t, opts), 20)
	b := collect(testGenerator(t, opts), 20)
	for i := range a {
		if !bytes.Equal(a[i].EML, b[i].EML) {
			t.Fatalf("mutated message %d is not deterministic", i)
		}
	}
}

func TestLoadSourcesRejectsEmptyDir(t *testing.T) {
	if _, err := loadSources("", t.TempDir()); err == nil {
		t.Fatal("expected an error for a directory without .eml files")
	}
}
