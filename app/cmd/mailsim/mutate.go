package main

import (
	"bytes"
	"fmt"
	"mime"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// emlSource is one loaded template file.
type emlSource struct {
	name string
	data []byte
}

// loadSources reads either a single template or every *.eml file in a
// directory. Directory entries are sorted so runs stay deterministic.
func loadSources(templatePath, dirPath string) ([]emlSource, error) {
	if templatePath != "" {
		data, err := os.ReadFile(templatePath)
		if err != nil {
			return nil, fmt.Errorf("read template: %w", err)
		}
		return []emlSource{{name: filepath.Base(templatePath), data: data}}, nil
	}

	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, fmt.Errorf("read directory: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var sources []emlSource
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".eml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dirPath, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}
		sources = append(sources, emlSource{name: e.Name(), data: data})
	}
	if len(sources) == 0 {
		return nil, fmt.Errorf("no *.eml files found in %s", dirPath)
	}
	return sources, nil
}

type headerField struct {
	name  string
	value string
}

// splitHeaderBody splits a raw message into logical header fields and body.
// Folded header lines are unfolded into a single value.
func splitHeaderBody(raw []byte) ([]headerField, []byte) {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	var headerBlock []byte
	var body []byte
	if idx < 0 {
		headerBlock = raw
	} else {
		headerBlock = raw[:idx]
		body = raw[idx+4:]
	}

	var fields []headerField
	for _, line := range strings.Split(string(headerBlock), "\r\n") {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(fields) > 0 {
			fields[len(fields)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue // drop malformed header lines rather than corrupting the message
		}
		fields = append(fields, headerField{name: strings.TrimSpace(name), value: strings.TrimSpace(value)})
	}
	return fields, body
}

func renderFields(fields []headerField) []byte {
	var b bytes.Buffer
	for _, f := range fields {
		b.WriteString(f.name)
		b.WriteString(": ")
		b.WriteString(sanitizeHeader(f.value))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func headerValue(fields []headerField, name string) string {
	for _, f := range fields {
		if strings.EqualFold(f.name, name) {
			return f.value
		}
	}
	return ""
}

// stripSubjectPrefix removes common reply/forward markers so mutation does not
// stack "Re: Fwd: Re:" forever.
func stripSubjectPrefix(s string) string {
	for {
		trimmed := strings.TrimSpace(s)
		switch {
		case strings.HasPrefix(strings.ToLower(trimmed), "re:"):
			s = trimmed[3:]
		case strings.HasPrefix(strings.ToLower(trimmed), "fwd:"):
			s = trimmed[4:]
		case strings.HasPrefix(strings.ToLower(trimmed), "[external]"):
			s = trimmed[len("[external]"):]
		default:
			return strings.TrimSpace(s)
		}
	}
}

func (g *generator) mutateFrom(v string) string {
	a, err := mail.ParseAddress(v)
	if err != nil {
		return sanitizeHeader(v)
	}
	display := g.rng.fullName()
	if g.rng.Bool() {
		display = g.rng.pick(companyNames) + " Accounts"
	}
	return fmt.Sprintf("%s <%s>", display, a.Address)
}

// mutateHeaders rewrites Subject, From display name, Date and Message-ID while
// leaving every other header untouched.
func (g *generator) mutateHeaders(fields []headerField) []headerField {
	prefixes := []string{"", "Re: ", "Fwd: ", "[External] ", "Updated: "}
	seen := map[string]bool{}
	out := make([]headerField, 0, len(fields)+4)

	for _, f := range fields {
		lname := strings.ToLower(f.name)
		switch lname {
		case "subject", "from", "date", "message-id":
			if seen[lname] {
				continue // drop duplicates of the headers we rewrite
			}
			seen[lname] = true
		}
		switch lname {
		case "subject":
			f.value = g.opts.SubjectPrefix + g.rng.pick(prefixes) + stripSubjectPrefix(f.value)
		case "from":
			f.value = g.mutateFrom(f.value)
		case "date":
			f.value = g.date().Format(time.RFC1123Z)
		case "message-id":
			f.value = g.messageID("mailsim.test")
		}
		out = append(out, f)
	}

	if !seen["from"] {
		from := g.opts.FromHeader
		if from == "" {
			from = g.opts.From
		}
		out = append(out, headerField{"From", from})
	}
	if !seen["subject"] {
		out = append(out, headerField{"Subject", g.opts.SubjectPrefix + g.rng.pick(prefixes) + "mailsim message"})
	}
	if !seen["date"] {
		out = append(out, headerField{"Date", g.date().Format(time.RFC1123Z)})
	}
	if !seen["message-id"] {
		out = append(out, headerField{"Message-ID", g.messageID("mailsim.test")})
	}
	return out
}

// mutateBody appends a benign sentence. For multipart messages the sentence is
// added as a fresh text/plain part before the closing boundary, so the MIME
// structure of the original is never corrupted.
func (g *generator) mutateBody(contentType string, body []byte) []byte {
	sentence := toCRLF(g.rng.pick(benignSentences))

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err == nil && strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return body
		}
		closing := []byte("--" + boundary + "--")
		idx := bytes.LastIndex(body, closing)
		if idx < 0 {
			return body
		}
		part := "\r\n--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + sentence + "\r\n"
		out := make([]byte, 0, len(body)+len(part))
		out = append(out, body[:idx]...)
		out = append(out, part...)
		out = append(out, body[idx:]...)
		return out
	}

	out := append([]byte(nil), body...)
	if len(out) > 0 && !bytes.HasSuffix(out, []byte("\r\n")) {
		out = append(out, '\r', '\n')
	}
	out = append(out, []byte("\r\n"+sentence+"\r\n")...)
	return out
}

// mutateSource loads one template message, applies the allowed mutations and
// labels it with a category inferred from the file name (unless -category was
// given explicitly).
func (g *generator) mutateSource(src emlSource) *simMessage {
	raw := []byte(toCRLF(string(src.data)))
	fields, body := splitHeaderBody(raw)
	fields = g.mutateHeaders(fields)
	body = g.mutateBody(headerValue(fields, "Content-Type"), body)

	eml := append(renderFields(fields), body...)

	category := inferCategory(src.name)
	if g.opts.ForceCategory {
		category = g.chooseCategory()
	}
	return &simMessage{
		Category: category,
		Subject:  headerValue(fields, "Subject"),
		From:     headerValue(fields, "From"),
		To:       append([]string(nil), g.opts.To...),
		EML:      eml,
	}
}

// inferCategory maps a sample file name onto a category for reporting.
func inferCategory(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "phish"), strings.Contains(n, "smuggl"), strings.Contains(n, "hidden"), strings.Contains(n, "novel"):
		return CatPhish
	case strings.Contains(n, "bec"), strings.Contains(n, "fraud"):
		return CatBEC
	case strings.Contains(n, "dga"):
		return CatDGA
	case strings.Contains(n, "auth"):
		return CatAuthFail
	case strings.Contains(n, "dmarc"):
		return CatDMARC
	case strings.Contains(n, "clean"), strings.Contains(n, "newsletter"):
		return CatClean
	case strings.Contains(n, "malware"), strings.Contains(n, "virus"):
		return CatMalware
	default:
		return CatMutated
	}
}
