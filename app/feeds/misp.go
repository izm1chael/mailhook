package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultGenericFeedMaxBytes bounds one generic feed download, both the
	// compressed body and the decompressed payload.
	DefaultGenericFeedMaxBytes int64 = 64 << 20

	// genericFeedFetchTimeout bounds a single HTTP request for a generic feed.
	genericFeedFetchTimeout = 2 * time.Minute

	// maxMISPDirectoryFiles bounds how many event files are read from one MISP
	// feed directory manifest.
	maxMISPDirectoryFiles = 512

	// maxMISPJSONDepth bounds recursive traversal of MISP JSON documents.
	maxMISPJSONDepth = 64
)

// FeedFormat identifies the wire format of a generic threat feed.
type FeedFormat string

const (
	// FeedFormatAuto detects JSON (MISP) versus CSV/line data from the payload.
	FeedFormatAuto FeedFormat = "auto"
	// FeedFormatMISP is a MISP JSON export: events, attributes or a restSearch response.
	FeedFormatMISP FeedFormat = "misp"
	// FeedFormatMISPDirectory is a MISP feed directory: manifest.json plus event files
	// (and an optional hashes.csv for integrity checking).
	FeedFormatMISPDirectory FeedFormat = "misp-feed"
	// FeedFormatCSV is delimited data with configurable value and comment columns.
	FeedFormatCSV FeedFormat = "csv"
	// FeedFormatLines is a plain one-indicator-per-line list.
	FeedFormatLines FeedFormat = "lines"
)

// FeedAuth configures authentication for a generic feed. When Query is set the
// key is appended as that query parameter; otherwise the key is sent verbatim
// in Header (default "Authorization").
type FeedAuth struct {
	Header string // header name, default "Authorization"
	Key    string // token value
	Query  string // query parameter name (takes precedence over Header)
}

func (a FeedAuth) headerName() string {
	if a.Header != "" {
		return a.Header
	}
	return "Authorization"
}

// FeedDefinition describes an additional generic feed consumed by the Manager.
// Only Name and URL are required.
type FeedDefinition struct {
	Name   string
	URL    string
	Format FeedFormat
	Auth   FeedAuth

	// ValueColumn is the zero-based CSV column holding the indicator (default 0).
	ValueColumn int
	// CommentColumn is an optional zero-based CSV column holding a comment.
	// Rows whose comment starts with '#' are skipped. -1 disables it.
	CommentColumn int
	// Delimiter overrides the CSV delimiter (default ',').
	Delimiter rune
	// SkipHeader drops the first CSV row.
	SkipHeader bool
	// IncludeNonIDs includes MISP attributes explicitly marked to_ids=false.
	IncludeNonIDs bool
	// MaxBytes overrides DefaultGenericFeedMaxBytes for this feed.
	MaxBytes int64
}

// mispFeed consumes a generic MISP JSON, MISP feed directory or CSV/line feed.
type mispFeed struct {
	def FeedDefinition
}

var _ feed = mispFeed{}

func (f mispFeed) Name() string { return f.def.Name }

func (f mispFeed) maxBytes() int64 {
	if f.def.MaxBytes > 0 {
		return f.def.MaxBytes
	}
	return DefaultGenericFeedMaxBytes
}

func (f mispFeed) Fetch(ctx context.Context, _ string) ([]string, error) {
	if strings.TrimSpace(f.def.URL) == "" {
		return nil, fmt.Errorf("feed %q: empty URL", f.def.Name)
	}
	if f.isDirectory() {
		return f.fetchMISPDirectory(ctx)
	}
	raw, err := f.fetchRaw(ctx, f.def.URL)
	if err != nil {
		return nil, err
	}
	body, err := decodeFeedBody(raw, f.maxBytes())
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	return f.parseBody(ctx, body)
}

func (f mispFeed) isDirectory() bool {
	switch f.def.Format {
	case FeedFormatMISPDirectory:
		return true
	case FeedFormatMISP, FeedFormatCSV, FeedFormatLines:
		return false
	}
	u, err := url.Parse(f.def.URL)
	return err == nil && path.Base(u.Path) == "manifest.json"
}

func (f mispFeed) parseBody(ctx context.Context, body []byte) ([]string, error) {
	format := f.def.Format
	if format == "" || format == FeedFormatAuto {
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			format = FeedFormatMISP
		} else {
			format = FeedFormatCSV
		}
	}
	switch format {
	case FeedFormatMISP:
		return parseMISPJSON(ctx, body, f.def.IncludeNonIDs)
	case FeedFormatCSV:
		return parseGenericCSV(ctx, body, f.def)
	case FeedFormatLines:
		return parseIndicatorLines(ctx, body)
	default:
		return nil, fmt.Errorf("feed %q: unsupported format %q", f.def.Name, format)
	}
}

// fetchRaw performs the authenticated GET and returns the response body,
// bounded to the feed's maximum size. Non-200 responses are errors.
func (f mispFeed) fetchRaw(ctx context.Context, rawURL string) ([]byte, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, genericFeedFetchTimeout)
	defer cancel()

	reqURL := rawURL
	if f.def.Auth.Key != "" && f.def.Auth.Query != "" {
		reqURL = withQueryParam(rawURL, f.def.Auth.Query, f.def.Auth.Key)
	}
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	req.Header.Set("User-Agent", "MailHook/1.0")
	if f.def.Auth.Key != "" && f.def.Auth.Query == "" {
		req.Header.Set(f.def.Auth.headerName(), f.def.Auth.Key)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) //nolint:errcheck
		return nil, fmt.Errorf("feed %q: HTTP %d from %s", f.def.Name, resp.StatusCode, rawURL)
	}
	raw, err := readBounded(resp.Body, f.maxBytes())
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	return raw, nil
}

func withQueryParam(rawURL, key, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// readBounded reads at most max bytes and fails if the input is larger.
func readBounded(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("download exceeds maximum size of %d bytes", max)
	}
	return data, nil
}

var utf8BOM = []byte{0xef, 0xbb, 0xbf}

func stripBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, utf8BOM)
}

// decodeFeedBody strips a UTF-8 BOM and transparently gunzips the payload,
// enforcing the size cap again after decompression.
func decodeFeedBody(raw []byte, maxBytes int64) ([]byte, error) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		body, err := readBounded(zr, maxBytes)
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		return stripBOM(body), nil
	}
	return stripBOM(raw), nil
}

// parseMISPJSON extracts domain, hostname, URL and IP indicators from any MISP
// JSON document shape (event export, restSearch response, feed file). It walks
// the document recursively so nested Event/Object/Attribute containers work.
func parseMISPJSON(ctx context.Context, raw []byte, includeNonIDs bool) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("misp: decode JSON: %w", err)
	}
	var out []string
	walkMISP(ctx, root, includeNonIDs, &out, 0)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return dedupeStrings(out), nil
}

func walkMISP(ctx context.Context, node any, includeNonIDs bool, out *[]string, depth int) {
	if depth > maxMISPJSONDepth || ctx.Err() != nil {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if attrs, ok := v["Attribute"].([]any); ok {
			for _, a := range attrs {
				if attr, ok := a.(map[string]any); ok {
					if ind := mispAttributeIndicator(attr, includeNonIDs); ind != "" {
						*out = append(*out, ind)
					}
				}
			}
		}
		for key, child := range v {
			if key == "Attribute" {
				continue // already consumed above
			}
			walkMISP(ctx, child, includeNonIDs, out, depth+1)
		}
	case []any:
		for _, child := range v {
			walkMISP(ctx, child, includeNonIDs, out, depth+1)
		}
	}
}

func mispAttributeIndicator(attr map[string]any, includeNonIDs bool) string {
	typ, _ := attr["type"].(string)
	value, _ := attr["value"].(string)
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !includeNonIDs {
		if toIDs, ok := mispBool(attr["to_ids"]); ok && !toIDs {
			return ""
		}
	}
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "domain", "hostname", "url", "ip-dst", "ip-src":
		return normalizeIndicator(value)
	default:
		return ""
	}
}

// mispBool accepts the bool, string and numeric forms MISP uses for to_ids.
func mispBool(v any) (val, ok bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true":
			return true, true
		case "0", "false":
			return false, true
		}
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n != 0, true
		}
	case float64:
		return x != 0, true
	}
	return false, false
}

// normalizeIndicator turns a feed value (URL, domain, hostname or IP) into the
// URL-shaped key the Manager index expects: domains become http://<domain>/ and
// bare IPs become http://<ip>/ so normalizeURL/normalizeHostPath see a host.
// Values that cannot be represented in a URL host index (hashes, CIDR ranges,
// free text) are dropped.
func normalizeIndicator(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.Trim(v, "\"'")
	if v == "" || strings.HasPrefix(v, "#") {
		return ""
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			return ""
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			u.Host = strings.ToLower(u.Host)
			return u.String()
		default:
			return ""
		}
	}
	if ind := ipIndicator(v); ind != "" {
		return ind
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return "" // a network cannot be represented as a single host key
	}
	// Host or host/path without a scheme.
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimSuffix(v, ".")
	u, err := url.Parse("http://" + v)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !validFeedHost(host) {
		return ""
	}
	hostPort := strings.ToLower(u.Host)
	if u.Path == "" || u.Path == "/" {
		return "http://" + hostPort + "/"
	}
	return "http://" + hostPort + u.Path
}

// ipIndicator maps an IP (optionally with a port or IPv6 brackets) to a URL.
func ipIndicator(v string) string {
	host, port := v, ""
	if h, p, err := net.SplitHostPort(v); err == nil {
		host, port = h, p
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return ""
	}
	h := ip.String()
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if port != "" {
		h += ":" + port
	}
	return "http://" + h + "/"
}

func validFeedHost(host string) bool {
	if host == "" || !strings.Contains(host, ".") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return true
}

// parseGenericCSV reads indicators from a configurable CSV column. Lines are
// parsed independently, so one malformed line never aborts (or hides the rest
// of) the feed. Multi-line quoted fields are not supported, which is fine for
// indicator feeds where every entry is a single line.
func parseGenericCSV(ctx context.Context, raw []byte, def FeedDefinition) ([]string, error) {
	var out []string
	br := bufio.NewReader(bytes.NewReader(raw))
	row := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, err := br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			row++
			if !(def.SkipHeader && row == 1) {
				if ind := parseCSVLine(line, def); ind != "" {
					out = append(out, ind)
				}
			}
		}
		if err != nil {
			break // io.EOF, or an impossible read error on a bytes.Reader
		}
	}
	return dedupeStrings(out), nil
}

// parseCSVLine parses one CSV row and returns its indicator, or "" when the
// row is malformed or holds no usable value.
func parseCSVLine(line string, def FeedDefinition) string {
	r := csv.NewReader(strings.NewReader(line))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	r.TrimLeadingSpace = true
	if def.Delimiter != 0 {
		r.Comma = def.Delimiter
	}
	rec, err := r.Read()
	if err != nil || def.ValueColumn < 0 || def.ValueColumn >= len(rec) {
		return ""
	}
	if def.CommentColumn >= 0 && def.CommentColumn < len(rec) {
		if strings.HasPrefix(strings.TrimSpace(rec[def.CommentColumn]), "#") {
			return ""
		}
	}
	return normalizeIndicator(rec[def.ValueColumn])
}

// parseIndicatorLines reads one indicator per line, skipping blanks and '#' comments.
func parseIndicatorLines(ctx context.Context, raw []byte) ([]string, error) {
	var out []string
	br := bufio.NewReader(bytes.NewReader(raw))
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, err := br.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			if ind := normalizeIndicator(line); ind != "" {
				out = append(out, ind)
			}
		}
		if err != nil {
			break // io.EOF, or an impossible read error on a bytes.Reader
		}
	}
	return dedupeStrings(out), nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// fetchMISPDirectory loads a MISP feed directory: manifest.json lists the
// event files, and hashes.csv (when present) verifies their SHA-256 digests.
func (f mispFeed) fetchMISPDirectory(ctx context.Context) ([]string, error) {
	base, manifestURL := f.directoryBase()
	raw, err := f.fetchRaw(ctx, manifestURL)
	if err != nil {
		return nil, err
	}
	body, err := decodeFeedBody(raw, f.maxBytes())
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	files, err := parseMISPManifest(body)
	if err != nil {
		return nil, fmt.Errorf("feed %q: %w", f.def.Name, err)
	}
	if len(files) > maxMISPDirectoryFiles {
		files = files[:maxMISPDirectoryFiles]
	}

	hashes := make(map[string]string)
	hashesURL, err := joinFeedURL(base, "hashes.csv")
	if err != nil {
		hashesURL = base + "/hashes.csv"
	}
	if hraw, herr := f.fetchRaw(ctx, hashesURL); herr == nil {
		if hbody, derr := decodeFeedBody(hraw, f.maxBytes()); derr == nil {
			hashes = parseMISPHashes(hbody)
		}
	} else if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	var out []string
	loaded := 0
	for _, name := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fileURL, err := joinFeedURL(base, name)
		if err != nil {
			continue
		}
		raw, err := f.fetchRaw(ctx, fileURL)
		if err != nil {
			continue // one bad file must not abort the directory
		}
		body, err := decodeFeedBody(raw, f.maxBytes())
		if err != nil {
			continue
		}
		if want, ok := hashes[name]; ok && !hashMatches(body, want) {
			continue
		}
		if want, ok := hashes[path.Base(name)]; ok && !hashMatches(body, want) {
			continue
		}
		inds, err := parseMISPJSON(ctx, body, f.def.IncludeNonIDs)
		if err != nil {
			continue
		}
		out = append(out, inds...)
		loaded++
	}
	if loaded == 0 && len(files) > 0 {
		return nil, fmt.Errorf("feed %q: no files could be loaded from %s", f.def.Name, manifestURL)
	}
	return dedupeStrings(out), nil
}

// directoryBase returns the feed directory base URL and its manifest URL.
func (f mispFeed) directoryBase() (base, manifest string) {
	u, err := url.Parse(f.def.URL)
	if err != nil {
		base = strings.TrimSuffix(f.def.URL, "/")
		return base, base + "/manifest.json"
	}
	if path.Base(u.Path) == "manifest.json" {
		u.Path = path.Dir(u.Path)
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	manifestU := *u
	manifestU.Path = u.Path + "/manifest.json"
	return strings.TrimSuffix(u.String(), "/"), manifestU.String()
}

func joinFeedURL(base, name string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + strings.TrimPrefix(name, "/")
	return u.String(), nil
}

// parseMISPManifest extracts the event file names from a manifest.json.
func parseMISPManifest(raw []byte) ([]string, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("misp manifest: %w", err)
	}
	var entries []any
	found := false
	switch v := root.(type) {
	case map[string]any:
		if files, ok := v["files"].([]any); ok {
			entries, found = files, true
		}
	case []any:
		entries, found = v, true
	}
	if !found {
		return nil, fmt.Errorf("misp manifest: missing files list")
	}

	files := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := ""
		switch v := entry.(type) {
		case string:
			name = v
		case map[string]any:
			for _, key := range []string{"file", "name", "filename"} {
				if s, ok := v[key].(string); ok && s != "" {
					name = s
					break
				}
			}
		}
		if name, ok := safeFeedPath(name); ok {
			files = append(files, name)
		}
	}
	return files, nil
}

// safeFeedPath rejects absolute paths and traversal in manifest entries.
func safeFeedPath(name string) (string, bool) {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "./")
	if name == "" || strings.HasPrefix(name, "/") {
		return "", false
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", false
		}
	}
	return name, true
}

// parseMISPHashes extracts filename → sha256 pairs from hashes.csv. Both
// "hash,filename" and "filename,hash" orders are accepted.
func parseMISPHashes(raw []byte) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		})
		if len(fields) < 2 {
			continue
		}
		a, b := fields[0], fields[1]
		switch {
		case isSHA256Hex(a):
			out[b] = strings.ToLower(a)
		case isSHA256Hex(b):
			out[a] = strings.ToLower(b)
		}
	}
	return out
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func hashMatches(data []byte, wantHex string) bool {
	sum := sha256.Sum256(data)
	return strings.EqualFold(hex.EncodeToString(sum[:]), wantHex)
}

func validFeedFormat(f FeedFormat) bool {
	switch f {
	case FeedFormatAuto, FeedFormatMISP, FeedFormatMISPDirectory, FeedFormatCSV, FeedFormatLines:
		return true
	}
	return false
}

// ParseFeedDefinitions parses a MAILHOOK_MISP_FEEDS-style specification.
// Entries are separated by newlines or semicolons and have the form
// "name|url[|format[|valueColumn[|commentColumn]]]". Formats are the FeedFormat
// values; empty fields keep their defaults.
func ParseFeedDefinitions(spec string) ([]FeedDefinition, error) {
	var defs []FeedDefinition
	entries := strings.FieldsFunc(spec, func(r rune) bool { return r == '\n' || r == ';' })
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		parts := strings.Split(entry, "|")
		if len(parts) < 2 {
			return nil, fmt.Errorf("feed definition %q: want name|url", entry)
		}
		def := FeedDefinition{
			Name:          strings.TrimSpace(parts[0]),
			URL:           strings.TrimSpace(parts[1]),
			Format:        FeedFormatAuto,
			CommentColumn: -1,
		}
		if def.Name == "" || def.URL == "" {
			return nil, fmt.Errorf("feed definition %q: name and URL are required", entry)
		}
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			def.Format = FeedFormat(strings.ToLower(strings.TrimSpace(parts[2])))
			if !validFeedFormat(def.Format) {
				return nil, fmt.Errorf("feed definition %q: unknown format %q", entry, def.Format)
			}
		}
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			n, err := strconv.Atoi(strings.TrimSpace(parts[3]))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("feed definition %q: invalid value column %q", entry, parts[3])
			}
			def.ValueColumn = n
		}
		if len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" {
			n, err := strconv.Atoi(strings.TrimSpace(parts[4]))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("feed definition %q: invalid comment column %q", entry, parts[4])
			}
			def.CommentColumn = n
		}
		defs = append(defs, def)
	}
	return defs, nil
}
