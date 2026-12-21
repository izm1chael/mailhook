package pdfjs

import (
	"regexp"
	"strconv"
	"strings"
)

// Behavioural token vocabulary for JavaScript recovered from PDFs. Tokens are
// stable identifiers documented in docs/ATTACHMENT-ANALYSIS.md.
const (
	TokenURL        = "pdf_js_url"        // #nosec G101 -- behavioural token identifier, not a credential
	TokenCommand    = "pdf_js_command"    // #nosec G101 -- behavioural token identifier, not a credential
	TokenShellcode  = "pdf_js_shellcode"  // #nosec G101 -- behavioural token identifier, not a credential
	TokenObfuscated = "pdf_js_obfuscated" // #nosec G101 -- behavioural token identifier, not a credential
	TokenEval       = "pdf_js_eval"       // #nosec G101 -- behavioural token identifier, not a credential
	TokenExfil      = "pdf_js_exfil"      // #nosec G101 -- behavioural token identifier, not a credential
	TokenLaunch     = "pdf_js_launch"     // #nosec G101 -- behavioural token identifier, not a credential
)

// Signal is one classified JavaScript indicator.
type Signal struct {
	Token    string `json:"token"`
	Count    int    `json:"count"`
	Evidence string `json:"evidence,omitempty"`
}

const maxJSEvidence = 200

func evidence(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return '.'
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxJSEvidence {
		s = s[:maxJSEvidence] + "…"
	}
	return s
}

var (
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>()]+`)
	ipPattern  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

var commandIndicators = []string{
	"powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "wscript",
	"cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
	"schtasks", "wmic ", "/bin/sh", "bash -c", "osascript", "curl ", "wget ",
	"nc.exe", "netcat", "shellcode", "createprocess",
}

var exfilIndicators = []string{
	"xmlhttprequest", "activexobject", "sendbeacon", "websocket", "fetch(",
	".send(", "new image", "document.location", "$.ajax", "navigator.send",
	"window.location",
}

var launchIndicators = []string{
	"app.launchurl", "launchurl", "exportdataobject", "submitform",
	"execmenuitem", "opendoc(", "app.opendoc",
}

// Classify inspects the deobfuscation result and the raw source for
// behavioural tokens. It never executes anything.
func Classify(res Result, raw string) []Signal {
	var out []Signal
	add := func(token, ev string, count int) {
		if count <= 0 {
			return
		}
		out = append(out, Signal{Token: token, Count: count, Evidence: evidence(ev)})
	}

	// URLs: recovered strings first, then the raw source as a fallback.
	var urls []string
	for _, s := range res.Strings {
		urls = append(urls, urlPattern.FindAllString(s, 8)...)
	}
	if len(urls) == 0 {
		urls = urlPattern.FindAllString(raw, 8)
	}
	var ips []string
	for _, s := range res.Strings {
		for _, ip := range ipPattern.FindAllString(s, 8) {
			if validIPv4(ip) {
				ips = append(ips, ip)
			}
		}
	}
	if len(urls) > 0 {
		add(TokenURL, strings.Join(trimURLs(urls), " "), len(urls))
	} else if len(ips) > 0 {
		add(TokenURL, strings.Join(dedupe(ips), " "), len(ips))
	}

	sources := append([]string{raw}, res.Strings...)
	for _, s := range sources {
		l := strings.ToLower(s)
		if marker := firstContained(l, commandIndicators); marker != "" {
			add(TokenCommand, marker+": "+s, 1)
		}
		if marker := firstContained(l, exfilIndicators); marker != "" {
			add(TokenExfil, marker+": "+s, 1)
		}
		if marker := firstContained(l, launchIndicators); marker != "" {
			add(TokenLaunch, marker+": "+s, 1)
		}
		if ok, ev := shellcodeEvidence(s); ok {
			add(TokenShellcode, ev, 1)
		}
	}
	if res.Eval {
		add(TokenEval, "eval depth "+strconv.Itoa(res.EvalDepth), 1)
	}
	if res.Obfuscated >= 2 || (res.Eval && res.EvalDepth > 1) {
		add(TokenObfuscated, strconv.Itoa(res.Obfuscated)+" transforms, eval depth "+strconv.Itoa(res.EvalDepth), res.Obfuscated)
	}
	return out
}

func trimURLs(urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		out = append(out, strings.TrimRight(u, ".,;"))
	}
	return dedupe(out)
}

func dedupe(in []string) []string {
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

func firstContained(lower string, markers []string) string {
	for _, marker := range markers {
		if strings.Contains(lower, marker) {
			return marker
		}
	}
	return ""
}

// shellcodeEvidence recognises encoded-buffer shapes: dense \xNN or %uNNNN
// escapes with NOP/int3 bytes, long hex strings, or explicit shellcode terms.
func shellcodeEvidence(s string) (bool, string) {
	lower := strings.ToLower(s)
	hexEsc := strings.Count(lower, `\x`)
	pctU := strings.Count(lower, "%u")
	nops := strings.Count(lower, `\x90`) + strings.Count(lower, "%u90")
	int3 := strings.Count(lower, `\xcc`) + strings.Count(lower, "%ucc")
	switch {
	case strings.Contains(lower, "shellcode") || strings.Contains(lower, "heap spray"):
		return true, "explicit shellcode term: " + s
	case hexEsc >= 20 && (nops >= 4 || int3 >= 2):
		return true, "hex escape buffer: " + s
	case pctU >= 20 && nops >= 4:
		return true, "%u escape buffer: " + s
	case len(s) >= 160 && len(s) <= 64<<10 && isHexOnly(s) && hasDigitAndAlpha(s):
		return true, "long hex buffer: " + s
	}
	return false, ""
}

func isHexOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasDigitAndAlpha(s string) bool {
	var digit, alpha bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digit = true
		} else {
			alpha = true
		}
	}
	return digit && alpha
}

func validIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return false
		}
	}
	return true
}
