package vba

import (
	"regexp"
	"strconv"
	"strings"
)

// Behavioural token vocabulary. Tokens are stable identifiers consumed by the
// attachment scanner and documented in docs/ATTACHMENT-ANALYSIS.md.
const (
	TokenAutoExec         = "vba_autoexec"           // auto-exec entry point (AutoOpen, Workbook_Open, ...)
	TokenShell            = "vba_shell"              // generic command execution sink
	TokenPowerShell       = "vba_powershell"         // powershell invocation
	TokenCmd              = "vba_cmd"                // cmd.exe invocation
	TokenMshta            = "vba_mshta"              // mshta invocation
	TokenWscript          = "vba_wscript"            // wscript/cscript invocation
	TokenDownload         = "vba_download"           // network fetch / URLDownloadToFile / HTTP object
	TokenFileWriteStartup = "vba_file_write_startup" // #nosec G101 -- behavioural token identifier, not a credential (file written to a startup path)
	TokenRegistryRun      = "vba_registry_run"       // registry Run/RunOnce persistence
	TokenScheduledTask    = "vba_scheduled_task"     // scheduled task creation
	TokenWMI              = "vba_wmi"                // WMI process/startup access
	TokenCredentialAccess = "vba_credential_access"  // #nosec G101 -- behavioural token identifier, not a credential (credential/browser-secret access)
	TokenEnviron          = "vba_environ"            // Environ() environment access
	TokenEncoded          = "vba_encoded"            // base64/hex-looking origin data
	TokenObfuscation      = "vba_obfuscation"        // #nosec G101 -- behavioural token identifier, not a credential (string obfuscation constructs)
	TokenURL              = "vba_url"                // recovered URL
	TokenIP               = "vba_ip"                 // recovered IP address
	TokenSandboxEvasion   = "vba_sandbox_evasion"    // sandbox/VM/debugger checks
	TokenDownloadExecute  = "vba_download_execute"   // #nosec G101 -- behavioural token identifier, not a credential (download and execute in one call graph)
	TokenEncodedExecute   = "vba_encoded_execute"    // encoded payload reaches an exec sink
)

// Severity drives the attachment scanner's scoring.
type Severity int

const (
	SeverityWeak Severity = iota
	SeverityHigh
	SeverityCritical
)

// tokenSeverity is the fixed severity of every behavioural token. Auto-exec is
// a marker rather than a behaviour and is deliberately weak on its own.
var tokenSeverity = map[string]Severity{
	TokenAutoExec:         SeverityWeak,
	TokenShell:            SeverityHigh,
	TokenPowerShell:       SeverityHigh,
	TokenCmd:              SeverityHigh,
	TokenMshta:            SeverityHigh,
	TokenWscript:          SeverityHigh,
	TokenDownload:         SeverityHigh,
	TokenFileWriteStartup: SeverityHigh,
	TokenRegistryRun:      SeverityHigh,
	TokenScheduledTask:    SeverityHigh,
	TokenWMI:              SeverityHigh,
	TokenCredentialAccess: SeverityCritical,
	TokenEnviron:          SeverityWeak,
	TokenEncoded:          SeverityWeak,
	TokenObfuscation:      SeverityWeak,
	TokenURL:              SeverityWeak,
	TokenIP:               SeverityWeak,
	TokenSandboxEvasion:   SeverityHigh,
	TokenDownloadExecute:  SeverityCritical,
	TokenEncodedExecute:   SeverityCritical,
}

// SeverityOf returns the severity of a behavioural token. Unknown tokens are
// weak so a new token can never silently escalate a verdict.
func SeverityOf(token string) Severity {
	if sev, ok := tokenSeverity[token]; ok {
		return sev
	}
	return SeverityWeak
}

// IsBehaviouralToken reports whether token belongs to the VBA vocabulary.
func IsBehaviouralToken(token string) bool {
	_, ok := tokenSeverity[token]
	return ok
}

// Finding is one behavioural indicator recovered from a module.
type Finding struct {
	Token    string   `json:"token"`
	Severity Severity `json:"severity"`
	Module   string   `json:"module,omitempty"`
	Line     int      `json:"line,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
}

// maxEvidence caps one evidence string after escaping.
const maxEvidence = 200

// evidence builds a bounded, escaped evidence string from parts.
func evidence(parts ...string) string {
	s := strings.Join(parts, " ")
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
	if len(s) > maxEvidence {
		s = s[:maxEvidence] + "…"
	}
	return s
}

// autoExecNames are procedure names that Office invokes without user action.
var autoExecNames = map[string]struct{}{
	"autoopen": {}, "auto_open": {}, "autoexec": {}, "auto_exec": {},
	"document_open": {}, "document_close": {}, "document_new": {},
	"documentbeforeclose": {}, "documentbeforeprint": {}, "documentbeforesave": {},
	"workbook_open": {}, "workbook_activate": {}, "workbook_beforeclose": {},
	"workbook_beforesave": {}, "worksheet_activate": {}, "worksheet_change": {},
	"presentation_open": {}, "userform_initialize": {}, "userform_activate": {},
	"autoexit": {}, "auto_close": {}, "app_workbookopen": {},
}

func isAutoExecName(name string) bool {
	_, ok := autoExecNames[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// Command-family classifiers.
func commandFamily(cmd string) []string {
	l := strings.ToLower(cmd)
	var out []string
	switch {
	case strings.Contains(l, "powershell") || strings.Contains(l, "pwsh"):
		out = append(out, TokenPowerShell)
	case strings.Contains(l, "mshta"):
		out = append(out, TokenMshta)
	case strings.Contains(l, "wscript") || strings.Contains(l, "cscript"):
		out = append(out, TokenWscript)
	case strings.Contains(l, "cmd.exe") || strings.Contains(l, "cmd /c") || strings.Contains(l, "cmd /k") || strings.HasPrefix(strings.TrimSpace(l), "cmd"):
		out = append(out, TokenCmd)
	}
	return out
}

// downloadIndicators are API/object/method names that fetch remote content.
var downloadNames = map[string]struct{}{
	"urldownloadtofile": {}, "urldownloadtofilea": {}, "urldownloadtofilew": {},
	"urlmon": {}, "xmlhttp": {}, "serverxmlhttp": {}, "winhttprequest": {},
	"winhttp": {}, "internetopenurl": {}, "internetreadfile": {},
	"httpclient": {}, "webclient": {}, "downloadfile": {}, "downloadstring": {},
	"downloaddata": {}, "openurl": {},
}

func looksLikeDownloadName(name string) bool {
	_, ok := downloadNames[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// isStartupPath reports whether a path is an autostart location.
func isStartupPath(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range []string{
		`\startup\`, `\startup`, `/startup/`, `start menu\programs\startup`,
		`start menu/programs/startup`, `shell:startup`, `\start menu\startup`,
		`currentversion\run`, `currentversion/run`, `\run\`, `/run/`, `runonce`,
	} {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// isRegistryRun reports whether a registry path is a Run/RunOnce key.
func isRegistryRun(s string) bool {
	l := strings.ToLower(strings.ReplaceAll(s, "/", `\`))
	return strings.Contains(l, `currentversion\run`) ||
		strings.Contains(l, `currentversion\runonce`) ||
		strings.Contains(l, `\run\`) || strings.HasSuffix(l, `\run`) ||
		strings.Contains(l, `\runonce`)
}

// credentialIndicators are strings that signal credential or browser-secret
// access. They are deliberately specific artifacts, not the words "password"
// or "credential", so a benign password prompt does not trip the critical
// token.
var credentialIndicators = []string{
	"login data", "logins.json", "cookies.sqlite", "local state", "key3.db",
	"key4.db", "signons", "wallet.dat", "lsass", "mimikatz", "procdump",
	"comsvcs.dll", "minidump", "vaultcmd", "cmdkey", "ntds.dit",
	"sam\\sam", "dpapi", "cryptunprotectdata", "bcryptdecrypt",
	"chrome\\user data", "opera\\opera", "\\microsoft\\credentials",
}

func hasCredentialIndicator(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range credentialIndicators {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// sandboxIndicators are VM/sandbox/debugger detection strings. Generic words
// such as "username" are excluded on purpose: they are too common in benign
// macros.
var sandboxIndicators = []string{
	"sbiedll", "vmware", "virtualbox", "vbox", "qemu", "sandbox", "cuckoo",
	"wine_get", "isdebuggerpresent", "checkremotedebuggerpresent",
	"application.wait", "getcomputername", "bpvm",
}

func hasSandboxIndicator(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range sandboxIndicators {
		if strings.Contains(l, strings.ToLower(marker)) {
			return true
		}
	}
	return false
}

// scheduledTaskIndicators signal persistence through the task scheduler.
var scheduledTaskIndicators = []string{
	"schtasks", "schedule.service", "registertaskdefinition", "taskschd",
	"\\tasks\\", "task scheduler",
}

func hasScheduledTaskIndicator(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range scheduledTaskIndicators {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

// wmiIndicators signal WMI use.
var wmiIndicators = []string{
	"winmgmts:", "wbemscripting", "win32_process", "win32_startupcommand",
	"win32_service", "execquery", "swbemlocator", "wmiprvse",
}

func hasWMIIndicator(s string) bool {
	l := strings.ToLower(s)
	for _, marker := range wmiIndicators {
		if strings.Contains(l, marker) {
			return true
		}
	}
	return false
}

var (
	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ftp)://[^\s"'<>()]+`)
	ipPattern  = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// indicator is one recovered network indicator.
type indicator struct {
	token string
	value string
}

// extractIndicators finds URLs and dotted-quad IPs in a string.
func extractIndicators(s string) []indicator {
	var out []indicator
	for _, u := range urlPattern.FindAllString(s, 4) {
		u = strings.TrimRight(u, ".,;")
		out = append(out, indicator{token: TokenURL, value: u})
	}
	for _, ip := range ipPattern.FindAllString(s, 4) {
		if validIPv4(ip) {
			out = append(out, indicator{token: TokenIP, value: ip})
		}
	}
	return out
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

// base64LooksEncoded reports whether s plausibly is base64-encoded data.
func base64LooksEncoded(s string) bool {
	if len(s) < 24 || len(s) > 64<<10 {
		return false
	}
	var upper, lower, digit, pad int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		case c == '+' || c == '/':
		case c == '=':
			pad++
		case c == '\r' || c == '\n':
		default:
			return false
		}
	}
	if pad > 2 {
		return false
	}
	return upper > 0 && lower > 0 && digit > 0
}

// hexLooksEncoded reports whether s plausibly is hex-encoded data.
func hexLooksEncoded(s string) bool {
	if len(s) < 16 || len(s)%2 != 0 || len(s) > 64<<10 {
		return false
	}
	var digit, alpha int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit++
		case c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
			alpha++
		default:
			return false
		}
	}
	return digit > 0 && alpha > 0
}

// decoderKind classifies a function name as a base64/hex decoder when it is
// explicitly named as one ("Base64Decode", "b64decode", "HexToString", ...).
func decoderKind(name string) string {
	l := strings.ToLower(strings.TrimSpace(name))
	hasBase := strings.Contains(l, "base64") || strings.Contains(l, "b64")
	hasHex := strings.Contains(l, "hex")
	switch {
	case hasBase && (strings.Contains(l, "decode") || strings.Contains(l, "dec") || strings.Contains(l, "to") || strings.Contains(l, "en")):
		return "base64"
	case hasBase:
		return "base64"
	case hasHex && (strings.Contains(l, "decode") || strings.Contains(l, "dec") || strings.Contains(l, "tostr") || strings.Contains(l, "2str") || strings.Contains(l, "toascii")):
		return "hex"
	}
	return ""
}
