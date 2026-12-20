package scanners

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/izm1chael/mailhook/pipeline"
	"github.com/rest-mail/go-arc/pkg/arc"
	rdkim "github.com/rest-mail/go-dkim/pkg/dkim"
)

// fakeResolver is a deterministic AuthResolver for tests. Unknown names
// return a DNS "not found" error, exactly like a real NXDOMAIN.
type fakeResolver struct {
	mu    sync.Mutex
	txt   map[string][]string
	ips   map[string][]net.IP
	mx    map[string][]*net.MX
	ptr   map[string][]string
	hosts map[string][]string
	errs  map[string]error
	calls int
	// block makes every lookup wait for the context to expire (timeout tests).
	block bool
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{
		txt:   make(map[string][]string),
		ips:   make(map[string][]net.IP),
		mx:    make(map[string][]*net.MX),
		ptr:   make(map[string][]string),
		hosts: make(map[string][]string),
		errs:  make(map[string]error),
	}
}

func (r *fakeResolver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func (r *fakeResolver) enter(ctx context.Context, key string) error {
	r.mu.Lock()
	r.calls++
	block := r.block
	err := r.errs[key]
	r.mu.Unlock()
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

func dnsNotFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (r *fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := r.enter(ctx, "txt:"+name); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.txt[name]; ok {
		return v, nil
	}
	return nil, dnsNotFound(name)
}

func (r *fakeResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if err := r.enter(ctx, "ip:"+host); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.ips[host]; ok {
		return v, nil
	}
	return nil, dnsNotFound(host)
}

func (r *fakeResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if err := r.enter(ctx, "mx:"+name); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.mx[name]; ok {
		return v, nil
	}
	return nil, dnsNotFound(name)
}

func (r *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if err := r.enter(ctx, "ptr:"+addr); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.ptr[addr]; ok {
		return v, nil
	}
	return nil, dnsNotFound(addr)
}

func (r *fakeResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if err := r.enter(ctx, "host:"+host); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.hosts[host]; ok {
		return v, nil
	}
	return nil, dnsNotFound(host)
}

// signedMessage produces a DKIM-signed message (ed25519) and the matching
// selector._domainkey.<domain> TXT record.
func signedMessage(t *testing.T, domain, selector string) ([]byte, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	raw := []byte("From: Alice <alice@example.com>\r\n" +
		"To: Bob <bob@example.com>\r\n" +
		"Subject: signed message\r\n" +
		"Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n" +
		"Message-ID: <signed@example.com>\r\n" +
		"\r\n" +
		"Hello DKIM.\r\n")
	var out bytes.Buffer
	if err := dkim.Sign(&out, bytes.NewReader(raw), &dkim.SignOptions{
		Domain:   domain,
		Selector: selector,
		Signer:   priv,
	}); err != nil {
		t.Fatalf("dkim sign: %v", err)
	}
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
	return out.Bytes(), record
}

func TestAuthVerifier_DKIMPassAndTamper(t *testing.T) {
	resolver := newFakeResolver()
	raw, record := signedMessage(t, "example.com", "sel1")
	resolver.txt["sel1._domainkey.example.com"] = []string{record}
	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: resolver})

	result, domains := verifier.verifyDKIM(context.Background(), raw)
	if result != "pass" {
		t.Fatalf("DKIM = %q, want pass", result)
	}
	if len(domains) != 1 || domains[0] != "example.com" {
		t.Fatalf("domains = %v, want [example.com]", domains)
	}

	tampered := append(append([]byte{}, raw...), []byte("tampered\r\n")...)
	if result, _ := verifier.verifyDKIM(context.Background(), tampered); result != "fail" {
		t.Fatalf("tampered DKIM = %q, want fail", result)
	}
}

func TestAuthVerifier_DKIMNoSignature(t *testing.T) {
	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: newFakeResolver()})
	if result, domains := verifier.verifyDKIM(context.Background(), []byte("From: a@b.c\r\n\r\nbody\r\n")); result != "none" || len(domains) != 0 {
		t.Fatalf("DKIM = %q domains=%v, want none", result, domains)
	}
}

func TestAuthVerifier_DMARCPolicyAndAlignment(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=reject"}
	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: resolver})
	ctx := context.Background()

	// SPF aligned → pass.
	if result, policy := verifier.verifyDMARC(ctx, "example.com", "pass", "example.com", "none", nil); result != "pass" || policy != "reject" {
		t.Errorf("aligned SPF: result=%q policy=%q, want pass/reject", result, policy)
	}
	// DKIM aligned → pass.
	if result, _ := verifier.verifyDMARC(ctx, "example.com", "fail", "other.example", "pass", []string{"mail.example.com"}); result != "pass" {
		t.Errorf("aligned DKIM: result=%q, want pass", result)
	}
	// Neither aligned → fail with the published policy.
	if result, policy := verifier.verifyDMARC(ctx, "example.com", "pass", "other.example", "pass", []string{"other.example"}); result != "fail" || policy != "reject" {
		t.Errorf("unaligned: result=%q policy=%q, want fail/reject", result, policy)
	}
	// No policy → none.
	if result, _ := verifier.verifyDMARC(ctx, "nodmarc.example", "pass", "nodmarc.example", "none", nil); result != "none" {
		t.Errorf("no policy: result=%q, want none", result)
	}
}

func TestAuthVerifier_DMARCOrgDomainFallback(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=quarantine"}
	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: resolver})
	result, policy := verifier.verifyDMARC(context.Background(), "mail.example.com", "fail", "", "fail", nil)
	if result != "fail" || policy != "quarantine" {
		t.Errorf("result=%q policy=%q, want fail/quarantine from the org-domain record", result, policy)
	}
}

func TestAuthVerifier_CachesDNSAnswers(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["example.com"] = []string{"v=spf1 -all"}
	cached := newCachingResolver(resolver, time.Minute)
	ctx := context.Background()
	if _, err := cached.LookupTXT(ctx, "example.com"); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	if _, err := cached.LookupTXT(ctx, "example.com"); err != nil {
		t.Fatalf("second lookup: %v", err)
	}
	if calls := resolver.count(); calls != 1 {
		t.Fatalf("resolver calls = %d, want 1 (second answer must come from cache)", calls)
	}
}

func TestAuthVerifier_TimeoutIsBounded(t *testing.T) {
	resolver := newFakeResolver()
	resolver.block = true
	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: resolver})
	email := &pipeline.Email{
		Raw:         []byte("From: a@example.com\r\n\r\nbody\r\n"),
		FromAddress: "a@example.com",
		SenderIPs:   []net.IP{net.ParseIP("192.0.2.1")},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	result := verifier.Verify(ctx, email)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Verify took %v, want it bounded by the context", elapsed)
	}
	if result.SPF != "temperror" {
		t.Errorf("SPF = %q, want temperror on DNS timeout", result.SPF)
	}
}

func TestCheckARCChain(t *testing.T) {
	arcHeaders := func(instance int, cv string) string {
		return "ARC-Authentication-Results: i=" + strconv.Itoa(instance) + "; mx.example.com; spf=pass\r\n" +
			"ARC-Message-Signature: i=" + strconv.Itoa(instance) + "; a=rsa-sha256; d=example.com; s=sel; b=abc\r\n" +
			"ARC-Seal: i=" + strconv.Itoa(instance) + "; cv=" + cv + "; a=rsa-sha256; d=example.com; s=sel; b=abc\r\n"
	}
	message := func(headers string) []byte {
		return []byte("From: a@example.com\r\n" + headers + "\r\nbody\r\n")
	}

	if got := checkARCChain(message("")); got != "none" {
		t.Errorf("no ARC headers = %q, want none", got)
	}
	if got := checkARCChain(message(arcHeaders(1, "none"))); got != "pass" {
		t.Errorf("single valid set = %q, want pass", got)
	}
	// Newest instance first, as prepended by each hop.
	twoSets := arcHeaders(2, "pass") + arcHeaders(1, "none")
	if got := checkARCChain(message(twoSets)); got != "pass" {
		t.Errorf("two valid sets = %q, want pass", got)
	}
	if got := checkARCChain(message(arcHeaders(2, "pass"))); got != "fail" {
		t.Errorf("chain starting at i=2 = %q, want fail", got)
	}
	if got := checkARCChain(message(arcHeaders(1, "pass"))); got != "fail" {
		t.Errorf("i=1 with cv=pass = %q, want fail", got)
	}
	if got := checkARCChain(message(arcHeaders(1, "none") + arcHeaders(2, "pass"))); got != "fail" {
		t.Errorf("out-of-order sets = %q, want fail", got)
	}
}

// TestVerifyARCCryptographic seals a real message and checks that the chain is
// only accepted cryptographically, and that tampering with the body fails it.
func TestVerifyARCCryptographic(t *testing.T) {
	privPEM, pubPEM, err := rdkim.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rdkim.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	record, err := rdkim.RecordValue(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	resolver := newFakeResolver()
	resolver.txt[rdkim.RecordName("arc", "example.com")] = []string{record}

	raw := []byte("From: alice@example.com\r\nTo: bob@example.net\r\nSubject: hello\r\nDate: Thu, 23 Jul 2026 10:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\nHello, world!\r\n")
	sealed, err := arc.Seal(context.Background(), raw, arc.SealOptions{
		Domain:      "example.com",
		Selector:    "arc",
		PrivateKey:  key,
		AuthResults: "example.com; spf=pass smtp.mailfrom=alice@example.com",
		Resolver: func(ctx context.Context, name string) ([]string, error) {
			return resolver.LookupTXT(ctx, name)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier := NewAuthVerifier(AuthVerifierOptions{Resolver: resolver})
	if got := verifier.verifyARC(context.Background(), sealed.Message); got != "pass" {
		t.Fatalf("sealed chain = %q, want pass", got)
	}
	tampered := bytes.Replace(sealed.Message, []byte("Hello, world!"), []byte("Hello, attacker!"), 1)
	if got := verifier.verifyARC(context.Background(), tampered); got != "fail" {
		t.Fatalf("tampered chain = %q, want fail", got)
	}
}

func TestAuthAnalysis_PopulatesVerifiedFields(t *testing.T) {
	resolver := newFakeResolver()
	raw, record := signedMessage(t, "example.com", "sel1")
	resolver.txt["sel1._domainkey.example.com"] = []string{record}
	resolver.txt["_dmarc.example.com"] = []string{"v=DMARC1; p=reject"}
	resolver.txt["example.com"] = []string{"v=spf1 ip4:192.0.2.0/24 -all"}

	scanner := NewAuthAnalysis()
	scanner.SetResolver(resolver)
	email := &pipeline.Email{
		Raw:         raw,
		FromAddress: "alice@example.com",
		SenderIPs:   []net.IP{net.ParseIP("192.0.2.10")},
	}
	result := scanner.Scan(context.Background(), email)

	if email.VerifiedSPF != "pass" || email.VerifiedDKIM != "pass" || email.VerifiedDMARC != "pass" {
		t.Errorf("verified = %q/%q/%q, want pass/pass/pass", email.VerifiedSPF, email.VerifiedDKIM, email.VerifiedDMARC)
	}
	if email.DMARCPolicy != "reject" {
		t.Errorf("DMARCPolicy = %q, want reject", email.DMARCPolicy)
	}
	if result.Verdict != "clean" {
		t.Errorf("verdict = %q (%s), want clean", result.Verdict, result.Detail)
	}
}

func TestAuthAnalysis_UsesTrustedHeaderWhenNoRawMessage(t *testing.T) {
	scanner := NewAuthAnalysis()
	result := scanner.Scan(context.Background(), &pipeline.Email{SPFResult: "fail", DKIMResult: "fail", DMARCResult: "fail"})
	if result.Verdict != "suspicious" || result.Score < 40 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestAuthAnalysis_IgnoresUntrustedHeaderValues(t *testing.T) {
	// ParseMessage leaves SPFResult "none" for untrusted headers; the scanner
	// must not resurrect the raw header values.
	scanner := NewAuthAnalysis()
	result := scanner.Scan(context.Background(), &pipeline.Email{
		HeaderSPF: "fail", HeaderDKIM: "fail", HeaderDMARC: "fail",
		SPFResult: "none", DKIMResult: "none", DMARCResult: "none",
	})
	if result.Verdict != "clean" {
		t.Fatalf("untrusted headers influenced the scanner: %+v", result)
	}
}
