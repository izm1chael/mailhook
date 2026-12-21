// Command mailsim generates realistic synthetic email traffic and delivers it
// over SMTP (for example to GreenMail) so a MailHook instance can be exercised
// end to end. It is the SMTP-side sibling of cmd/bench.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// pacer enforces -rate without drifting: the first message goes immediately,
// every following message is spaced by 1/rate.
type pacer struct {
	interval time.Duration
	next     time.Time
}

func newPacer(rate float64) *pacer {
	if rate <= 0 {
		return nil
	}
	return &pacer{interval: time.Duration(float64(time.Second) / rate)}
}

func (p *pacer) wait(ctx context.Context) error {
	if p == nil {
		return nil
	}
	now := time.Now()
	if p.next.IsZero() || p.next.Before(now) {
		p.next = now
	}
	delay := time.Until(p.next)
	p.next = p.next.Add(p.interval)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func randomSeed() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint64(time.Now().UnixNano()) | 1
	}
	seed := binary.LittleEndian.Uint64(b[:])
	if seed == 0 {
		seed = 1
	}
	return seed
}

func validCategory(c string) bool {
	for _, known := range allCategories {
		if c == known {
			return true
		}
	}
	return false
}

// buildWeights turns the -category flags into a weighted pool. "mixed" expands
// to the default mix; an explicitly named category adds weight 1.
func buildWeights(requested []string) ([]weightedCategory, bool, error) {
	if len(requested) == 0 {
		requested = []string{"mixed"}
	}
	var out []weightedCategory
	explicit := false
	for _, raw := range requested {
		c := strings.ToLower(strings.TrimSpace(raw))
		if c == "mixed" {
			out = append(out, defaultWeights...)
			continue
		}
		if !validCategory(c) {
			return nil, false, fmt.Errorf("unknown category %q (want one of: %s, mixed)", raw, strings.Join(allCategories, ", "))
		}
		explicit = true
		out = append(out, weightedCategory{cat: c, weight: 1})
	}
	return out, explicit, nil
}

func parseAddresses(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		a, err := mail.ParseAddress(r)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", r, err)
		}
		out = append(out, a.Address)
	}
	return out, nil
}

// run is the testable entry point: it parses args, generates/sends messages and
// returns a process exit code (0 ok, 1 send failures or interruption, 2 usage).
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mailsim", flag.ContinueOnError)
	fs.SetOutput(stderr)

	smtpAddr := fs.String("smtp", "127.0.0.1:3025", "SMTP `host:port` to deliver to")
	fromRaw := fs.String("from", "simulator@mailhook.test", "envelope sender address")
	var toRaw stringList
	fs.Var(&toRaw, "to", "recipient address (repeatable; default user1@localhost)")
	n := fs.Int("n", 100, "number of messages to generate and send")
	seedFlag := fs.Uint64("seed", 0, "PRNG seed (0 = random; the chosen seed is reported)")
	rate := fs.Float64("rate", 0, "maximum messages per second (0 = send as fast as possible)")
	var categoryRaw stringList
	fs.Var(&categoryRaw, "category", "message category: clean, phish, bec, malware-ish, dga, authfail, dmarc-report, mixed (repeatable; default mixed)")
	dir := fs.String("dir", "", "load every *.eml in this directory and mutate them")
	template := fs.String("template", "", "load a single EML file and mutate it")
	subjectPrefix := fs.String("subject-prefix", "", "prefix prepended to every generated Subject")
	dryRun := fs.Bool("dry-run", false, "print generated EML and a summary instead of sending")
	jsonOut := fs.Bool("json", false, "emit the summary as JSON")
	user := fs.String("user", "", "SMTP username (optional)")
	pass := fs.String("pass", "", "SMTP password (optional)")
	implicitTLS := fs.Bool("tls", false, "use implicit TLS (SMTPS, typically port 465); STARTTLS is used automatically when advertised")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification (self-signed test servers)")
	timeout := fs.Duration("timeout", 30*time.Second, "per-message send timeout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "mailsim: "+format+"\n", a...)
		return 2
	}

	if *n < 0 {
		return usageErr("-n must not be negative")
	}
	if *rate < 0 {
		return usageErr("-rate must not be negative")
	}
	if *dir != "" && *template != "" {
		return usageErr("-dir and -template are mutually exclusive")
	}
	if *timeout <= 0 {
		return usageErr("-timeout must be positive")
	}
	if _, _, err := net.SplitHostPort(*smtpAddr); err != nil {
		return usageErr("invalid -smtp address %q: %v", *smtpAddr, err)
	}

	fromAddr, err := mail.ParseAddress(*fromRaw)
	if err != nil {
		return usageErr("invalid -from address %q: %v", *fromRaw, err)
	}
	if len(toRaw) == 0 {
		toRaw = stringList{"user1@localhost"}
	}
	recipients, err := parseAddresses(toRaw)
	if err != nil {
		return usageErr("%v", err)
	}

	weights, explicit, err := buildWeights(categoryRaw)
	if err != nil {
		return usageErr("%v", err)
	}

	seed := *seedFlag
	if seed == 0 {
		seed = randomSeed()
	}

	sender, err := newSMTPSender(*smtpAddr, *user, *pass, *implicitTLS, *insecure, *timeout)
	if err != nil {
		return usageErr("%v", err)
	}

	gen, err := newGenerator(genOptions{
		Seed:          seed,
		From:          fromAddr.Address,
		FromHeader:    sanitizeHeader(*fromRaw),
		To:            recipients,
		SubjectPrefix: *subjectPrefix,
		Weights:       weights,
		TemplatePath:  *template,
		DirPath:       *dir,
		ForceCategory: explicit,
	})
	if err != nil {
		fmt.Fprintf(stderr, "mailsim: %v\n", err)
		return 2
	}

	fmt.Fprintf(stderr, "mailsim: seed=%d target=%s\n", seed, *smtpAddr)

	sum := newSummary(*smtpAddr, seed, *dryRun, *n)
	pace := newPacer(*rate)
	start := time.Now()
	interrupted := false

	for i := 0; i < *n; i++ {
		if err := ctx.Err(); err != nil {
			interrupted = true
			break
		}
		msg := gen.Next()
		sum.Processed++
		stats := sum.cat(msg.Category)
		stats.Generated++

		if *dryRun {
			dst := stdout
			if *jsonOut {
				dst = stderr // keep stdout valid JSON
			}
			fmt.Fprintf(dst, "── message %d/%d [%s] ──\n", i+1, *n, msg.Category)
			_, _ = dst.Write(msg.EML)
			fmt.Fprintln(dst)
			continue
		}

		if err := pace.wait(ctx); err != nil {
			interrupted = true
			break
		}
		sendCtx, cancel := context.WithTimeout(ctx, *timeout)
		sendErr := sender.Send(sendCtx, fromAddr.Address, msg.To, msg.EML)
		cancel()

		if sendErr != nil {
			stats.Failed++
			sum.Failed++
			sum.recordError("#%d [%s] %v", i+1, msg.Category, sendErr)
			if ctx.Err() != nil {
				interrupted = true
				break
			}
		} else {
			stats.Sent++
			sum.Sent++
		}

		if (i+1)%100 == 0 {
			elapsed := time.Since(start)
			fmt.Fprintf(stderr, "mailsim: %d/%d sent (%d failed) in %s\n",
				i+1, *n, sum.Failed, elapsed.Round(time.Millisecond))
		}
	}

	elapsed := time.Since(start)
	sum.DurationMS = elapsed.Milliseconds()
	if elapsed > 0 {
		measured := sum.Sent
		if *dryRun {
			measured = sum.Processed
		}
		sum.RatePerSec = float64(measured) / elapsed.Seconds()
	}

	if *jsonOut {
		if err := writeJSONSummary(stdout, sum); err != nil {
			fmt.Fprintf(stderr, "mailsim: write summary: %v\n", err)
			return 1
		}
	} else {
		writeTextSummary(stdout, sum)
	}

	switch {
	case interrupted:
		fmt.Fprintf(stderr, "mailsim: interrupted\n")
		return 130
	case sum.Failed > 0:
		return 1
	default:
		return 0
	}
}
