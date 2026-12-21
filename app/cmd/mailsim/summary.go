package main

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"
)

const maxStoredErrors = 10

type categoryStats struct {
	Generated int `json:"generated"`
	Sent      int `json:"sent"`
	Failed    int `json:"failed"`
}

// summary is the machine-readable (and human-printable) result of a run.
type summary struct {
	Target        string                    `json:"smtp_target"`
	Seed          uint64                    `json:"seed"`
	DryRun        bool                      `json:"dry_run"`
	Requested     int                       `json:"requested"`
	Processed     int                       `json:"processed"`
	Sent          int                       `json:"sent"`
	Failed        int                       `json:"failed"`
	DurationMS    int64                     `json:"duration_ms"`
	RatePerSec    float64                   `json:"rate_per_sec"`
	Categories    map[string]*categoryStats `json:"categories"`
	Errors        []string                  `json:"errors,omitempty"`
	OmittedErrors int                       `json:"omitted_errors,omitempty"`
}

func newSummary(target string, seed uint64, dryRun bool, requested int) *summary {
	return &summary{
		Target:     target,
		Seed:       seed,
		DryRun:     dryRun,
		Requested:  requested,
		Categories: make(map[string]*categoryStats),
	}
}

func (s *summary) cat(name string) *categoryStats {
	c, ok := s.Categories[name]
	if !ok {
		c = &categoryStats{}
		s.Categories[name] = c
	}
	return c
}

func (s *summary) recordError(format string, args ...any) {
	if len(s.Errors) < maxStoredErrors {
		s.Errors = append(s.Errors, fmt.Sprintf(format, args...))
		return
	}
	s.OmittedErrors++
}

// orderedCategories returns categories in canonical order, with any
// non-standard labels ("mutated") sorted afterwards.
func (s *summary) orderedCategories() []string {
	seen := make(map[string]bool, len(s.Categories))
	var out []string
	for _, c := range allCategories {
		if _, ok := s.Categories[c]; ok {
			out = append(out, c)
			seen[c] = true
		}
	}
	var rest []string
	for c := range s.Categories {
		if !seen[c] {
			rest = append(rest, c)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

func writeJSONSummary(w io.Writer, s *summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

func writeTextSummary(w io.Writer, s *summary) {
	mode := "live"
	if s.DryRun {
		mode = "dry-run (nothing sent)"
	}
	fmt.Fprintf(w, "\n── mailsim summary ─────────────────────────────────────\n")
	fmt.Fprintf(w, "  target:     %s\n", s.Target)
	fmt.Fprintf(w, "  seed:       %d\n", s.Seed)
	fmt.Fprintf(w, "  mode:       %s\n", mode)
	fmt.Fprintf(w, "  messages:   %d requested, %d processed, %d sent, %d failed\n",
		s.Requested, s.Processed, s.Sent, s.Failed)
	fmt.Fprintf(w, "  duration:   %s\n", (time.Duration(s.DurationMS) * time.Millisecond).Round(time.Millisecond))
	fmt.Fprintf(w, "  rate:       %.1f msg/s\n", s.RatePerSec)

	if len(s.Categories) > 0 {
		fmt.Fprintf(w, "  categories:\n")
		for _, name := range s.orderedCategories() {
			c := s.Categories[name]
			fmt.Fprintf(w, "    %-14s %4d generated  %4d sent  %4d failed\n", name, c.Generated, c.Sent, c.Failed)
		}
	}
	if len(s.Errors) > 0 {
		fmt.Fprintf(w, "  failures:\n")
		for _, e := range s.Errors {
			fmt.Fprintf(w, "    %s\n", e)
		}
		if s.OmittedErrors > 0 {
			fmt.Fprintf(w, "    ... and %d more\n", s.OmittedErrors)
		}
	}
	fmt.Fprintln(w)
}
