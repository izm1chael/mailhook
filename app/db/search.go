package db

import (
	"strings"

	"gorm.io/gorm"
)

// Search scopes select which indexed text the free-text q filter searches.
const (
	SearchScopeMetadata = "metadata" // sender/recipient/subject/Message-ID/account
	SearchScopeBody     = "body"     // extracted EML body text (scan_bodies)
)

// ScanSearchHit is a Scan row plus the FTS snippet of the matched columns.
// It embeds Scan so templates and API clients that already consume a Scan keep
// working unchanged; SearchSnippet is only populated by indexed searches.
type ScanSearchHit struct {
	Scan
	SearchSnippet string `json:"search_snippet,omitempty"`
}

// FTSAvailable reports whether the dialect's full-text search index exists.
// On SQLite that is the scans_fts FTS5 table (a compile-time option of the
// driver); on Postgres it is the scans.search_tsv tsvector column. When it is
// absent, search falls back to LIKE.
func FTSAvailable(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	return DialectOf(gdb).Search().Available(gdb)
}

// EscapeFTSQuery converts free user input into a safe FTS5 MATCH expression.
//
// Every whitespace-separated term is wrapped in a double-quoted string, so
// FTS5 operators (AND/OR/NOT/NEAR), column filters (subject:), prefix stars and
// parentheses are all treated as literal text. Embedded double quotes are
// doubled, which is FTS5's escape inside a quoted string, so unbalanced quotes
// in the input cannot break out of the string. Terms are implicitly ANDed by
// FTS5, matching the old LIKE filter's "contains every word" behaviour closely
// enough for search. Returns "" when the input has no terms.
func EscapeFTSQuery(raw string) string {
	terms := strings.Fields(raw)
	quoted := make([]string, 0, len(terms))
	for _, term := range terms {
		quoted = append(quoted, `"`+strings.ReplaceAll(term, `"`, `""`)+`"`)
	}
	return strings.Join(quoted, " ")
}

// escapeLikePattern neutralises LIKE wildcards in user input.
func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// applyLikeScanSearch is the portable fallback when no search index exists.
// LikeClause keeps the match case-insensitive on both backends (SQLite LIKE is
// case-insensitive for ASCII, Postgres needs ILIKE).
func applyLikeScanSearch(q *gorm.DB, raw string) *gorm.DB {
	pattern := "%" + escapeLikePattern(raw) + "%"
	return q.Where("("+LikeClause(q, `"from"`)+" OR "+LikeClause(q, "subject")+" OR "+
		LikeClause(q, `"to"`)+" OR "+LikeClause(q, "message_id")+")",
		pattern, pattern, pattern, pattern)
}

// applyLikeBodySearch is the portable fallback for body search when the
// dialect's body index is unavailable. It joins scan_bodies and keeps the
// case-insensitive contains match on the extracted content.
func applyLikeBodySearch(q *gorm.DB, raw string) *gorm.DB {
	pattern := "%" + escapeLikePattern(raw) + "%"
	return q.Joins("JOIN scan_bodies ON scan_bodies.scan_id = scans.id").
		Where(LikeClause(q, "scan_bodies.content"), pattern)
}

// ApplyScanSearch applies the free-text q filter to a scans query. The dialect
// decides between the indexed path (FTS5 on SQLite, tsvector on Postgres, both
// ranked) and the historical LIKE fallback. The boolean reports whether the
// indexed path was used, so callers know the query is already ordered by rank
// and can add the snippet projection.
//
// All other filters (organization, status, verdict, dates, ...) remain on the
// outer scans query, so tenancy scoping is unchanged.
func ApplyScanSearch(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if q == nil || strings.TrimSpace(raw) == "" {
		return q, false
	}
	return DialectOf(q).Search().Apply(q, raw)
}

// WithSearchSnippet adds the highlighted snippet projection used by
// ScanSearchHit. Call it only when ApplyScanSearch reported the indexed path.
func WithSearchSnippet(q *gorm.DB) *gorm.DB {
	return DialectOf(q).Search().WithSnippet(q)
}

// ApplyScanBodySearch applies the free-text q filter over the extracted body
// text in scan_bodies. Like ApplyScanSearch, the boolean reports whether the
// indexed (ranked) path was used.
func ApplyScanBodySearch(q *gorm.DB, raw string) (*gorm.DB, bool) {
	if q == nil || strings.TrimSpace(raw) == "" {
		return q, false
	}
	return DialectOf(q).Search().ApplyBody(q, raw)
}

// WithScanBodySnippet adds the highlighted body snippet projection used by
// ScanSearchHit. Call it only when ApplyScanBodySearch reported the indexed
// path.
func WithScanBodySnippet(q *gorm.DB) *gorm.DB {
	return DialectOf(q).Search().WithBodySnippet(q)
}

// WithSearchSnippetForScope adds the snippet projection for the scope that
// produced the search, so callers can stay scope-agnostic.
func WithSearchSnippetForScope(q *gorm.DB, scope string) *gorm.DB {
	if scope == SearchScopeBody {
		return WithScanBodySnippet(q)
	}
	return WithSearchSnippet(q)
}

// BodySearchAvailable reports whether the dialect's body-content index exists.
func BodySearchAvailable(gdb *gorm.DB) bool {
	if gdb == nil {
		return false
	}
	return DialectOf(gdb).Search().BodyAvailable(gdb)
}
