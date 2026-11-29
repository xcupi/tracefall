package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/model"
)

// Filtered timeline queries: GET /api/cases/{id}/timeline?q=<literal>.
//
// # Why this exists
//
// The endpoint has always streamed every event of the case. An analyst who
// asked for a filter and got the whole case back had no way to tell a
// complete answer from a filtered one: the response looks exactly like a
// successful search. A silently ignored filter is therefore a forensic
// hazard, not a missing convenience. q and limit are answered here, and an
// unanswerable request is a 400 -- never "return everything".
//
// # What q searches
//
// q is a PLAIN SUBSTRING, matched case-insensitively. It is not a regular
// expression, not a glob, and not SQL LIKE: %, _, \ and quotes are ordinary
// characters. The search domain is the serialized event itself -- every
// string field the endpoint returns (identifiers, provenance, host, user,
// process, file, registry, network, artifact, parser), every key and value of
// Extra, the timestamp as it is rendered in JSON, and the numeric fields as
// they are rendered there. An event the caller can see containing the term is
// never missed.
//
// Raw evidence text is NOT searched. The event is the normalized record; the
// original row/record behind RawEvidenceID can contain strings no serialized
// event field shows, and reading it would make one query touch two stores.
// The response states this explicitly (X-Tracefall-Raw-Evidence-Searched).
//
// Case and collection scoping are the ones the endpoint already applies: q
// narrows, it never widens. It cannot reach another case, and it cannot
// reach another collection.

// MaxTimelineLimit bounds one filtered request. The events of a filtered
// response are held in memory until the truncation state is known (headers
// are sent before the body), so this number is also the memory bound: about
// 25 MB per request at the ~2.5 KB an event serializes to. The unfiltered
// endpoint is unaffected and still streams the whole case.
const MaxTimelineLimit = 10000

// MaxTimelineQueryBytes bounds q. It is a byte bound, not a character bound:
// every real IOC (an address, a path, a hash, a command fragment) is far
// below it, and a request that large is a mistake rather than a search.
const MaxTimelineQueryBytes = 512

// errTimelineLimitReached is an internal control signal: the scan has one
// more match than the request asked for, so the answer is truncated and the
// scan can stop. It is never returned to a client.
var errTimelineLimitReached = errors.New("timeline: limit reached")

// timelineQuery is the parsed request. A zero q means "no text filter".
type timelineQuery struct {
	collectionID  string
	q             string
	folded        string
	numericLike   bool
	timestampLike bool
	limit         int
	limitSet      bool
}

// filters reports whether the request narrows anything at all.
func (q timelineQuery) filters() bool { return q.q != "" || q.limitSet }

// parseTimelineQuery reads the endpoint's parameters. Validation that can
// reject a request lives here, before any byte of the response is written:
// once the 200 status line is out, an error can only cut the connection.
//
// Only three parameters exist here. An unknown one is refused rather than
// ignored: a caller who asked for a filter this endpoint does not implement
// (say, a date range) must not receive the unfiltered case and believe it
// was filtered.
func parseTimelineQuery(raw url.Values) (timelineQuery, error) {
	if err := validateTimelineParams(raw); err != nil {
		return timelineQuery{}, err
	}
	spec := timelineQuery{collectionID: raw.Get("collection")}
	if vals, ok := raw["q"]; ok {
		if vals[0] == "" {
			return timelineQuery{}, errEmptyTimelineQuery
		}
		if len(vals[0]) > MaxTimelineQueryBytes {
			return timelineQuery{}, fmt.Errorf("query parameter %q is longer than %d bytes", "q", MaxTimelineQueryBytes)
		}
		spec.q = vals[0]
	}
	spec.folded = timelineFoldLower(spec.q)
	spec.numericLike = timelineCouldMatchNumber(spec.q)
	spec.timestampLike = timelineCouldMatchTimestamp(spec.folded)
	if vals, ok := raw["limit"]; ok {
		n, err := parseTimelineLimit(vals[0])
		if err != nil {
			return timelineQuery{}, err
		}
		spec.limit, spec.limitSet = n, true
	}
	return spec, nil
}

// validateTimelineParams enforces the endpoint's vocabulary and refuses a
// repeated parameter. "First value wins" is a guess about which filter the
// caller meant; a 400 is an answer.
func validateTimelineParams(raw url.Values) error {
	known := map[string]bool{"collection": true, "q": true, "limit": true}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic message when several are wrong
	for _, k := range keys {
		if !known[k] {
			return fmt.Errorf("unknown query parameter %q (this endpoint accepts collection, q, limit)", k)
		}
		if len(raw[k]) > 1 {
			return fmt.Errorf("query parameter %q must be given at most once", k)
		}
	}
	return nil
}

var errEmptyTimelineQuery = errors.New(`query parameter "q" must not be empty`)

// timelineSearchFields is the response's own statement of the q domain, so a
// caller never has to read this package to know what was searched. Keep it in
// step with eventMatchesTimelineQuery: the coverage test exercises every name
// here against a fixture event, so a field that stops being searched breaks a
// test even though this string is not machine-derived from the matcher.
const timelineSearchFields = "id,case_id,timestamp,host,user,event_type,provider,event_id," +
	"process_name,process_path,parent_process,parent_process_path,pid,ppid,command_line," +
	"file_path,registry_path,network_source,network_dest,network_dest_port," +
	"artifact_type,collection_id,source_file_id,source_reference,parser,confidence," +
	"raw_evidence_id,dedup_hash,extra.*(keys and values)"

// parseTimelineLimit accepts a positive base-10 integer no greater than
// MaxTimelineLimit. Anything else is refused: a limit the server cannot
// honour must not turn into "no limit".
func parseTimelineLimit(raw string) (int, error) {
	if raw == "" {
		return 0, errBadTimelineLimit
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errBadTimelineLimit
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxTimelineLimit {
		return 0, errBadTimelineLimit
	}
	return n, nil
}

var errBadTimelineLimit = fmt.Errorf("query parameter %q must be a positive integer no greater than %d", "limit", MaxTimelineLimit)

// timelineBufferCapacity sizes the pre-truncation buffer: never more than the
// request asked for, and never a large allocation for a small answer.
func timelineBufferCapacity(limit int) int {
	if limit > 512 {
		return 512
	}
	return limit
}

// timelineFoldLower lowercases one rune at a time, so the folded query and the folded
// haystack always use the same mapping. strings.ToLower would fold some
// graphemes to multiple runes (İ -> i + combining dot); per-rune folding
// cannot, and ASCII -- the whole of a real IOC -- is identical either way.
func timelineFoldLower(s string) string {
	if s == "" {
		return ""
	}
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		b := []byte(s)
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				b[i] = c + ('a' - 'A')
			}
		}
		return string(b)
	}
	var b []rune
	for _, r := range s {
		b = append(b, unicode.ToLower(r))
	}
	return string(b)
}

// timelineCouldMatchNumber reports whether q can be a substring of a rendered number:
// digits, a sign, a decimal point or an exponent marker, nothing else. It is
// an optimisation with exact semantics -- a number's JSON form contains only
// these characters -- so numeric fields are skipped for terms that cannot
// possibly match them.
func timelineCouldMatchNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r == '.', r == '+', r == '-', r == 'e', r == 'E':
		default:
			return false
		}
	}
	return true
}

// timelineCouldMatchTimestamp reports whether q can be a substring of an
// RFC3339 timestamp: digits and the punctuation the format uses (plus the
// lowercased T/Z). Same exact-semantics optimisation as the numeric gate:
// formatting a timestamp per event is measurable, and a term with any other
// character cannot match one.
func timelineCouldMatchTimestamp(folded string) bool {
	if folded == "" {
		return false
	}
	for _, r := range folded {
		switch {
		case r >= '0' && r <= '9', r == '-', r == ':', r == '.', r == '+', r == 't', r == 'z':
		default:
			return false
		}
	}
	return true
}

// forEachTimelineMatch streams the case (or collection) and calls fn for the
// events whose serialized fields contain q. Reading remains the store's paged
// stream: memory is one page, never the case. ctx is checked before every
// event, so a cancelled request stops the scan at the next event instead of
// running the case to the end.
//
// extra_json is decoded lazily: non-Extra fields are tested first, and if they
// do not match, extra_json is skipped without JSON unmarshaling whenever it is
// empty or contains neither a backslash escape nor the folded query substring
// (without escapes, every decoded key/value is a verbatim substring of the raw
// JSON text, so a miss on raw text guarantees a miss on every key and value).
func (s *Service) forEachTimelineMatch(ctx context.Context, caseID, collectionID string, spec timelineQuery, fn func(model.Event) error) error {
	foldedASCII := timelineIsASCII(spec.folded)
	return s.ForEachTimelineEventRaw(caseID, collectionID, func(e model.Event, extraJSON string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if eventMatchesTimelineNonExtra(e, spec, foldedASCII) {
			e.Extra = decodeTimelineExtra(extraJSON)
			return fn(e)
		}
		if extraJSON == "" || extraJSON == "{}" || extraJSON == "null" {
			return nil
		}
		if !strings.ContainsRune(extraJSON, '\\') && !timelineContainsFoldFast(extraJSON, spec.folded, foldedASCII) {
			return nil
		}
		e.Extra = decodeTimelineExtra(extraJSON)
		for k, v := range e.Extra {
			if timelineContainsFoldFast(k, spec.folded, foldedASCII) || timelineContainsFoldFast(v, spec.folded, foldedASCII) {
				return fn(e)
			}
		}
		return nil
	})
}

func decodeTimelineExtra(extraJSON string) map[string]string {
	m := map[string]string{}
	if extraJSON == "" || extraJSON == "{}" || extraJSON == "null" {
		return m
	}
	_ = json.Unmarshal([]byte(extraJSON), &m)
	return m
}

// eventMatchesTimelineQuery reports whether one event, as serialized by this
// endpoint, contains the folded term. Every field JSON would emit is covered;
// see the file comment for the domain and for what is deliberately outside it.
func eventMatchesTimelineQuery(e model.Event, spec timelineQuery) bool {
	foldedASCII := timelineIsASCII(spec.folded)
	if eventMatchesTimelineNonExtra(e, spec, foldedASCII) {
		return true
	}
	for k, v := range e.Extra {
		if timelineContainsFoldFast(k, spec.folded, foldedASCII) || timelineContainsFoldFast(v, spec.folded, foldedASCII) {
			return true
		}
	}
	return false
}

func eventMatchesTimelineNonExtra(e model.Event, spec timelineQuery, foldedASCII bool) bool {
	f := spec.folded
	if timelineContainsFoldFast(e.ID, f, foldedASCII) ||
		timelineContainsFoldFast(e.CaseID, f, foldedASCII) ||
		timelineContainsFoldFast(e.Host, f, foldedASCII) ||
		timelineContainsFoldFast(e.User, f, foldedASCII) ||
		timelineContainsFoldFast(e.EventType, f, foldedASCII) ||
		timelineContainsFoldFast(e.Provider, f, foldedASCII) ||
		timelineContainsFoldFast(e.ProcessName, f, foldedASCII) ||
		timelineContainsFoldFast(e.ProcessPath, f, foldedASCII) ||
		timelineContainsFoldFast(e.ParentProcessName, f, foldedASCII) ||
		timelineContainsFoldFast(e.ParentProcessPath, f, foldedASCII) ||
		timelineContainsFoldFast(e.CommandLine, f, foldedASCII) ||
		timelineContainsFoldFast(e.FilePath, f, foldedASCII) ||
		timelineContainsFoldFast(e.RegistryPath, f, foldedASCII) ||
		timelineContainsFoldFast(e.NetworkSource, f, foldedASCII) ||
		timelineContainsFoldFast(e.NetworkDest, f, foldedASCII) ||
		timelineContainsFoldFast(e.ArtifactType, f, foldedASCII) ||
		timelineContainsFoldFast(e.CollectionID, f, foldedASCII) ||
		timelineContainsFoldFast(e.SourceFileID, f, foldedASCII) ||
		timelineContainsFoldFast(e.SourceReference, f, foldedASCII) ||
		timelineContainsFoldFast(e.Parser, f, foldedASCII) ||
		timelineContainsFoldFast(e.RawEvidenceID, f, foldedASCII) ||
		timelineContainsFoldFast(e.DedupHash, f, foldedASCII) {
		return true
	}
	// time.Time marshals as RFC3339Nano; that is the text the caller sees.
	if spec.timestampLike && timelineContainsFoldFast(e.Timestamp.Format(time.RFC3339Nano), f, foldedASCII) {
		return true
	}
	if spec.numericLike {
		// The JSON rendering of the numeric fields. Integers are exactly
		// strconv's base-10 form; confidence goes through encoding/json so
		// its rendering cannot drift from the body.
		if timelineContainsFoldFast(timelineItoa(e.EventID), f, foldedASCII) ||
			timelineContainsFoldFast(timelineItoa64(e.PID), f, foldedASCII) ||
			timelineContainsFoldFast(timelineItoa64(e.PPID), f, foldedASCII) ||
			timelineContainsFoldFast(timelineItoa(e.NetworkDestPort), f, foldedASCII) ||
			timelineContainsFoldFast(timelineJSONFloat(e.Confidence), f, foldedASCII) {
			return true
		}
	}
	return false
}

// containsFold reports whether s contains folded, comparing case-insensitively.
// folded MUST already be folded by timelineFoldLower. It allocates nothing: the ASCII
// path walks bytes, and the non-ASCII path walks runes on both sides.
func timelineContainsFold(s, folded string) bool {
	return timelineContainsFoldFast(s, folded, timelineIsASCII(folded))
}

func timelineContainsFoldFast(s, folded string, foldedASCII bool) bool {
	if folded == "" {
		return true
	}
	if len(folded) > len(s) {
		return false
	}
	if foldedASCII && timelineIsASCII(s) {
		return timelineContainsFoldASCII(s, folded)
	}
	return timelineContainsFoldRunes(s, folded)
}

func timelineIsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func timelineContainsFoldASCII(s, folded string) bool {
	first := folded[0]
	for i := 0; i+len(folded) <= len(s); i++ {
		if timelineLowerASCII(s[i]) != first {
			continue
		}
		j := 1
		for j < len(folded) && timelineLowerASCII(s[i+j]) == folded[j] {
			j++
		}
		if j == len(folded) {
			return true
		}
	}
	return false
}

func timelineLowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func timelineContainsFoldRunes(s, folded string) bool {
	for i := range s {
		if timelineRunePrefixFold(s[i:], folded) {
			return true
		}
	}
	return false
}

func timelineRunePrefixFold(s, folded string) bool {
	for len(folded) > 0 {
		if len(s) == 0 {
			return false
		}
		sr, sn := utf8.DecodeRuneInString(s)
		fr, fn := utf8.DecodeRuneInString(folded)
		if unicode.ToLower(sr) != fr {
			return false
		}
		s, folded = s[sn:], folded[fn:]
	}
	return true
}

func timelineItoa(n int) string     { return strconv.Itoa(n) }
func timelineItoa64(n int64) string { return strconv.FormatInt(n, 10) }

// timelineJSONFloat renders a float exactly as encoding/json will.
func timelineJSONFloat(v float64) string {
	b, err := json.Marshal(v)
	if err != nil {
		// NaN or an infinity cannot be serialized; the response itself
		// will fail on such an event, so there is nothing to match here.
		return ""
	}
	return string(b)
}
