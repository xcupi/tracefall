// Package appleplist implements a pure-Go decoder (and binary encoder) for
// Apple Property List files in both binary (bplist00) and XML formats.
//
// It is designed for forensic artifact parsing (macOS/iOS) with strict
// anti-DoS bounds on payload size, recursion depth, object count, and
// cyclic reference detection.
package appleplist

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxPlistBytes is the maximum input size accepted by Parse (16 MiB).
	MaxPlistBytes = 16 << 20

	// MaxDepth is the maximum container nesting depth permitted.
	MaxDepth = 64

	// MaxObjects is the maximum number of objects permitted in a plist.
	MaxObjects = 200000

	// MacEpochUnixOffset is the number of seconds between the Unix epoch
	// (1970-01-01T00:00:00Z) and the Apple Cocoa/CoreData epoch
	// (2001-01-01T00:00:00Z).
	MacEpochUnixOffset int64 = 978307200
)

// Format identifies the serialization format of a parsed property list.
type Format string

const (
	// FormatBinary identifies the Apple binary property list v00 format.
	FormatBinary Format = "bplist00"

	// FormatXML identifies the Apple XML property list format.
	FormatXML Format = "xml"
)

// UID represents a binary property list CF$UID reference (object type 0x8n),
// commonly used inside NSKeyedArchiver payloads.
type UID uint64

var (
	// ErrTooLarge indicates the input exceeds MaxPlistBytes.
	ErrTooLarge = errors.New("appleplist: input exceeds maximum size")

	// ErrMaxDepth indicates container nesting exceeds MaxDepth.
	ErrMaxDepth = errors.New("appleplist: maximum nesting depth exceeded")

	// ErrMaxObjects indicates the object count exceeds MaxObjects.
	ErrMaxObjects = errors.New("appleplist: maximum object count exceeded")

	// ErrCyclicRef indicates a cyclic object reference in a binary plist.
	ErrCyclicRef = errors.New("appleplist: cyclic object reference")

	// ErrInvalidFormat indicates the input is not a valid property list.
	ErrInvalidFormat = errors.New("appleplist: invalid property list format")

	// ErrNotDict indicates ParseDict decoded a non-dictionary top-level value.
	ErrNotDict = errors.New("appleplist: top-level value is not a dictionary")
)

var (
	bplistMagic = []byte("bplist00")
	utf8BOM     = []byte{0xEF, 0xBB, 0xBF}
)

// Sniff reports whether header appears to begin a binary (bplist00) or XML
// Apple Property List. It is tolerant of truncated headers and leading UTF-8
// BOM or ASCII whitespace.
func Sniff(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	if bytes.HasPrefix(header, bplistMagic) {
		return true
	}

	trimmed := trimBOMAndSpace(header)
	if len(trimmed) == 0 || trimmed[0] != '<' {
		return false
	}

	// Inspect at most the first 4 KiB to stay fast on large inputs.
	const maxSniffWindow = 4096
	if len(trimmed) > maxSniffWindow {
		trimmed = trimmed[:maxSniffWindow]
	}

	lower := bytes.ToLower(trimmed)

	switch {
	case bytes.HasPrefix(lower, []byte("<plist")):
		return hasTagBoundary(lower, len("<plist"))
	case bytes.HasPrefix(lower, []byte("<!doctype")):
		return hasDoctypePlist(lower)
	case bytes.HasPrefix(lower, []byte("<?xml")):
		return containsPlistMarker(lower)
	default:
		return false
	}
}

func trimBOMAndSpace(b []byte) []byte {
	b = bytes.TrimPrefix(b, utf8BOM)
	for len(b) > 0 {
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			b = b[1:]
		default:
			return b
		}
	}
	return b
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func hasTagBoundary(b []byte, idx int) bool {
	if idx >= len(b) {
		// Tolerate header truncated immediately after "<plist".
		return true
	}
	c := b[idx]
	return c == '>' || c == '/' || isASCIIWhitespace(c)
}

func hasDoctypePlist(lower []byte) bool {
	// Expect "<!doctype" followed by whitespace and "plist".
	rest := lower[len("<!doctype"):]
	if len(rest) == 0 || !isASCIIWhitespace(rest[0]) {
		return false
	}
	for len(rest) > 0 && isASCIIWhitespace(rest[0]) {
		rest = rest[1:]
	}
	if !bytes.HasPrefix(rest, []byte("plist")) {
		return false
	}
	return hasTagBoundary(rest, len("plist"))
}

func containsPlistMarker(lower []byte) bool {
	// Look for "<plist" (with tag boundary) or "<!doctype <ws> plist".
	for i := 0; i < len(lower); {
		idx := bytes.IndexByte(lower[i:], '<')
		if idx < 0 {
			return false
		}
		pos := i + idx
		sub := lower[pos:]
		if bytes.HasPrefix(sub, []byte("<plist")) && hasTagBoundary(sub, len("<plist")) {
			return true
		}
		if bytes.HasPrefix(sub, []byte("<!doctype")) && hasDoctypePlist(sub) {
			return true
		}
		i = pos + 1
	}
	return false
}

// Parse decodes a binary (bplist00) or XML property list from data.
func Parse(data []byte) (any, Format, error) {
	if len(data) == 0 {
		return nil, "", fmt.Errorf("%w: empty input", ErrInvalidFormat)
	}
	if len(data) > MaxPlistBytes {
		return nil, "", fmt.Errorf("%w: %d bytes (limit %d)", ErrTooLarge, len(data), MaxPlistBytes)
	}

	if bytes.HasPrefix(data, bplistMagic) {
		val, err := parseBinary(data)
		if err != nil {
			return nil, "", err
		}
		return val, FormatBinary, nil
	}

	trimmed := trimBOMAndSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		val, err := parseXML(trimmed)
		if err != nil {
			return nil, "", err
		}
		return val, FormatXML, nil
	}

	return nil, "", fmt.Errorf("%w: unrecognized header", ErrInvalidFormat)
}

// ParseDict decodes data as a property list and verifies that its top-level
// value is a dictionary (map[string]any).
func ParseDict(data []byte) (map[string]any, Format, error) {
	val, format, err := Parse(data)
	if err != nil {
		return nil, format, err
	}
	dict, ok := val.(map[string]any)
	if !ok {
		return nil, format, fmt.Errorf("%w: got %T", ErrNotDict, val)
	}
	return dict, format, nil
}

// MacAbsoluteTime converts an Apple Cocoa / CoreData timestamp (seconds since
// 2001-01-01T00:00:00Z) to a UTC time.Time.
//
// Zero, NaN, and infinite inputs return the zero time.Time{}. Values larger
// than 1e15 in magnitude are scaled from nanoseconds; values larger than 1e12
// are scaled from microseconds.
func MacAbsoluteTime(sec float64) time.Time {
	if sec == 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		return time.Time{}
	}
	abs := math.Abs(sec)
	switch {
	case abs > 1e15:
		sec /= 1e9
	case abs > 1e12:
		sec /= 1e6
	}
	return cocoaSecondsToTime(sec)
}

func cocoaSecondsToTime(sec float64) time.Time {
	if math.IsNaN(sec) || math.IsInf(sec, 0) {
		return time.Time{}
	}
	// Guard against extreme values that would overflow int64 seconds.
	const maxReasonableSec = 1e13
	if math.Abs(sec) > maxReasonableSec {
		return time.Time{}
	}
	whole, frac := math.Modf(sec)
	nsec := int64(math.Round(frac * 1e9))
	return time.Unix(int64(whole)+MacEpochUnixOffset, nsec).UTC()
}

// UnixTimeFloat converts a Unix epoch timestamp (seconds since
// 1970-01-01T00:00:00Z) to a UTC time.Time. Zero, NaN, and infinite inputs
// return the zero time.Time{}.
func UnixTimeFloat(sec float64) time.Time {
	if sec == 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		return time.Time{}
	}
	const maxReasonableSec = 1e13
	if math.Abs(sec) > maxReasonableSec {
		return time.Time{}
	}
	whole, frac := math.Modf(sec)
	nsec := int64(math.Round(frac * 1e9))
	return time.Unix(int64(whole), nsec).UTC()
}

// StringVal returns the string value for key in m, or "" if absent or not a string.
func StringVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// BoolVal returns the boolean value for key in m, coercing numeric (non-zero)
// and common boolean string values ("true", "1", "yes").
func BoolVal(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case uint64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		s := strings.TrimSpace(x)
		return strings.EqualFold(s, "true") || s == "1" || strings.EqualFold(s, "yes")
	default:
		return false
	}
}

// IntVal returns the int64 value for key in m, coercing integer, UID, finite
// float, boolean, or decimal string representations.
func IntVal(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int16:
		return int64(x)
	case int8:
		return int64(x)
	case uint64:
		if x > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(x)
	case uint:
		if uint64(x) > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(x)
	case uint32:
		return int64(x)
	case uint16:
		return int64(x)
	case uint8:
		return int64(x)
	case UID:
		if uint64(x) > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0
		}
		return int64(x)
	case bool:
		if x {
			return 1
		}
		return 0
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// StringSlice returns the []string stored at key in m (extracting string
// elements from []any), or nil if absent or not a slice.
func StringSlice(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case []string:
		out := make([]string, len(x))
		copy(out, x)
		return out
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			if s, ok := elem.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// StringMap returns a map[string]string from a nested dictionary at key in m,
// retaining string and scalar (int/bool) entries.
func StringMap(m map[string]any, key string) map[string]string {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	switch x := v.(type) {
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			out[k] = val
		}
		return out
	case map[string]any:
		out := make(map[string]string, len(x))
		for k, val := range x {
			switch tv := val.(type) {
			case string:
				out[k] = tv
			case int64:
				out[k] = strconv.FormatInt(tv, 10)
			case int:
				out[k] = strconv.Itoa(tv)
			case uint64:
				out[k] = strconv.FormatUint(tv, 10)
			case bool:
				out[k] = strconv.FormatBool(tv)
			}
		}
		return out
	default:
		return nil
	}
}

// BytesVal returns the []byte stored at key in m, or nil if absent or not []byte.
func BytesVal(m map[string]any, key string) []byte {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if b, ok := v.([]byte); ok {
		return b
	}
	return nil
}

// TimeVal returns the time.Time stored at key in m (in UTC). In addition to
// native time.Time values, it converts numeric Cocoa absolute timestamps and
// RFC3339/ISO8601 or numeric-Cocoa strings (as seen in Safari plists).
func TimeVal(m map[string]any, key string) time.Time {
	if m == nil {
		return time.Time{}
	}
	v, ok := m[key]
	if !ok || v == nil {
		return time.Time{}
	}
	switch x := v.(type) {
	case time.Time:
		if x.IsZero() {
			return time.Time{}
		}
		return x.UTC()
	case float64:
		return MacAbsoluteTime(x)
	case int64:
		return MacAbsoluteTime(float64(x))
	case int:
		return MacAbsoluteTime(float64(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}
		}
		if t, err := parseISO8601(s); err == nil {
			return t
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return MacAbsoluteTime(f)
		}
		return time.Time{}
	default:
		return time.Time{}
	}
}

// SliceVal returns the []any stored at key in m, or nil if absent or not []any.
func SliceVal(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

// DictVal returns the nested map[string]any stored at key in m, or nil if
// absent or not a dictionary.
func DictVal(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if d, ok := v.(map[string]any); ok {
		return d
	}
	return nil
}

func parseISO8601(s string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: invalid date %q", ErrInvalidFormat, s)
}
