package memscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Deep carving event types emitted by Scanner.ScanImage / Scanner.Scan.
const (
	EventRATConfig        = "memory_rat_config"
	EventDiscordMessage   = "memory_discord_message"
	EventCarvedScript     = "memory_carved_script"
	EventCarvedCredential = "memory_carved_credential"
)

// DiscordEpochMillis is Discord's custom snowflake epoch (2015-01-01T00:00:00.000Z).
const DiscordEpochMillis int64 = 1420070400000

const (
	defaultMaxDeepCarvePerKind = 512

	ratWindowBack    = 2048
	ratWindowForward = 4096

	discordWindowBack    = 1024
	discordWindowForward = 1536

	scriptWindowBack    = 4096
	scriptWindowForward = 12288
	maxCarvedScriptLen  = 16384

	credWindowBack    = 384
	credWindowForward = 512
)

// RATConfig holds a carved .NET RAT (#US / UTF-16LE managed heap) configuration block.
type RATConfig struct {
	Family      string `json:"family"`
	Version     string `json:"version,omitempty"`
	Key         string `json:"key,omitempty"`
	PastebinURL string `json:"pastebin_url,omitempty"`
	C2Host      string `json:"c2_host,omitempty"`
	C2Port      string `json:"c2_port,omitempty"`
	Mutex       string `json:"mutex,omitempty"`
	Group       string `json:"group,omitempty"`
	Offset      int64  `json:"offset"`
}

// DiscordMessage holds a Discord DM or channel message JSON fragment carved from RAM.
type DiscordMessage struct {
	MessageID      string    `json:"message_id"`
	TimestampUTC   time.Time `json:"timestamp_utc"`
	Author         string    `json:"author,omitempty"`
	AuthorID       string    `json:"author_id,omitempty"`
	ChannelID      string    `json:"channel_id,omitempty"`
	ContentPreview string    `json:"content_preview"`
	Offset         int64     `json:"offset"`
}

// CarvedScript holds a suspicious in-memory script / XOR loader carved from RAM.
type CarvedScript struct {
	Language   string   `json:"language"`
	Indicators []string `json:"indicators"`
	XORKey     string   `json:"xor_key,omitempty"`
	URLs       []string `json:"urls,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
	Preview    string   `json:"preview"`
	ByteLength int      `json:"byte_length"`
	Offset     int64    `json:"offset"`
}

// CarvedCredential holds a high-confidence browser or stealer credential artifact carved from RAM.
type CarvedCredential struct {
	Service  string `json:"service,omitempty"`
	URL      string `json:"url,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	Context  string `json:"context,omitempty"`
	Offset   int64  `json:"offset"`
}

// deepCarveState holds deduplicated, capped results accumulated during a streaming scan.
type deepCarveState struct {
	maxPerKind int

	ratSeen   map[string]bool
	ratOrder  []RATConfig
	ratCapped bool

	discordSeen   map[string]bool
	discordOrder  []DiscordMessage
	discordCapped bool

	scriptSeen   map[string]bool
	scriptOrder  []CarvedScript
	scriptCapped bool

	credSeen   map[string]bool
	credOrder  []CarvedCredential
	credCapped bool
}

func newDeepCarveState(maxPerKind int) deepCarveState {
	if maxPerKind <= 0 {
		maxPerKind = defaultMaxDeepCarvePerKind
	}
	return deepCarveState{
		maxPerKind:  maxPerKind,
		ratSeen:     map[string]bool{},
		discordSeen: map[string]bool{},
		scriptSeen:  map[string]bool{},
		credSeen:    map[string]bool{},
	}
}

// ---------------------------------------------------------------------------
// Public standalone helpers
// ---------------------------------------------------------------------------

// DecodeDiscordSnowflake decodes a 17-20 digit Discord 64-bit snowflake ID
// into its exact UTC timestamp: ((snowflake >> 22) + 1420070400000) ms since
// Unix epoch. Returns false if id is not a plausible Discord snowflake.
func DecodeDiscordSnowflake(id string) (time.Time, bool) {
	if len(id) < 17 || len(id) > 20 {
		return time.Time{}, false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return time.Time{}, false
		}
	}
	v, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	deltaMs := v >> 22
	if deltaMs == 0 {
		return time.Time{}, false
	}
	ms := int64(deltaMs) + DiscordEpochMillis
	ts := time.UnixMilli(ms).UTC()
	// Sanity-bound between Discord launch (2015) and 2100.
	if ts.Year() < 2015 || ts.Year() >= 2100 {
		return time.Time{}, false
	}
	return ts, true
}

// CarveRATConfigs scans a raw memory buffer for .NET RAT configuration blocks.
func CarveRATConfigs(b []byte, base int64) []RATConfig {
	dc := newDeepCarveState(defaultMaxDeepCarvePerKind)
	dc.scanRATConfigs(b, 0, len(b), base)
	return dc.ratOrder
}

// CarveDiscordMessages scans a raw memory buffer for Discord message JSON fragments.
func CarveDiscordMessages(b []byte, base int64) []DiscordMessage {
	dc := newDeepCarveState(defaultMaxDeepCarvePerKind)
	dc.scanDiscordMessages(b, 0, len(b), base)
	return dc.discordOrder
}

// CarveScripts scans a raw memory buffer for suspicious in-memory loader scripts.
func CarveScripts(b []byte, base int64) []CarvedScript {
	dc := newDeepCarveState(defaultMaxDeepCarvePerKind)
	dc.scanCarvedScripts(b, 0, len(b), base)
	return dc.scriptOrder
}

// CarveCredentials scans a raw memory buffer for high-confidence stealer/browser credentials.
func CarveCredentials(b []byte, base int64) []CarvedCredential {
	dc := newDeepCarveState(defaultMaxDeepCarvePerKind)
	dc.scanCarvedCredentials(b, 0, len(b), base)
	return dc.credOrder
}

// ---------------------------------------------------------------------------
// Streaming integration into scanState
// ---------------------------------------------------------------------------

func (st *scanState) scanDeepCarve(b []byte, lo, hi int, base int64) {
	if st.opts.DisableDeepCarve || hi <= lo {
		return
	}
	// Every deep-carve anchor starts with a non-zero byte, so all-zero stripes
	// inside [lo, hi) cannot start any match and can be skipped losslessly.
	const stripe = 8192
	runLo := -1
	flush := func(runHi int) {
		if runLo < 0 || runHi <= runLo {
			return
		}
		st.deep.scanRATConfigs(b, runLo, runHi, base)
		st.deep.scanDiscordMessages(b, runLo, runHi, base)
		st.deep.scanCarvedScripts(b, runLo, runHi, base)
		st.deep.scanCarvedCredentials(b, runLo, runHi, base)
		runLo = -1
	}
	for pos := lo; pos < hi; pos += stripe {
		end := pos + stripe
		if end > hi {
			end = hi
		}
		if allZero(b[pos:end]) {
			flush(pos)
			continue
		}
		if runLo < 0 {
			runLo = pos
		}
	}
	flush(hi)
	if st.deep.ratCapped {
		st.rep.Capped[EventRATConfig] = true
	}
	if st.deep.discordCapped {
		st.rep.Capped[EventDiscordMessage] = true
	}
	if st.deep.scriptCapped {
		st.rep.Capped[EventCarvedScript] = true
	}
	if st.deep.credCapped {
		st.rep.Capped[EventCarvedCredential] = true
	}
}

func (st *scanState) emitDeepCarveArtifacts() error {
	for _, cfg := range st.deep.ratOrder {
		extra := st.baseExtra()
		extra["claim_scope"] = "memory_deep_carved"
		extra["memory_offset"] = fmt.Sprintf("0x%x", cfg.Offset)
		extra["physical_offset"] = strconv.FormatInt(cfg.Offset, 10)
		extra["rat_family"] = cfg.Family
		if cfg.Version != "" {
			extra["rat_version"] = cfg.Version
		}
		if cfg.Key != "" {
			extra["rat_key"] = cfg.Key
		}
		if cfg.PastebinURL != "" {
			extra["pastebin_url"] = cfg.PastebinURL
		}
		if cfg.C2Host != "" {
			extra["c2_host"] = cfg.C2Host
		}
		if cfg.C2Port != "" {
			extra["c2_port"] = cfg.C2Port
		}
		if cfg.Mutex != "" {
			extra["mutex"] = cfg.Mutex
		}
		if cfg.Group != "" {
			extra["rat_group"] = cfg.Group
		}
		summary := formatRATConfigSummary(cfg)
		extra["summary"] = summary

		ev := modelEvent(st.snapshot, EventRATConfig, fmt.Sprintf("memscan:rat:%s:off:%d", strings.ToLower(cfg.Family), cfg.Offset), 0.9)
		ev.CommandLine = summary
		if cfg.C2Host != "" {
			ev.NetworkDest = cfg.C2Host
		}
		if p, err := strconv.Atoi(cfg.C2Port); err == nil && p > 0 && p <= 65535 {
			ev.NetworkDestPort = p
		}
		ev.Extra = extra
		if err := st.emitOne(ev); err != nil {
			return err
		}
	}

	for _, msg := range st.deep.discordOrder {
		ts := msg.TimestampUTC
		extra := st.baseExtra()
		if !ts.IsZero() {
			extra["timestamp_basis"] = "discord_snowflake"
			delete(extra, "timestamp_note")
			extra["discord_timestamp_utc"] = ts.UTC().Format(time.RFC3339)
		} else {
			ts = st.snapshot
		}
		extra["claim_scope"] = "memory_deep_carved"
		extra["memory_offset"] = fmt.Sprintf("0x%x", msg.Offset)
		extra["physical_offset"] = strconv.FormatInt(msg.Offset, 10)
		if msg.MessageID != "" {
			extra["discord_message_id"] = msg.MessageID
		}
		if msg.Author != "" {
			extra["discord_author"] = msg.Author
		}
		if msg.AuthorID != "" {
			extra["discord_author_id"] = msg.AuthorID
		}
		if msg.ChannelID != "" {
			extra["discord_channel_id"] = msg.ChannelID
		}
		extra["content_preview"] = msg.ContentPreview

		refID := msg.MessageID
		if refID == "" {
			refID = strconv.FormatInt(msg.Offset, 10)
		}
		ev := modelEvent(ts, EventDiscordMessage, "memscan:discord:"+refID, 0.9)
		ev.User = msg.Author
		ev.CommandLine = clip(msg.ContentPreview, 512)
		ev.Extra = extra
		if err := st.emitOne(ev); err != nil {
			return err
		}
	}

	for _, sc := range st.deep.scriptOrder {
		extra := st.baseExtra()
		extra["claim_scope"] = "memory_deep_carved"
		extra["memory_offset"] = fmt.Sprintf("0x%x", sc.Offset)
		extra["physical_offset"] = strconv.FormatInt(sc.Offset, 10)
		extra["script_language"] = sc.Language
		extra["script_indicators"] = strings.Join(sc.Indicators, ",")
		extra["script_bytes"] = strconv.Itoa(sc.ByteLength)
		extra["script_preview"] = sc.Preview
		if sc.XORKey != "" {
			extra["xor_key"] = sc.XORKey
		}
		if len(sc.URLs) > 0 {
			extra["urls"] = strings.Join(sc.URLs, ",")
		}
		if sc.SHA256 != "" {
			extra["script_sha256"] = sc.SHA256
			extra["sha256"] = sc.SHA256
		}

		ev := modelEvent(st.snapshot, EventCarvedScript, fmt.Sprintf("memscan:script:off:%d", sc.Offset), 0.9)
		ev.CommandLine = clip(sc.Preview, 512)
		ev.Extra = extra
		if err := st.emitOne(ev); err != nil {
			return err
		}
	}

	for _, cred := range st.deep.credOrder {
		extra := st.baseExtra()
		extra["claim_scope"] = "memory_deep_carved"
		extra["memory_offset"] = fmt.Sprintf("0x%x", cred.Offset)
		extra["physical_offset"] = strconv.FormatInt(cred.Offset, 10)
		if cred.Service != "" {
			extra["credential_service"] = cred.Service
		}
		if cred.URL != "" {
			extra["credential_url"] = cred.URL
		}
		if cred.Username != "" {
			extra["credential_username"] = cred.Username
		}
		if cred.Password != "" {
			extra["credential_password"] = cred.Password
		}
		if cred.Context != "" {
			extra["credential_context"] = cred.Context
		}

		ev := modelEvent(st.snapshot, EventCarvedCredential, fmt.Sprintf("memscan:cred:off:%d", cred.Offset), 0.85)
		ev.User = cred.Username
		ev.Extra = extra
		if err := st.emitOne(ev); err != nil {
			return err
		}
	}
	return nil
}

func formatRATConfigSummary(cfg RATConfig) string {
	parts := []string{cfg.Family}
	if cfg.Version != "" {
		parts = append(parts, "v"+cfg.Version)
	}
	if cfg.PastebinURL != "" {
		parts = append(parts, "pastebin="+cfg.PastebinURL)
	}
	if cfg.C2Host != "" {
		if cfg.C2Port != "" {
			parts = append(parts, "c2="+cfg.C2Host+":"+cfg.C2Port)
		} else {
			parts = append(parts, "c2="+cfg.C2Host)
		}
	}
	if cfg.Mutex != "" {
		parts = append(parts, "mutex="+cfg.Mutex)
	}
	if cfg.Key != "" {
		parts = append(parts, "key="+clip(cfg.Key, 32))
	}
	return strings.Join(parts, " ")
}

// ---------------------------------------------------------------------------
// 1. .NET RAT Configuration Extraction (AsyncRAT / DcRat / VenomRAT / QuasarRAT)
// ---------------------------------------------------------------------------

var ratAnchors = [][]byte{
	[]byte("Client.Settings"),
	toUTF16LE([]byte("Client.Settings")),
	toUTF16LE([]byte("Pastebin")),
	toUTF16LE([]byte("pastebin.com")),
	toUTF16LE([]byte("GetHostAddresses")),
	toUTF16LE([]byte("AsyncMutex")),
	toUTF16LE([]byte("AsyncClient")),
	toUTF16LE([]byte("VenomRAT")),
	toUTF16LE([]byte("DcRat")),
	toUTF16LE([]byte("Quasar.Client")),
	toUTF16LE([]byte("BDOS")),
	toUTF16LE([]byte("HWID")),
}

var (
	ratVersionRe = regexp.MustCompile(`^(?:0\.[5-9]\.[0-9A-Za-z._-]{1,12}|[1-9]\.[0-9]+\.[0-9]+(?:\.[0-9]+)?[A-Za-z]?)$`)
	ratHostRe    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	ratPortsRe   = regexp.MustCompile(`^\d{2,5}(?:,\d{2,5}){0,4}$`)
)

func (dc *deepCarveState) scanRATConfigs(b []byte, lo, hi int, base int64) {
	if dc.ratCapped || hi <= lo || len(b) < 32 {
		return
	}
	// Track already-carved regions within this window so overlapping anchors
	// inside the same #US heap don't re-parse the same cluster.
	type span struct{ start, end int }
	var carved []span

	for _, anchor := range ratAnchors {
		if dc.ratCapped {
			return
		}
		pos := lo
		for pos < hi && !dc.ratCapped {
			idx := bytes.Index(b[pos:hi], anchor)
			if idx < 0 {
				break
			}
			at := pos + idx
			pos = at + len(anchor)

			covered := false
			for _, sp := range carved {
				if at >= sp.start && at < sp.end {
					covered = true
					break
				}
			}
			if covered {
				continue
			}

			winStart := at - ratWindowBack
			if winStart < 0 {
				winStart = 0
			}
			winEnd := at + ratWindowForward
			if winEnd > len(b) {
				winEnd = len(b)
			}

			cfg, ok := parseRATConfigCluster(b[winStart:winEnd], base+int64(at))
			if !ok {
				continue
			}
			carved = append(carved, span{start: winStart, end: winEnd})
			dc.recordRATConfig(cfg)
		}
	}
}

func (dc *deepCarveState) recordRATConfig(cfg RATConfig) {
	key := strings.ToLower(cfg.Family) + "|" + cfg.Version + "|" + cfg.Key + "|" + cfg.PastebinURL + "|" + cfg.C2Host + "|" + cfg.C2Port + "|" + cfg.Mutex + "|" + cfg.Group
	if dc.ratSeen[key] {
		return
	}
	if len(dc.ratOrder) >= dc.maxPerKind {
		dc.ratCapped = true
		return
	}
	dc.ratSeen[key] = true
	dc.ratOrder = append(dc.ratOrder, cfg)
}

// extractUTF16LEStrings walks raw bytes handling arbitrary odd/even alignment
// (such as .NET #US length-prefixed strings) and returns printable ASCII UTF-16LE runs.
func extractUTF16LEStrings(b []byte, minChars int) []string {
	var out []string
	var buf []byte
	for i := 0; i+1 < len(b); {
		if b[i] >= 0x20 && b[i] <= 0x7e && b[i+1] == 0 {
			j := i
			buf = buf[:0]
			for j+1 < len(b) && b[j] >= 0x20 && b[j] <= 0x7e && b[j+1] == 0 && len(buf) < 512 {
				buf = append(buf, b[j])
				j += 2
			}
			if len(buf) >= minChars {
				out = append(out, string(buf))
				i = j
				continue
			}
		}
		i++
	}
	return out
}

func extractASCIIIdentifiers(b []byte) []string {
	var out []string
	start := -1
	for i := 0; i <= len(b); i++ {
		ok := i < len(b) && b[i] >= 0x20 && b[i] <= 0x7e
		if ok && start < 0 {
			start = i
		} else if !ok && start >= 0 {
			if i-start >= 4 {
				out = append(out, string(b[start:minInt(i, start+256)]))
			}
			start = -1
		}
	}
	return out
}

func parseRATConfigCluster(window []byte, anchorOff int64) (RATConfig, bool) {
	wide := extractUTF16LEStrings(window, 2)
	if len(wide) < 2 {
		return RATConfig{}, false
	}
	ascii := extractASCIIIdentifiers(window)

	markers := map[string]bool{}
	explicitFamily := ""
	noteFamily := func(fam string) {
		if explicitFamily == "" {
			explicitFamily = fam
		}
	}

	inspectMarker := func(s string) {
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "" {
			return
		}
		switch {
		case strings.Contains(low, "venomrat") || strings.Contains(low, "venommutex"):
			markers["venomrat"] = true
			noteFamily("VenomRAT")
		case strings.Contains(low, "dcrat") || strings.Contains(low, "dc_mutex"):
			markers["dcrat"] = true
			noteFamily("DcRat")
		case strings.Contains(low, "quasar.client") || strings.Contains(low, "quasarrat") || strings.Contains(low, "qsr_mutex"):
			markers["quasar"] = true
			noteFamily("QuasarRAT")
		case strings.Contains(low, "asyncclient") || strings.Contains(low, "asyncmutex") || strings.Contains(low, "asyncrat"):
			markers["asyncrat"] = true
			noteFamily("AsyncRAT")
		}
		if strings.Contains(low, "client.settings") {
			markers["client.settings"] = true
		}
		if strings.Contains(low, "pastebin") {
			markers["pastebin"] = true
		}
		if strings.Contains(low, "gethostaddresses") {
			markers["gethostaddresses"] = true
		}
		if low == "stub" || strings.HasPrefix(low, "stub.") || strings.Contains(low, "stub.exe") {
			markers["stub"] = true
		}
		if low == "mtx" || strings.HasPrefix(low, "mtx_") || strings.HasPrefix(low, "mtx-") {
			markers["mtx"] = true
		}
		if low == "hwid" || strings.Contains(low, "hwid") {
			markers["hwid"] = true
		}
		if low == "bdos" {
			markers["bdos"] = true
		}
		if strings.HasPrefix(low, "0.5.") || strings.HasPrefix(low, "0.6.") || strings.HasPrefix(low, "0.7.") {
			markers["rat_version_prefix"] = true
		}
		if strings.Contains(low, "serversignature") || strings.Contains(low, "anti_analysis") || strings.Contains(low, "installfolder") {
			markers["settings_field"] = true
		}
	}

	for _, s := range wide {
		inspectMarker(s)
	}
	for _, s := range ascii {
		inspectMarker(s)
	}

	if len(markers) == 0 {
		return RATConfig{}, false
	}

	var cfg RATConfig
	cfg.Offset = anchorOff

	// First pass: labelled adjacent UTF-16LE pairs (e.g. "Pastebin" -> "https://...", "MTX" -> "AsyncMutex_...").
	for i := 0; i < len(wide); i++ {
		s := strings.TrimSpace(wide[i])
		low := strings.ToLower(s)
		next := ""
		if i+1 < len(wide) {
			next = strings.TrimSpace(wide[i+1])
		}
		switch low {
		case "pastebin":
			if cfg.PastebinURL == "" && isHTTPURL(next) {
				cfg.PastebinURL = next
			}
		case "version":
			if cfg.Version == "" && ratVersionRe.MatchString(next) {
				cfg.Version = next
			}
		case "key", "encryptionkey", "aeskey":
			if cfg.Key == "" && isPlausibleRATKey(next) {
				cfg.Key = next
			}
		case "mtx", "mutex":
			if cfg.Mutex == "" && isPlausibleMutexValue(next) {
				cfg.Mutex = next
			}
		case "hosts", "host":
			if cfg.C2Host == "" && isPlausibleC2Host(next) {
				cfg.C2Host = next
			}
		case "ports", "port":
			if cfg.C2Port == "" && isPlausiblePortSpec(next) {
				cfg.C2Port = next
			}
		case "group":
			if cfg.Group == "" && isPlausibleGroup(next) {
				cfg.Group = next
			}
		}
	}

	// Second pass: unlabelled standalone values inside #US heap.
	for _, raw := range wide {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)

		if cfg.PastebinURL == "" && isPastebinURL(s) {
			cfg.PastebinURL = s
			continue
		}
		if cfg.Mutex == "" && isExplicitMutexName(s) {
			cfg.Mutex = s
			continue
		}
		if cfg.Version == "" && ratVersionRe.MatchString(s) {
			cfg.Version = s
			continue
		}
		if cfg.Key == "" && isPlausibleBase64Key(s) {
			cfg.Key = s
			continue
		}
		if cfg.C2Host == "" && isPlausibleC2Host(s) && !strings.Contains(low, "pastebin.") {
			cfg.C2Host = s
			continue
		}
		if cfg.C2Port == "" && isPlausibleStandalonePort(s) {
			cfg.C2Port = s
			continue
		}
		if cfg.Group == "" && (s == "Default" || s == "Servers" || s == "Workstations") {
			cfg.Group = s
		}
	}

	fieldCount := 0
	if cfg.PastebinURL != "" {
		fieldCount++
	}
	if cfg.C2Host != "" {
		fieldCount++
	}
	if cfg.C2Port != "" {
		fieldCount++
	}
	if cfg.Key != "" {
		fieldCount++
	}
	if cfg.Mutex != "" {
		fieldCount++
	}
	if cfg.Version != "" {
		fieldCount++
	}

	// Conservative acceptance gate to prevent false positives on benign .NET assemblies.
	if fieldCount == 0 {
		return RATConfig{}, false
	}
	if explicitFamily == "" && len(markers) < 2 {
		return RATConfig{}, false
	}

	if explicitFamily != "" {
		cfg.Family = explicitFamily
	} else if markers["bdos"] || markers["rat_version_prefix"] || (markers["mtx"] && markers["hwid"]) {
		cfg.Family = "AsyncRAT"
	} else {
		cfg.Family = "DotNetRAT"
	}
	return cfg, true
}

func isHTTPURL(s string) bool {
	low := strings.ToLower(s)
	return (strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")) && len(s) >= 12 && !strings.ContainsAny(s, " \t\r\n")
}

func isPastebinURL(s string) bool {
	if !isHTTPURL(s) {
		return false
	}
	low := strings.ToLower(s)
	return strings.Contains(low, "pastebin.com/") ||
		strings.Contains(low, "paste.ee/") ||
		strings.Contains(low, "rentry.co/") ||
		strings.Contains(low, "raw.githubusercontent.com/") ||
		strings.Contains(low, "hastebin.com/")
}

func isExplicitMutexName(s string) bool {
	if len(s) < 6 || len(s) > 64 || strings.ContainsAny(s, " \t\r\n/\\") {
		return false
	}
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "asyncmutex") ||
		strings.HasPrefix(low, "dc_mutex") ||
		strings.HasPrefix(low, "venommutex") ||
		strings.HasPrefix(low, "qsr_mutex") ||
		strings.HasPrefix(low, "mtx_") ||
		strings.HasPrefix(low, "mtx-")
}

func isPlausibleMutexValue(s string) bool {
	if len(s) < 4 || len(s) > 64 || strings.ContainsAny(s, " \t\r\n/\\") {
		return false
	}
	low := strings.ToLower(s)
	return low != "true" && low != "false" && low != "null" && low != "none"
}

func isPlausibleRATKey(s string) bool {
	if len(s) < 8 || len(s) > 128 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	low := strings.ToLower(s)
	return low != "true" && low != "false" && low != "null"
}

func isPlausibleBase64Key(s string) bool {
	if len(s) < 16 || len(s) > 88 || len(s)%4 != 0 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n.:/\\_-") {
		return false
	}
	hasUpper, hasLower, hasDigit, hasPadOrSym := false, false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasPadOrSym = true
		default:
			return false
		}
	}
	// Require entropy-like character mix (not plain CamelCase identifiers like GetHostAddresses).
	if !(hasDigit || hasPadOrSym) || !(hasUpper && hasLower) {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func isPlausibleC2Host(s string) bool {
	if len(s) < 4 || len(s) > 128 || strings.ContainsAny(s, " \t\r\n/\\") {
		return false
	}
	// Support comma-separated host list (common in AsyncRAT/DcRat).
	first := strings.TrimSpace(strings.Split(s, ",")[0])
	if ip, err := netip.ParseAddr(first); err == nil && ip.Is4() {
		b := ip.As4()
		return b[0] != 0 && b[0] != 127 && b[0] < 224
	}
	low := strings.ToLower(first)
	if !ratHostRe.MatchString(low) {
		return false
	}
	// Reject .NET namespaces and filenames.
	if strings.HasPrefix(low, "system.") || strings.HasPrefix(low, "microsoft.") || strings.HasPrefix(low, "client.") {
		return false
	}
	dot := strings.LastIndexByte(low, '.')
	if dot < 0 {
		return false
	}
	tld := low[dot+1:]
	return tlds[tld]
}

func isPlausiblePortSpec(s string) bool {
	if !ratPortsRe.MatchString(s) {
		return false
	}
	for _, part := range strings.Split(s, ",") {
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	return true
}

func isPlausibleStandalonePort(s string) bool {
	if !ratPortsRe.MatchString(s) {
		return false
	}
	for _, part := range strings.Split(s, ",") {
		p, err := strconv.Atoi(part)
		if err != nil || p < 80 || p > 65535 {
			return false
		}
	}
	return true
}

func isPlausibleGroup(s string) bool {
	if len(s) < 2 || len(s) > 48 {
		return false
	}
	low := strings.ToLower(s)
	return low != "true" && low != "false" && low != "null"
}

// ---------------------------------------------------------------------------
// 2. Discord / Electron Message & Snowflake Carving
// ---------------------------------------------------------------------------

var discordContentAnchor = []byte(`"content":`)

func (dc *deepCarveState) scanDiscordMessages(b []byte, lo, hi int, base int64) {
	if dc.discordCapped || hi <= lo || len(b) < 24 {
		return
	}
	pos := lo
	for pos < hi && !dc.discordCapped {
		idx := bytes.Index(b[pos:hi], discordContentAnchor)
		if idx < 0 {
			break
		}
		at := pos + idx
		pos = at + len(discordContentAnchor)

		msg, ok := parseDiscordMessageAt(b, at, base)
		if !ok {
			continue
		}
		dc.recordDiscordMessage(msg)
	}
}

func (dc *deepCarveState) recordDiscordMessage(msg DiscordMessage) {
	key := msg.MessageID + "|" + msg.Author + "|" + msg.ContentPreview
	if dc.discordSeen[key] {
		return
	}
	if len(dc.discordOrder) >= dc.maxPerKind {
		dc.discordCapped = true
		return
	}
	dc.discordSeen[key] = true
	dc.discordOrder = append(dc.discordOrder, msg)
}

func parseDiscordMessageAt(b []byte, at int, base int64) (DiscordMessage, bool) {
	// Parse the JSON string value immediately after "content":
	valStart := at + len(discordContentAnchor)
	for valStart < len(b) && (b[valStart] == ' ' || b[valStart] == '\t') {
		valStart++
	}
	if valStart >= len(b) || b[valStart] != '"' {
		return DiscordMessage{}, false
	}
	content, _, ok := readJSONString(b, valStart, 512)
	if !ok {
		return DiscordMessage{}, false
	}

	// Determine a bounded window around "content":, ideally bounded to the
	// enclosing JSON object if intact in RAM.
	winStart := at - discordWindowBack
	if winStart < 0 {
		winStart = 0
	}
	winEnd := at + discordWindowForward
	if winEnd > len(b) {
		winEnd = len(b)
	}
	objStart, objEnd := findEnclosingJSONObject(b, at, winStart, winEnd)
	frag := b[objStart:objEnd]

	// Extract "author":{...} sub-object first so its "id" is not confused with message "id".
	author, authorID, authSpanStart, authSpanEnd := extractDiscordAuthor(frag)

	// Extract top-level "id" and "channel_id" outside the author sub-object.
	msgID := findJSONSnowflakeOutside(frag, `"id":`, authSpanStart, authSpanEnd)
	channelID := findJSONSnowflakeOutside(frag, `"channel_id":`, authSpanStart, authSpanEnd)

	var ts time.Time
	hasValidMsgSnowflake := false
	if msgID != "" {
		if decoded, valid := DecodeDiscordSnowflake(msgID); valid {
			ts = decoded
			hasValidMsgSnowflake = true
		} else {
			msgID = ""
		}
	}
	hasValidAuthorSnowflake := false
	if authorID != "" {
		if _, valid := DecodeDiscordSnowflake(authorID); valid {
			hasValidAuthorSnowflake = true
		} else {
			authorID = ""
		}
	}

	// Require either a valid Discord message snowflake ID or a valid author object
	// with username + author snowflake ID, and non-empty content (or author).
	if !hasValidMsgSnowflake && !(author != "" && hasValidAuthorSnowflake) {
		return DiscordMessage{}, false
	}
	if content == "" && author == "" {
		return DiscordMessage{}, false
	}

	return DiscordMessage{
		MessageID:      msgID,
		TimestampUTC:   ts,
		Author:         author,
		AuthorID:       authorID,
		ChannelID:      channelID,
		ContentPreview: clip(content, 256),
		Offset:         base + int64(objStart),
	}, true
}

func findEnclosingJSONObject(b []byte, at, winStart, winEnd int) (int, int) {
	// Walk backward from `at` tracking brace depth to locate the opening '{' of the message object.
	start := winStart
	depth := 0
	inStr := false
	for i := at - 1; i >= winStart; i-- {
		c := b[i]
		if c == 0 {
			start = i + 1
			break
		}
		if c == '"' && (i == 0 || b[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == '}' {
			depth++
		} else if c == '{' {
			if depth == 0 {
				start = i
				break
			}
			depth--
		}
	}

	// Walk forward from `at` tracking brace depth to locate the closing '}'.
	end := winEnd
	depth = 0
	inStr = false
	for i := at; i < winEnd; i++ {
		c := b[i]
		if c == 0 {
			end = i
			break
		}
		if c == '"' && (i == 0 || b[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			if depth == 0 {
				end = i + 1
				break
			}
			depth--
		}
	}
	if start >= end {
		return winStart, winEnd
	}
	return start, end
}

func extractDiscordAuthor(frag []byte) (username, authorID string, spanStart, spanEnd int) {
	spanStart, spanEnd = -1, -1
	key := []byte(`"author":`)
	idx := bytes.Index(frag, key)
	if idx < 0 {
		return "", "", -1, -1
	}
	p := idx + len(key)
	for p < len(frag) && (frag[p] == ' ' || frag[p] == '\t') {
		p++
	}
	if p >= len(frag) || frag[p] != '{' {
		return "", "", -1, -1
	}
	// Find matching '}' for author object.
	depth := 0
	inStr := false
	end := len(frag)
	for i := p; i < len(frag); i++ {
		c := frag[i]
		if c == '"' && (i == 0 || frag[i-1] != '\\') {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				end = i + 1
				break
			}
		}
	}
	sub := frag[p:end]
	username = findJSONStringField(sub, `"username":`, 128)
	if username == "" {
		username = findJSONStringField(sub, `"global_name":`, 128)
	}
	authorID = findJSONStringField(sub, `"id":`, 32)
	return username, authorID, p, end
}

func findJSONSnowflakeOutside(frag []byte, field string, exclStart, exclEnd int) string {
	needle := []byte(field)
	pos := 0
	for pos < len(frag) {
		idx := bytes.Index(frag[pos:], needle)
		if idx < 0 {
			return ""
		}
		at := pos + idx
		pos = at + len(needle)
		if exclStart >= 0 && at >= exclStart && at < exclEnd {
			continue
		}
		p := at + len(needle)
		for p < len(frag) && (frag[p] == ' ' || frag[p] == '\t') {
			p++
		}
		if p >= len(frag) || frag[p] != '"' {
			continue
		}
		val, _, ok := readJSONString(frag, p, 32)
		if ok && len(val) >= 17 && len(val) <= 20 {
			if _, valid := DecodeDiscordSnowflake(val); valid {
				return val
			}
		}
	}
	return ""
}

func findJSONStringField(frag []byte, field string, maxLen int) string {
	idx := bytes.Index(frag, []byte(field))
	if idx < 0 {
		return ""
	}
	p := idx + len(field)
	for p < len(frag) && (frag[p] == ' ' || frag[p] == '\t') {
		p++
	}
	if p >= len(frag) || frag[p] != '"' {
		return ""
	}
	val, _, ok := readJSONString(frag, p, maxLen)
	if !ok {
		return ""
	}
	return val
}

// readJSONString reads a JSON string starting at quote offset `start`.
func readJSONString(b []byte, start, maxLen int) (string, int, bool) {
	if start >= len(b) || b[start] != '"' {
		return "", start, false
	}
	var out strings.Builder
	i := start + 1
	for i < len(b) && out.Len() < maxLen {
		c := b[i]
		if c == 0 {
			return "", i, false
		}
		if c == '"' {
			return out.String(), i + 1, true
		}
		if c == '\\' {
			if i+1 >= len(b) {
				return "", i, false
			}
			esc := b[i+1]
			switch esc {
			case '"', '\\', '/':
				out.WriteByte(esc)
				i += 2
			case 'n':
				out.WriteByte('\n')
				i += 2
			case 'r':
				out.WriteByte('\r')
				i += 2
			case 't':
				out.WriteByte('\t')
				i += 2
			case 'u':
				if i+6 <= len(b) {
					if r, err := strconv.ParseUint(string(b[i+2:i+6]), 16, 32); err == nil {
						out.WriteRune(rune(r))
						i += 6
						continue
					}
				}
				i += 2
			default:
				out.WriteByte(esc)
				i += 2
			}
			continue
		}
		if c < 0x20 {
			return "", i, false
		}
		out.WriteByte(c)
		i++
	}
	// If the string was longer than maxLen, still return truncated preview if valid UTF-8.
	if out.Len() >= maxLen && utf8.ValidString(out.String()) {
		return out.String(), i, true
	}
	return "", i, false
}

// ---------------------------------------------------------------------------
// 3. In-Memory Script / XOR Loader Carving
// ---------------------------------------------------------------------------

var scriptAnchors = [][]byte{
	[]byte("-bxor"),
	[]byte("-BXOR"),
	[]byte("DownloadFile("),
	[]byte("downloadfile("),
	[]byte("DownloadString("),
	[]byte("downloadstring("),
	[]byte("CreateFiber"),
	[]byte("SwitchToFiber"),
	[]byte("VirtualAlloc"),
	[]byte("memfd_create"),
	[]byte("/proc/self/fd/"),
	[]byte("syscall(319"),
}

var (
	scriptXORRe = regexp.MustCompile(`(?i)(?:-bxor|\^)\s*(0x[0-9a-fA-F]{1,8}|\d{1,3})\b`)
	scriptURLRe = regexp.MustCompile(`(?i)https?://[^\s'"\)\]\}<>;,` + "`" + `\x00-\x1f]{4,200}`)
)

func (dc *deepCarveState) scanCarvedScripts(b []byte, lo, hi int, base int64) {
	if dc.scriptCapped || hi <= lo || len(b) < 20 {
		return
	}
	type span struct{ start, end int }
	var carved []span

	for _, anchor := range scriptAnchors {
		if dc.scriptCapped {
			return
		}
		pos := lo
		for pos < hi && !dc.scriptCapped {
			idx := bytes.Index(b[pos:hi], anchor)
			if idx < 0 {
				break
			}
			at := pos + idx
			pos = at + len(anchor)

			covered := false
			for _, sp := range carved {
				if at >= sp.start && at < sp.end {
					covered = true
					break
				}
			}
			if covered {
				continue
			}

			sStart, sEnd := expandScriptTextBlock(b, at)
			raw := strings.TrimSpace(string(b[sStart:sEnd]))
			if len(raw) < 20 {
				continue
			}
			sc, ok := analyzeCarvedScript(raw, base+int64(sStart))
			if !ok {
				continue
			}
			carved = append(carved, span{start: sStart, end: sEnd})
			dc.recordCarvedScript(sc)
		}
	}
}

func (dc *deepCarveState) recordCarvedScript(sc CarvedScript) {
	key := sc.SHA256
	if key == "" {
		key = sc.Preview
	}
	if dc.scriptSeen[key] {
		return
	}
	if len(dc.scriptOrder) >= dc.maxPerKind {
		dc.scriptCapped = true
		return
	}
	dc.scriptSeen[key] = true
	dc.scriptOrder = append(dc.scriptOrder, sc)
}

func isScriptTextByte(c byte) bool {
	return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r'
}

func expandScriptTextBlock(b []byte, at int) (int, int) {
	minStart := at - scriptWindowBack
	if minStart < 0 {
		minStart = 0
	}
	s := at
	for s > minStart && isScriptTextByte(b[s-1]) {
		s--
	}
	maxEnd := at + scriptWindowForward
	if maxEnd > len(b) {
		maxEnd = len(b)
	}
	if maxEnd-s > maxCarvedScriptLen {
		maxEnd = s + maxCarvedScriptLen
	}
	e := at
	for e < maxEnd && isScriptTextByte(b[e]) {
		e++
	}
	return s, e
}

func analyzeCarvedScript(raw string, off int64) (CarvedScript, bool) {
	low := strings.ToLower(raw)
	var inds []string
	hasBxor := strings.Contains(low, "-bxor")
	hasDLFile := strings.Contains(low, "downloadfile(")
	hasDLStr := strings.Contains(low, "downloadstring(")
	hasVAlloc := strings.Contains(low, "virtualalloc")
	hasCreateFiber := strings.Contains(low, "createfiber")
	hasSwitchFiber := strings.Contains(low, "switchtofiber")
	hasMemfdCreate := strings.Contains(low, "memfd_create")
	hasSyscall319 := strings.Contains(low, "syscall(319")
	hasProcSelfFD := strings.Contains(low, "/proc/self/fd/")

	if hasBxor {
		inds = append(inds, "bxor")
	}
	if hasDLFile {
		inds = append(inds, "download_file")
	}
	if hasDLStr {
		inds = append(inds, "download_string")
	}
	if hasVAlloc {
		inds = append(inds, "virtual_alloc")
	}
	if hasCreateFiber {
		inds = append(inds, "create_fiber")
	}
	if hasSwitchFiber {
		inds = append(inds, "switch_to_fiber")
	}
	if hasMemfdCreate {
		inds = append(inds, "memfd_create")
	}
	if hasSyscall319 {
		inds = append(inds, "syscall_319")
	}
	if hasProcSelfFD {
		inds = append(inds, "proc_self_fd")
	}
	if len(inds) == 0 {
		return CarvedScript{}, false
	}

	// Guard against PE import tables, glibc symbol tables, or plain log paths
	// matching bare Win32/POSIX API names.
	hasWindowsIndicator := hasBxor || hasDLFile || hasDLStr || hasVAlloc || hasCreateFiber || hasSwitchFiber
	hasStrongWindowsIndicator := hasBxor || hasDLFile || hasDLStr
	hasWindowsScriptSyntax := strings.Contains(raw, "$") ||
		strings.Contains(low, "add-type") ||
		strings.Contains(low, "dllimport") ||
		strings.Contains(low, "getdelegateforfunctionpointer") ||
		strings.Contains(low, "marshal::") ||
		strings.Contains(low, "function ") ||
		strings.Contains(low, "frombase64string") ||
		strings.Contains(low, "new-object") ||
		strings.Contains(low, "invoke-") ||
		strings.Contains(raw, "# ")
	windowsAccepted := hasWindowsIndicator && (hasStrongWindowsIndicator || hasWindowsScriptSyntax)

	hasMemfd := hasMemfdCreate || hasSyscall319
	hasLinuxScriptContext := strings.Contains(low, "ctypes") ||
		strings.Contains(low, "os.exec") ||
		strings.Contains(low, "execve") ||
		strings.Contains(low, "fexecve") ||
		strings.Contains(low, "urllib") ||
		strings.Contains(low, "socket") ||
		strings.Contains(low, "import ") ||
		strings.Contains(low, "/bin/sh") ||
		strings.Contains(low, "/bin/bash") ||
		strings.Contains(low, "/proc/self/fd/") ||
		strings.Contains(low, "/proc/%d/fd/") ||
		strings.Contains(low, "perl") ||
		strings.Contains(low, "python")
	linuxMemfdAccepted := hasMemfd && hasLinuxScriptContext

	hasProcFDExecToken := strings.Contains(low, "execve") ||
		strings.Contains(low, "os.exec") ||
		strings.Contains(low, "fexecve") ||
		strings.Contains(low, "ctypes") ||
		strings.Contains(low, "syscall(") ||
		strings.Contains(low, "memfd") ||
		strings.Contains(low, "subprocess") ||
		strings.Contains(low, "exec {")
	hasProcFDScriptToken := strings.Contains(low, "import ") ||
		strings.Contains(low, "python") ||
		strings.Contains(low, "perl") ||
		strings.Contains(raw, "#!/") ||
		strings.Contains(low, "def ") ||
		strings.Contains(raw, "$") ||
		strings.Contains(low, "urllib") ||
		strings.Contains(low, "socket")
	linuxProcFDAccepted := hasProcSelfFD && hasProcFDExecToken && hasProcFDScriptToken

	if !windowsAccepted && !linuxMemfdAccepted && !linuxProcFDAccepted {
		return CarvedScript{}, false
	}

	// Cleanly bound script block if a `# ` header comment is present near the start.
	clean := raw
	if hdrIdx := strings.Index(clean, "# "); hdrIdx > 0 && hdrIdx < 64 {
		// Only trim leading noise before `# ` when the prefix contains no script tokens or shebang.
		prefix := clean[:hdrIdx]
		if !strings.ContainsAny(prefix, "${}();=#!") {
			clean = clean[hdrIdx:]
		}
	}
	clean = strings.TrimSpace(clean)

	xorKey := ""
	if m := scriptXORRe.FindStringSubmatch(clean); len(m) == 2 {
		xorKey = normalizeXORKey(m[1])
	}

	urlSeen := map[string]bool{}
	var urls []string
	for _, u := range scriptURLRe.FindAllString(clean, 16) {
		u = strings.TrimRight(u, ".,;)'\"")
		if !urlSeen[u] {
			urlSeen[u] = true
			urls = append(urls, u)
		}
	}

	lang := "script"
	switch {
	case hasBxor || hasDLFile || hasDLStr || strings.Contains(low, "add-type") || strings.Contains(low, "new-object") || strings.Contains(low, "[system."):
		lang = "powershell"
	case strings.Contains(low, "import ") || strings.Contains(low, "ctypes") || strings.Contains(low, "os.exec") || strings.Contains(low, "urllib") || strings.Contains(low, "python"):
		lang = "python"
	case strings.Contains(low, "#!/usr/bin/perl") || strings.Contains(low, "use strict") || strings.Contains(low, "perl"):
		lang = "perl"
	case strings.Contains(low, "#!/bin/sh") || strings.Contains(low, "#!/bin/bash") || strings.Contains(low, "#!/usr/bin/env bash") || strings.Contains(low, "#!/usr/bin/env sh"):
		lang = "shell"
	case strings.Contains(clean, "$"):
		lang = "powershell"
	}

	sum := sha256.Sum256([]byte(clean))
	sort.Strings(inds)
	return CarvedScript{
		Language:   lang,
		Indicators: inds,
		XORKey:     xorKey,
		URLs:       urls,
		SHA256:     hex.EncodeToString(sum[:]),
		Preview:    clip(strings.ReplaceAll(strings.ReplaceAll(clean, "\r", ""), "\n", " "), 256),
		ByteLength: len(clean),
		Offset:     off,
	}, true
}

func normalizeXORKey(tok string) string {
	tok = strings.TrimSpace(tok)
	if strings.HasPrefix(strings.ToLower(tok), "0x") {
		if v, err := strconv.ParseUint(tok[2:], 16, 32); err == nil {
			if v <= 0xff {
				return fmt.Sprintf("0x%02x", v)
			}
			return fmt.Sprintf("0x%x", v)
		}
		return strings.ToLower(tok)
	}
	if v, err := strconv.ParseUint(tok, 10, 32); err == nil {
		if v <= 0xff {
			return fmt.Sprintf("0x%02x", v)
		}
		return fmt.Sprintf("0x%x", v)
	}
	return tok
}

// ---------------------------------------------------------------------------
// 4. Browser / Stealer Credential Artifact Carving
// ---------------------------------------------------------------------------

var credAnchors = [][]byte{
	[]byte("login.docker.com"),
	[]byte("Docker Hub:"),
	[]byte("Password:"),
}

var (
	credUserLineRe = regexp.MustCompile(`(?im)\b(?:Username|User|Login)\s*:\s*([^\r\n\x00]{1,128})`)
	credPassLineRe = regexp.MustCompile(`(?im)\b(?:Password|Pass)\s*:\s*([^\r\n\x00]{1,128})`)
	credURLLineRe  = regexp.MustCompile(`(?im)\b(?:URL|Host)\s*:\s*([^\r\n\x00]{4,200})`)
	credJSONUserRe = regexp.MustCompile(`(?i)"(?:username|user|email|login)"\s*:\s*"([^"\r\n]{1,128})"`)
	credJSONPassRe = regexp.MustCompile(`(?i)"(?:password|pass|passwd)"\s*:\s*"([^"\r\n]{1,128})"`)
	credFormUserRe = regexp.MustCompile(`(?i)(?:^|[&?])(?:username|user|email|login)=([^&\s\r\n]{1,128})`)
	credFormPassRe = regexp.MustCompile(`(?i)(?:^|[&?])(?:password|pass|passwd)=([^&\s\r\n]{1,128})`)
)

func (dc *deepCarveState) scanCarvedCredentials(b []byte, lo, hi int, base int64) {
	if dc.credCapped || hi <= lo || len(b) < 16 {
		return
	}
	type span struct{ start, end int }
	var carved []span

	for _, anchor := range credAnchors {
		if dc.credCapped {
			return
		}
		pos := lo
		for pos < hi && !dc.credCapped {
			idx := bytes.Index(b[pos:hi], anchor)
			if idx < 0 {
				break
			}
			at := pos + idx
			pos = at + len(anchor)

			covered := false
			for _, sp := range carved {
				if at >= sp.start && at < sp.end {
					covered = true
					break
				}
			}
			if covered {
				continue
			}

			cStart, cEnd := expandCredTextBlock(b, at)
			block := strings.TrimSpace(string(b[cStart:cEnd]))
			cred, ok := parseCarvedCredential(block, base+int64(cStart))
			if !ok {
				continue
			}
			carved = append(carved, span{start: cStart, end: cEnd})
			dc.recordCarvedCredential(cred)
		}
	}
}

func (dc *deepCarveState) recordCarvedCredential(cred CarvedCredential) {
	key := strings.ToLower(cred.Service) + "|" + strings.ToLower(cred.URL) + "|" + cred.Username + "|" + cred.Password
	if dc.credSeen[key] {
		return
	}
	if len(dc.credOrder) >= dc.maxPerKind {
		dc.credCapped = true
		return
	}
	dc.credSeen[key] = true
	dc.credOrder = append(dc.credOrder, cred)
}

func expandCredTextBlock(b []byte, at int) (int, int) {
	minStart := at - credWindowBack
	if minStart < 0 {
		minStart = 0
	}
	s := at
	for s > minStart && isScriptTextByte(b[s-1]) {
		s--
	}
	maxEnd := at + credWindowForward
	if maxEnd > len(b) {
		maxEnd = len(b)
	}
	e := at
	for e < maxEnd && isScriptTextByte(b[e]) {
		e++
	}
	return s, e
}

func parseCarvedCredential(block string, off int64) (CarvedCredential, bool) {
	if len(block) < 12 {
		return CarvedCredential{}, false
	}
	low := strings.ToLower(block)
	isDocker := strings.Contains(low, "login.docker.com") || strings.Contains(low, "docker hub:")

	var urlStr, user, pass string
	if m := credURLLineRe.FindStringSubmatch(block); len(m) == 2 {
		urlStr = strings.TrimSpace(m[1])
	} else if u := scriptURLRe.FindString(block); u != "" {
		urlStr = strings.TrimRight(u, ".,;)'\"")
	}

	if m := credUserLineRe.FindStringSubmatch(block); len(m) == 2 {
		user = strings.TrimSpace(m[1])
	} else if m := credJSONUserRe.FindStringSubmatch(block); len(m) == 2 {
		user = strings.TrimSpace(m[1])
	} else if m := credFormUserRe.FindStringSubmatch(block); len(m) == 2 {
		user = strings.TrimSpace(m[1])
	}

	if m := credPassLineRe.FindStringSubmatch(block); len(m) == 2 {
		pass = strings.TrimSpace(m[1])
	} else if m := credJSONPassRe.FindStringSubmatch(block); len(m) == 2 {
		pass = strings.TrimSpace(m[1])
	} else if m := credFormPassRe.FindStringSubmatch(block); len(m) == 2 {
		pass = strings.TrimSpace(m[1])
	}

	if !isPlausibleCredValue(user) {
		user = ""
	}
	if !isPlausibleCredValue(pass) {
		pass = ""
	}

	// High-confidence gate:
	// - Generic "Password:" blocks MUST have both Username and Password.
	// - Docker Hub / login.docker.com artifacts need at least Username or Password (or both).
	if isDocker {
		if user == "" && pass == "" {
			return CarvedCredential{}, false
		}
	} else {
		if user == "" || pass == "" {
			return CarvedCredential{}, false
		}
	}

	service := ""
	if isDocker {
		service = "Docker Hub"
		if urlStr == "" && strings.Contains(low, "login.docker.com") {
			urlStr = "https://login.docker.com"
		}
	} else if urlStr != "" {
		service = extractHostFromURL(urlStr)
	}

	return CarvedCredential{
		Service:  service,
		URL:      urlStr,
		Username: user,
		Password: pass,
		Context:  clip(strings.ReplaceAll(strings.ReplaceAll(block, "\r", ""), "\n", " | "), 240),
		Offset:   off,
	}, true
}

func isPlausibleCredValue(v string) bool {
	if len(v) < 2 || len(v) > 128 {
		return false
	}
	low := strings.ToLower(v)
	switch low {
	case "null", "none", "n/a", "true", "false", "undefined", "empty", "password", "username", "%s", "{0}":
		return false
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return false
	}
	if strings.Trim(v, "*") == "" {
		return false
	}
	return true
}

func extractHostFromURL(u string) string {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/:?#"); i >= 0 {
		s = s[:i]
	}
	return s
}
