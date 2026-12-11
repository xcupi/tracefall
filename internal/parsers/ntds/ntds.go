// Package ntds performs a strictly read-only Active Directory security posture
// audit of an offline NTDS.dit ESE database via internal/ese (zero external
// dependencies).
//
// # What this package reads — and what it NEVER touches
//
// It inspects ONLY directory posture metadata from the datatable:
//   - sAMAccountName (ATTm590045)
//   - objectSid (ATTr589970)
//   - userAccountControl (ATTj589832): ACCOUNTDISABLE, PASSWD_NOTREQD,
//     DONT_EXPIRE_PASSWORD, TRUSTED_FOR_DELEGATION, DONT_REQ_PREAUTH,
//     TRUSTED_TO_AUTH_FOR_DELEGATION, SERVER_TRUST_ACCOUNT
//   - adminCount (ATTj589974)
//   - servicePrincipalName (ATTm590595)
//   - sIDHistory (ATTr590433)
//   - msDS-KeyCredentialLink (Shadow Credentials)
//   - msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD)
//   - whenCreated (ATTl131074), whenChanged (ATTl131075),
//     lastLogonTimestamp (ATTq591520)
//
// Password hash columns (unicodePwd / ATTk589914, dBCSPwd / ATTk589879,
// ntPwdHistory / ATTk589918, supplementalCredentials / ATTk589949) are NEVER
// accessed, decoded, or stored.
package ntds

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/ese"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "ntds@1"
	maxFileBytes    = 8 << 30 // 8 GiB
	maxEmittedAccts = 50_000

	// Active Directory userAccountControl bitmask flags (MS-ADTS 2.2.16).
	uacAccountDisable        = 0x00000002
	uacPasswdNotReqd         = 0x00000020
	uacNormalAccount         = 0x00000200
	uacWorkstationTrust      = 0x00001000
	uacServerTrustAccount    = 0x00002000 // Domain Controller
	uacDontExpirePassword    = 0x00010000
	uacTrustedForDelegation  = 0x00080000 // Unconstrained Delegation
	uacDontReqPreauth        = 0x00400000 // AS-REP Roastable
	uacTrustedToAuthForDeleg = 0x01000000 // Constrained Delegation w/ Protocol Transition
)

// ErrNotNTDS indicates the ESE database does not carry the AD datatable.
var ErrNotNTDS = errors.New("ntds: ESE database is not an Active Directory NTDS.dit")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsNTDSDit }

// Detect matches ntds.dit case-insensitively.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return base == "ntds.dit"
}

// ConfirmContent verifies the ESE database magic signature at offset 4.
func (Parser) ConfirmContent(header []byte) bool {
	return len(header) >= 8 && bytes.Equal(header[4:8], []byte{0xef, 0xcd, 0xab, 0x89})
}

// Parse audits an NTDS.dit file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext scans the NTDS.dit datatable for Active Directory security
// principals and emits one ad_account_record per account with sAMAccountName.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("ntds: file exceeds %d bytes", maxFileBytes)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	hdr := make([]byte, 16)
	n, _ := io.ReadFull(f, hdr)
	if !(Parser{}).ConfirmContent(hdr[:n]) {
		return parsers.ParseResult{}, ErrNotNTDS
	}

	db, err := ese.Open(f, st.Size())
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("ntds: opening ESE database: %w", err)
	}

	dt := findTable(db, "datatable")
	if dt == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing datatable", ErrNotNTDS)
	}

	cols := resolveNTDSColumns(dt)
	if cols.samAccountName == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: datatable lacks sAMAccountName / ATTm590045 column", ErrNotNTDS)
	}

	sourceName := filepath.Base(absPath)
	var out parsers.ParseResult
	cov := &model.ParseCoverage{}

	// Map DNT -> group/principal display name for resolving link_table group memberships.
	dntNames := make(map[int64]string)
	eventDNT := make([]int64, 0, 256)

	_, scanErr := dt.Scan(func(row ese.Row) error {
		cov.RecordsRead++
		if row.Defunct {
			cov.Unmapped++
			return nil
		}
		dntVal := getInt(row, cols.dnt)
		sam := getText(row, cols.samAccountName)
		cn := getText(row, cols.cn)
		if dntVal > 0 {
			if sam != "" {
				dntNames[dntVal] = sam
			} else if cn != "" {
				dntNames[dntVal] = cn
			}
		}
		if sam == "" {
			cov.Unmapped++
			return nil
		}
		if len(out.Events) >= maxEmittedAccts {
			cov.LimitReached = true
			cov.Unmapped++
			return nil
		}

		dnt := ""
		if dntVal > 0 {
			dnt = strconv.FormatInt(dntVal, 10)
		}
		uac := uint32(getInt(row, cols.uac))
		adminCount := getInt(row, cols.adminCount)
		primaryGroupID := getInt(row, cols.primaryGroupID)
		description := getText(row, cols.description)

		objectSID := decodeSIDColumn(row, cols.objectSID, cols.objectSIDIsATT)
		spns := getMultiText(row, cols.spn, 16)
		sidHistory := decodeMultiSIDColumn(row, cols.sidHistory, cols.sidHistoryIsATT, 16)
		hasShadowCreds := hasNonEmptyVal(row, cols.keyCredLink)
		hasRBCD := hasNonEmptyVal(row, cols.rbcd)

		whenCreated := getADTime(row, cols.whenCreated)
		whenChanged := getADTime(row, cols.whenChanged)
		lastLogonTS := getFileTime(row, cols.lastLogonTS)

		disabled := uac&uacAccountDisable != 0
		isDC := uac&uacServerTrustAccount != 0
		isComputer := uac&uacWorkstationTrust != 0 || isDC || strings.HasSuffix(sam, "$")
		dontReqPreauth := uac&uacDontReqPreauth != 0
		trustedForDeleg := uac&uacTrustedForDelegation != 0
		trustedToAuth := uac&uacTrustedToAuthForDeleg != 0
		passwdNotReqd := uac&uacPasswdNotReqd != 0
		passwdNeverExp := uac&uacDontExpirePassword != 0

		uacNames := formatUACFlags(uac)
		ts := firstNonZeroTime(whenChanged, whenCreated, lastLogonTS)

		extra := map[string]string{
			"ntds_source_file":           sourceName,
			"sam_account_name":           sam,
			"uac_raw":                    fmt.Sprintf("0x%08X", uac),
			"uac_flags":                  strings.Join(uacNames, ", "),
			"account_disabled":           strconv.FormatBool(disabled),
			"is_computer":                strconv.FormatBool(isComputer),
			"is_dc":                      strconv.FormatBool(isDC),
			"dont_req_preauth":           strconv.FormatBool(dontReqPreauth),
			"trusted_for_delegation":     strconv.FormatBool(trustedForDeleg),
			"trusted_to_auth_delegation": strconv.FormatBool(trustedToAuth),
			"password_not_required":      strconv.FormatBool(passwdNotReqd),
			"password_never_expires":     strconv.FormatBool(passwdNeverExp),
			"has_sid_history":            strconv.FormatBool(len(sidHistory) > 0),
			"has_shadow_credentials":     strconv.FormatBool(hasShadowCreds),
			"has_rbcd":                   strconv.FormatBool(hasRBCD),
			"timestamp_known":            strconv.FormatBool(!ts.IsZero()),
			"evidence_meaning":           "Read-only Active Directory account posture record from offline NTDS.dit datatable; password hash columns are never read.",
		}
		if dnt != "" {
			extra["dnt"] = dnt
		}
		if cn != "" {
			extra["cn"] = cn
		}
		if objectSID != "" {
			extra["object_sid"] = objectSID
		}
		if adminCount > 0 {
			extra["admin_count"] = strconv.FormatInt(adminCount, 10)
		}
		if primaryGroupID > 0 {
			extra["primary_group_id"] = strconv.FormatInt(primaryGroupID, 10)
			if pgName := wellKnownPrimaryGroupName(primaryGroupID); pgName != "" {
				extra["primary_group_name"] = pgName
			}
		}
		if description != "" {
			extra["description"] = clip(description, 512)
		}
		if len(spns) > 0 {
			extra["spn_count"] = strconv.Itoa(len(spns))
			extra["spn_list"] = clip(strings.Join(spns, "; "), 1024)
		}
		if len(sidHistory) > 0 {
			extra["sid_history_count"] = strconv.Itoa(len(sidHistory))
			extra["sid_history"] = clip(strings.Join(sidHistory, "; "), 512)
		}
		if !whenCreated.IsZero() {
			extra["when_created"] = whenCreated.UTC().Format(time.RFC3339)
		}
		if !whenChanged.IsZero() {
			extra["when_changed"] = whenChanged.UTC().Format(time.RFC3339)
		}
		if !lastLogonTS.IsZero() {
			extra["last_logon_timestamp"] = lastLogonTS.UTC().Format(time.RFC3339)
		}

		ref := fmt.Sprintf("ntds:%s:%s", sourceName, sam)
		if dnt != "" {
			ref = fmt.Sprintf("ntds:%s:dnt:%s", sourceName, dnt)
		}

		ev := model.Event{
			Timestamp:       ts.UTC(),
			User:            sam,
			EventType:       model.EventADAccountRecord,
			FilePath:        sourceName,
			ArtifactType:    model.ArtifactWindowsNTDSDit,
			Parser:          parserName,
			Confidence:      0.95,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
		eventDNT = append(eventDNT, dntVal)
		cov.Mapped++
		return nil
	})
	if scanErr != nil {
		return parsers.ParseResult{}, fmt.Errorf("ntds: scanning datatable: %w", scanErr)
	}

	// Resolve Active Directory group memberships via link_table (member / link_base == 1).
	if lt := findTable(db, "link_table"); lt != nil && len(dntNames) > 0 {
		lcols := resolveLinkTableColumns(lt)
		if lcols.linkDNT != "" && lcols.backlinkDNT != "" {
			memberGroups := make(map[int64]map[string]struct{})
			_, _ = lt.Scan(func(row ese.Row) error {
				if row.Defunct {
					return nil
				}
				if lcols.linkDelTime != "" && getInt(row, lcols.linkDelTime) != 0 {
					return nil
				}
				if lcols.linkBase != "" && getInt(row, lcols.linkBase) != 1 {
					return nil
				}
				grpDNT := getInt(row, lcols.linkDNT)
				memDNT := getInt(row, lcols.backlinkDNT)
				if grpDNT <= 0 || memDNT <= 0 {
					return nil
				}
				grpName := dntNames[grpDNT]
				if grpName == "" {
					return nil
				}
				m := memberGroups[memDNT]
				if m == nil {
					m = make(map[string]struct{})
					memberGroups[memDNT] = m
				}
				m[grpName] = struct{}{}
				return nil
			})
			for i := range out.Events {
				dntVal := eventDNT[i]
				gset := make(map[string]struct{})
				if pg := out.Events[i].Extra["primary_group_name"]; pg != "" {
					gset[pg] = struct{}{}
				}
				for g := range memberGroups[dntVal] {
					gset[g] = struct{}{}
				}
				if len(gset) == 0 {
					continue
				}
				groups := make([]string, 0, len(gset))
				priv := false
				for g := range gset {
					groups = append(groups, g)
					if isPrivilegedADGroup(g) {
						priv = true
					}
				}
				sort.Strings(groups)
				out.Events[i].Extra["ad_groups"] = clip(strings.Join(groups, ", "), 1024)
				out.Events[i].Extra["ad_group_count"] = strconv.Itoa(len(groups))
				out.Events[i].Extra["is_privileged_group_member"] = strconv.FormatBool(priv)
				rawBlob, _ := json.Marshal(out.Events[i].Extra)
				out.Raw[i].Raw = string(rawBlob)
			}
		}
	}

	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("ntds: reached bounded ceiling of %d account records", maxEmittedAccts))
	}
	out.Coverage = cov
	return out, nil
}

type ntdsCols struct {
	dnt             string
	cn              string
	samAccountName  string
	objectSID       string
	objectSIDIsATT  bool
	uac             string
	adminCount      string
	spn             string
	sidHistory      string
	sidHistoryIsATT bool
	keyCredLink     string
	rbcd            string
	whenCreated     string
	whenChanged     string
	lastLogonTS     string
	primaryGroupID  string
	description     string
}

type linkCols struct {
	linkDNT     string
	backlinkDNT string
	linkBase    string
	linkDelTime string
}

func resolveLinkTableColumns(t *ese.Table) linkCols {
	find := func(names ...string) string {
		for _, want := range names {
			for _, col := range t.Columns {
				if strings.EqualFold(col.Name, want) {
					return col.Name
				}
			}
		}
		return ""
	}
	return linkCols{
		linkDNT:     find("link_DNT"),
		backlinkDNT: find("backlink_DNT"),
		linkBase:    find("link_base"),
		linkDelTime: find("link_deltime"),
	}
}

func wellKnownPrimaryGroupName(rid int64) string {
	switch rid {
	case 512:
		return "Domain Admins"
	case 513:
		return "Domain Users"
	case 514:
		return "Domain Guests"
	case 515:
		return "Domain Computers"
	case 516:
		return "Domain Controllers"
	case 518:
		return "Schema Admins"
	case 519:
		return "Enterprise Admins"
	case 521:
		return "Read-only Domain Controllers"
	default:
		return ""
	}
}

func isPrivilegedADGroup(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "administrators", "domain admins", "enterprise admins", "schema admins",
		"account operators", "backup operators", "server operators", "print operators",
		"group policy creator owners", "dnsadmins", "key admins", "enterprise key admins":
		return true
	default:
		return false
	}
}

func resolveNTDSColumns(t *ese.Table) ntdsCols {
	var c ntdsCols
	find := func(names ...string) string {
		for _, want := range names {
			for _, col := range t.Columns {
				if strings.EqualFold(col.Name, want) {
					return col.Name
				}
			}
		}
		return ""
	}
	c.dnt = find("DNT_col", "DNT")
	c.cn = find("ATTm3", "ATTm589825", "cn", "name")
	c.samAccountName = find("ATTm590045", "sAMAccountName")
	c.objectSID = find("ATTr589970", "objectSid")
	c.objectSIDIsATT = strings.HasPrefix(strings.ToUpper(c.objectSID), "ATT")
	c.uac = find("ATTj589832", "userAccountControl")
	c.adminCount = find("ATTj589974", "adminCount")
	c.spn = find("ATTm590595", "servicePrincipalName")
	c.sidHistory = find("ATTr590433", "sIDHistory")
	c.sidHistoryIsATT = strings.HasPrefix(strings.ToUpper(c.sidHistory), "ATT")
	c.keyCredLink = find("ATTb591994", "ATTk591994", "msDS-KeyCredentialLink")
	c.rbcd = find("ATTk591947", "msDS-AllowedToActOnBehalfOfOtherIdentity")
	c.whenCreated = find("ATTl131074", "whenCreated")
	c.whenChanged = find("ATTl131075", "whenChanged")
	c.lastLogonTS = find("ATTq591520", "lastLogonTimestamp")
	c.primaryGroupID = find("ATTj589922", "primaryGroupID")
	c.description = find("ATTm13", "description")
	return c
}

func findTable(db *ese.DB, name string) *ese.Table {
	for _, t := range db.Tables() {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

func getText(row ese.Row, col string) string {
	if col == "" {
		return ""
	}
	v, ok := row.Get(col)
	if !ok || v.Null {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(v.Text(), "\x00"))
}

func getMultiText(row ese.Row, col string, capN int) []string {
	if col == "" {
		return nil
	}
	v, ok := row.Get(col)
	if !ok || v.Null {
		return nil
	}
	var out []string
	if len(v.Multi) > 0 {
		for _, raw := range v.Multi {
			if len(out) >= capN {
				break
			}
			s := strings.TrimSpace(strings.TrimRight(ese.DecodeText(raw, v.Col), "\x00"))
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if s := strings.TrimSpace(strings.TrimRight(v.Text(), "\x00")); s != "" {
		out = append(out, s)
	}
	return out
}

func getInt(row ese.Row, col string) int64 {
	if col == "" {
		return 0
	}
	v, ok := row.Get(col)
	if !ok || v.Null {
		return 0
	}
	return v.Int()
}

func getIntStr(row ese.Row, col string) string {
	n := getInt(row, col)
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func hasNonEmptyVal(row ese.Row, col string) bool {
	if col == "" {
		return false
	}
	v, ok := row.Get(col)
	if !ok || v.Null {
		return false
	}
	return len(v.Raw) > 0 || len(v.Multi) > 0
}

// getADTime decodes NTDS.dit GeneralizedTime stored as int64 seconds since
// 1601-01-01 UTC (or standard 100ns FILETIME if value exceeds 1e15).
func getADTime(row ese.Row, col string) time.Time {
	n := getInt(row, col)
	if n <= 0 {
		return time.Time{}
	}
	if n > 1_000_000_000_000_000 {
		if t, ok := ese.FileTime(n); ok {
			return t
		}
		return time.Time{}
	}
	const epochDiffSec = 11644473600
	unixSec := n - epochDiffSec
	t := time.Unix(unixSec, 0).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}

func getFileTime(row ese.Row, col string) time.Time {
	n := getInt(row, col)
	if n <= 0 {
		return time.Time{}
	}
	if t, ok := ese.FileTime(n); ok {
		return t
	}
	return time.Time{}
}

func decodeSIDColumn(row ese.Row, col string, adBigEndianRID bool) string {
	if col == "" {
		return ""
	}
	v, ok := row.Get(col)
	if !ok || v.Null || len(v.Raw) < 8 {
		return ""
	}
	return decodeBinarySID(v.Raw, adBigEndianRID)
}

func decodeMultiSIDColumn(row ese.Row, col string, adBigEndianRID bool, capN int) []string {
	if col == "" {
		return nil
	}
	v, ok := row.Get(col)
	if !ok || v.Null {
		return nil
	}
	var out []string
	if len(v.Multi) > 0 {
		for _, raw := range v.Multi {
			if len(out) >= capN {
				break
			}
			if s := decodeBinarySID(raw, adBigEndianRID); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if s := decodeBinarySID(v.Raw, adBigEndianRID); s != "" {
		out = append(out, s)
	}
	return out
}

// decodeBinarySID decodes a Windows binary SID. In NTDS.dit ATTr589970 /
// ATTr590433 columns, Active Directory stores the final sub-authority (RID)
// in big-endian byte order for index sorting.
func decodeBinarySID(b []byte, adBigEndianRID bool) string {
	if len(b) < 8 {
		return ""
	}
	rev := b[0]
	subCount := int(b[1])
	if rev != 1 || subCount == 0 || subCount > 15 || len(b) < 8+subCount*4 {
		return ""
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = (auth << 8) | uint64(b[i])
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "S-%d-%d", rev, auth)
	for i := 0; i < subCount; i++ {
		off := 8 + i*4
		var sub uint32
		if adBigEndianRID && i == subCount-1 {
			sub = binary.BigEndian.Uint32(b[off : off+4])
		} else {
			sub = binary.LittleEndian.Uint32(b[off : off+4])
		}
		fmt.Fprintf(&sb, "-%d", sub)
	}
	return sb.String()
}

func formatUACFlags(uac uint32) []string {
	type flagDef struct {
		bit  uint32
		name string
	}
	defs := []flagDef{
		{uacAccountDisable, "ACCOUNTDISABLE"},
		{uacPasswdNotReqd, "PASSWD_NOTREQD"},
		{uacNormalAccount, "NORMAL_ACCOUNT"},
		{uacWorkstationTrust, "WORKSTATION_TRUST_ACCOUNT"},
		{uacServerTrustAccount, "SERVER_TRUST_ACCOUNT"},
		{uacDontExpirePassword, "DONT_EXPIRE_PASSWORD"},
		{uacTrustedForDelegation, "TRUSTED_FOR_DELEGATION"},
		{uacDontReqPreauth, "DONT_REQ_PREAUTH"},
		{uacTrustedToAuthForDeleg, "TRUSTED_TO_AUTH_FOR_DELEGATION"},
	}
	var out []string
	for _, d := range defs {
		if uac&d.bit != 0 {
			out = append(out, d.name)
		}
	}
	return out
}

func firstNonZeroTime(times ...time.Time) time.Time {
	for _, t := range times {
		if !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
