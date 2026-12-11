// Package emailmsg parses RFC 5322 / MIME email messages (.eml and confirmed
// mail text captures), extracting routing/authentication headers, body URLs,
// and decoded MIME attachments with integrated static script/HTML smuggling
// triage via internal/parsers/scripttriage.
package emailmsg

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/scripttriage"
)

const (
	parserName        = "emailmsg@1"
	maxSniffBytes     = 4096
	maxFileBytes      = 32 << 20 // 32 MiB bounded read cap
	maxPartBytes      = 16 << 20 // 16 MiB per decoded MIME part
	maxMultipartDepth = 5
	maxAttachments    = 32
	maxBodyURLs       = 64
	maxRawBytes       = 16 << 10
	maxFieldLen       = 1024
)

var (
	// ErrInvalidEmail indicates the file could not be parsed as an RFC 5322 message.
	ErrInvalidEmail = errors.New("emailmsg: invalid RFC 5322 email message")
	// ErrTooLarge indicates the file exceeds the 32 MiB bounded read ceiling.
	ErrTooLarge = errors.New("emailmsg: file exceeds maximum allowed size")
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for RFC 5322 / MIME email messages.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new emailmsg@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactEmailMessage }

// Detect matches .eml files, mail.txt, and *email*.txt files. All matches are
// strictly verified against RFC 5322 header syntax by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	if strings.HasSuffix(base, ".eml") {
		return true
	}
	if base == "mail.txt" {
		return true
	}
	if strings.HasSuffix(base, ".txt") && strings.Contains(base, "email") {
		return true
	}
	return false
}

var standardMailHeaders = map[string]bool{
	"from":                       true,
	"to":                         true,
	"cc":                         true,
	"bcc":                        true,
	"delivered-to":               true,
	"return-path":                true,
	"subject":                    true,
	"date":                       true,
	"mime-version":               true,
	"received":                   true,
	"received-spf":               true,
	"message-id":                 true,
	"reply-to":                   true,
	"content-type":               true,
	"authentication-results":     true,
	"arc-seal":                   true,
	"arc-message-signature":      true,
	"arc-authentication-results": true,
	"dkim-signature":             true,
	"sender":                     true,
	"x-received":                 true,
	"x-originating-ip":           true,
}

var strongMailTransportHeaders = map[string]bool{
	"from":                       true,
	"delivered-to":               true,
	"return-path":                true,
	"received":                   true,
	"received-spf":               true,
	"authentication-results":     true,
	"arc-seal":                   true,
	"arc-message-signature":      true,
	"arc-authentication-results": true,
	"dkim-signature":             true,
	"message-id":                 true,
	"x-received":                 true,
}

// ConfirmContent enforces an RFC 5322 header check over the leading sniff
// window (parsers.SniffLength = 512 bytes during discovery, up to 4096 bytes
// during parse). When the entire header block fits within the sample, it
// requires at least 3 standard mail headers including From:, one of
// To:/Delivered-To:/Return-Path:, and one of Subject:/Date:/MIME-Version:/Received:.
// When the sample is truncated mid-header (common on modern received .eml
// messages whose Delivered-To/SPF/ARC/DKIM headers push From: past byte 512),
// it accepts once every seen line is a valid RFC 5322 header/continuation and
// at least 2 standard mail headers (including a mail-transport/auth header)
// are confirmed.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	sample := header
	if len(sample) > maxSniffBytes {
		sample = sample[:maxSniffBytes]
	}
	if bytes.IndexByte(sample, 0x00) >= 0 {
		return false
	}

	text := strings.TrimPrefix(string(sample), "\xef\xbb\xbf")
	lines := strings.Split(text, "\n")

	stdSeen := map[string]bool{}
	seenAnyHeader := false
	sawBlankLine := false
	hasStrongTransport := false

	for i, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			if seenAnyHeader {
				sawBlankLine = true
				break // End of RFC 5322 header block.
			}
			return false
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !seenAnyHeader {
				return false
			}
			continue // Folded continuation line.
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			// Permit a single truncated trailing line when the sniff window
			// cut mid-header.
			if i == len(lines)-1 && seenAnyHeader && len(sample) >= parsers.SniffLength {
				break
			}
			return false
		}
		fieldName := line[:colon]
		if !isValidRFC5322FieldName(fieldName) {
			// A truncated final line can contain base64/folded value tokens
			// without a leading space only if a previous header wrapped or the
			// field name itself was cut mid-token.
			if i == len(lines)-1 && seenAnyHeader && len(sample) >= parsers.SniffLength {
				break
			}
			return false
		}
		seenAnyHeader = true
		lower := strings.ToLower(fieldName)
		if standardMailHeaders[lower] {
			stdSeen[lower] = true
		}
		if strongMailTransportHeaders[lower] {
			hasStrongTransport = true
		}
	}

	hasFrom := stdSeen["from"]
	hasRecipientOrRoute := stdSeen["to"] || stdSeen["delivered-to"] || stdSeen["return-path"]
	hasMeta := stdSeen["subject"] || stdSeen["date"] || stdSeen["mime-version"] || stdSeen["received"]
	if hasFrom && hasRecipientOrRoute && hasMeta && len(stdSeen) >= 3 {
		return true
	}

	// Discovery passes parsers.SniffLength (512 bytes). Real received emails
	// from cloud mail providers often lead with Delivered-To, Received-SPF,
	// Authentication-Results, ARC-*, and DKIM-Signature before From: appears.
	if !sawBlankLine && len(sample) >= parsers.SniffLength && hasStrongTransport && len(stdSeen) >= 2 {
		return true
	}
	return false
}

func isValidRFC5322FieldName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	// Require leading ASCII letter so timestamps/log prefixes are rejected.
	c0 := name[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads an RFC 5322 email message bounded to 32 MiB and emits
// one EventEmailMessage plus one EventEmailAttachment per decoded attachment
// (and per inline HTML body that triggers HTML smuggling triage).
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidEmail)
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes exceeds %d byte cap", ErrTooLarge, st.Size(), maxFileBytes)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	return parseReader(logicalPath, ctx.EvidencePath, f)
}

type decodedAttachment struct {
	Filename    string
	ContentType string
	Disposition string
	Data        []byte
	InlineBody  bool
	Triage      *scripttriage.TriageResult
}

func parseReader(logicalPath, evidencePath string, r io.Reader) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}

	raw, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
	if err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, err
	}
	if int64(len(raw)) > maxFileBytes {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, maxFileBytes)
	}

	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	if !(Parser{}).ConfirmContent(raw) {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, ErrInvalidEmail
	}

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, fmt.Errorf("%w: %v", ErrInvalidEmail, err)
	}

	cov.RecordsRead++

	hdr := msg.Header
	mailFrom := decodeHeaderValue(hdr.Get("From"))
	mailTo := decodeHeaderValues(hdr["To"])
	mailReplyTo := decodeHeaderValue(hdr.Get("Reply-To"))
	mailReturnPath := strings.TrimSpace(hdr.Get("Return-Path"))
	mailSubject := decodeHeaderValue(hdr.Get("Subject"))
	mailMessageID := strings.TrimSpace(hdr.Get("Message-ID"))
	receivedList := hdr["Received"]
	authResults := strings.TrimSpace(strings.Join(hdr["Authentication-Results"], " ; "))

	ts := parseMailDate(hdr.Get("Date"))
	senderIP := extractFirstExternalIPFromReceived(receivedList, hdr)
	replyToMismatch := isReplyToMismatch(mailFrom, mailReplyTo)

	bodyURLSet := map[string]bool{}
	var attachments []decodedAttachment
	var inlineSmuggling []decodedAttachment

	state := &walkState{
		bodyURLSet:      bodyURLSet,
		attachments:     &attachments,
		inlineSmuggling: &inlineSmuggling,
		cov:             cov,
	}

	rootCT := hdr.Get("Content-Type")
	rootCD := hdr.Get("Content-Disposition")
	rootCTE := hdr.Get("Content-Transfer-Encoding")
	walkMIMEPart(rootCT, rootCD, rootCTE, msg.Body, 0, state)

	user := normalize.UserFromEvidencePath(evidencePath)

	attNames := make([]string, 0, len(attachments))
	for _, a := range attachments {
		if a.Filename != "" {
			attNames = append(attNames, a.Filename)
		}
	}
	bodyURLs := sortedKeys(bodyURLSet)
	if len(bodyURLs) > maxBodyURLs {
		bodyURLs = bodyURLs[:maxBodyURLs]
	}

	msgExtra := map[string]string{
		"mail_received_hops": strconv.Itoa(len(receivedList)),
		"reply_to_mismatch":  strconv.FormatBool(replyToMismatch),
		"attachment_count":   strconv.Itoa(len(attachments)),
	}
	setExtra(msgExtra, "mail_from", clip(mailFrom, maxFieldLen))
	setExtra(msgExtra, "mail_to", clip(mailTo, maxFieldLen))
	setExtra(msgExtra, "mail_reply_to", clip(mailReplyTo, maxFieldLen))
	setExtra(msgExtra, "mail_return_path", clip(mailReturnPath, maxFieldLen))
	setExtra(msgExtra, "mail_subject", clip(mailSubject, maxFieldLen))
	setExtra(msgExtra, "mail_message_id", clip(mailMessageID, maxFieldLen))
	setExtra(msgExtra, "sender_ip", senderIP)
	setExtra(msgExtra, "auth_results", clip(authResults, maxFieldLen))
	if len(attNames) > 0 {
		msgExtra["attachment_names"] = clip(strings.Join(attNames, ","), maxFieldLen)
	}
	if len(bodyURLs) > 0 {
		msgExtra["body_urls"] = clip(strings.Join(bodyURLs, ","), maxFieldLen)
	}
	if len(inlineSmuggling) > 0 {
		msgExtra["inline_html_smuggling"] = "true"
	}

	var res parsers.ParseResult
	res.Coverage = cov

	msgRef := "email:message"
	msgEv := model.Event{
		Timestamp:       ts,
		User:            user,
		EventType:       model.EventEmailMessage,
		FilePath:        logicalPath,
		NetworkSource:   senderIP,
		ArtifactType:    model.ArtifactEmailMessage,
		SourceReference: msgRef,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           msgExtra,
	}

	rawHeaderBlock := extractRawHeaderBlock(raw)
	res.Events = append(res.Events, msgEv)
	res.Raw = append(res.Raw, model.RawEvidence{
		SourceReference: msgRef,
		Raw:             clip(rawHeaderBlock, maxRawBytes),
	})
	cov.Mapped++
	if ts.IsZero() {
		cov.Undated++
	}

	// Emit EventEmailAttachment for each attachment and any inline HTML smuggling body.
	allAttachments := make([]decodedAttachment, 0, len(attachments)+len(inlineSmuggling))
	allAttachments = append(allAttachments, attachments...)
	allAttachments = append(allAttachments, inlineSmuggling...)

	for idx, att := range allAttachments {
		cov.RecordsRead++
		sum := sha256.Sum256(att.Data)
		shaHex := hex.EncodeToString(sum[:])

		dblExt := hasDoubleExtension(att.Filename)
		dangExt := isDangerousExtension(att.Filename)

		attExtra := map[string]string{
			"filename":         clip(att.Filename, maxFieldLen),
			"content_type":     clip(att.ContentType, 256),
			"sha256":           shaHex,
			"byte_size":        strconv.Itoa(len(att.Data)),
			"double_extension": strconv.FormatBool(dblExt),
			"is_dangerous_ext": strconv.FormatBool(dangExt),
		}
		if att.Disposition != "" {
			attExtra["content_disposition"] = att.Disposition
		}
		setExtra(attExtra, "mail_from", clip(mailFrom, maxFieldLen))
		setExtra(attExtra, "mail_subject", clip(mailSubject, maxFieldLen))
		setExtra(attExtra, "mail_message_id", clip(mailMessageID, maxFieldLen))

		// Run static script/HTML triage on text, HTML, or script attachments.
		triage := att.Triage
		if triage == nil && shouldRunScriptTriage(att.Filename, att.ContentType, att.Data) {
			triage = scripttriage.AnalyzeContent(att.Filename, att.Data)
		}
		if triage != nil && triage.Suspicious {
			setExtra(attExtra, "script_kind", triage.ScriptKind)
			if len(triage.Indicators) > 0 {
				attExtra["script_indicators"] = clip(strings.Join(triage.Indicators, ","), maxFieldLen)
			}
			setExtra(attExtra, "severity_hint", triage.SeverityHint)
			if len(triage.DeobfuscationStages) > 0 {
				attExtra["deobfuscation_stages"] = clip(strings.Join(triage.DeobfuscationStages, ","), maxFieldLen)
			}
			if len(triage.URLs) > 0 {
				attExtra["extracted_urls"] = clip(strings.Join(triage.URLs, ","), maxFieldLen)
			}
			if len(triage.IPs) > 0 {
				attExtra["extracted_ips"] = clip(strings.Join(triage.IPs, ","), maxFieldLen)
			}
			setExtra(attExtra, "decoded_preview", triage.DecodedPreview)
		}

		ref := fmt.Sprintf("email:attachment:%d:%s", idx+1, att.Filename)
		if att.InlineBody {
			ref = fmt.Sprintf("email:inline_html:%d", idx+1)
		}

		attEv := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventEmailAttachment,
			FilePath:        logicalPath + "#" + att.Filename,
			NetworkSource:   senderIP,
			ArtifactType:    model.ArtifactEmailMessage,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      1.0,
			Extra:           attExtra,
		}

		rawJSON, _ := json.Marshal(attExtra)
		res.Events = append(res.Events, attEv)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		})
		cov.Mapped++
		if ts.IsZero() {
			cov.Undated++
		}
	}

	return res, nil
}

// ---------------- Recursive MIME Traversal ----------------

type walkState struct {
	bodyURLSet      map[string]bool
	attachments     *[]decodedAttachment
	inlineSmuggling *[]decodedAttachment
	cov             *model.ParseCoverage
}

func walkMIMEPart(ctHeader, cdHeader, cteHeader string, body io.Reader, depth int, st *walkState) {
	if depth > maxMultipartDepth {
		st.cov.LimitReached = true
		return
	}

	mediaType, ctParams := parseMediaTypeLenient(ctHeader, "text/plain")
	dispType, cdParams := parseDispositionLenient(cdHeader)

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := ctParams["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			walkMIMEPart(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Disposition"),
				part.Header.Get("Content-Transfer-Encoding"),
				part,
				depth+1,
				st,
			)
			_ = part.Close()
		}
		return
	}

	// Read and transfer-decode leaf part bounded to maxPartBytes.
	rawPart, err := io.ReadAll(io.LimitReader(body, maxPartBytes+1))
	if err != nil && len(rawPart) == 0 {
		return
	}
	if int64(len(rawPart)) > maxPartBytes {
		rawPart = rawPart[:maxPartBytes]
		st.cov.LimitReached = true
	}

	decoded := decodeTransferEncoding(cteHeader, rawPart)

	filename := extractPartFilename(cdParams, ctParams)
	isAttachment := dispType == "attachment" || filename != "" || (!strings.HasPrefix(mediaType, "text/") && len(decoded) > 0)

	if isAttachment {
		if len(*st.attachments) >= maxAttachments {
			st.cov.LimitReached = true
			return
		}
		if filename == "" {
			filename = fmt.Sprintf("attachment_%d%s", len(*st.attachments)+1, extForMediaType(mediaType))
		}
		disp := dispType
		if disp == "" {
			disp = "attachment"
		}
		*st.attachments = append(*st.attachments, decodedAttachment{
			Filename:    filename,
			ContentType: mediaType,
			Disposition: disp,
			Data:        decoded,
		})
		// Also extract URLs from inline HTML attachments with filenames if text/html.
		if mediaType == "text/html" {
			extractBodyURLs(string(decoded), true, st.bodyURLSet)
		}
		return
	}

	// Inline text/plain or text/html body.
	if mediaType == "text/plain" || mediaType == "text/html" {
		isHTML := mediaType == "text/html"
		extractBodyURLs(string(decoded), isHTML, st.bodyURLSet)

		// If an inline HTML body itself triggers HTML smuggling, emit an
		// attachment/triage event too.
		if isHTML && len(decoded) > 0 && len(*st.inlineSmuggling) < maxAttachments {
			triage := scripttriage.AnalyzeContent("inline_body.html", decoded)
			if triage != nil && triage.Suspicious {
				*st.inlineSmuggling = append(*st.inlineSmuggling, decodedAttachment{
					Filename:    "inline_body.html",
					ContentType: "text/html",
					Disposition: "inline_body",
					Data:        decoded,
					InlineBody:  true,
					Triage:      triage,
				})
			}
		}
	}
}

func decodeTransferEncoding(cte string, data []byte) []byte {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, data)
		if len(cleaned) == 0 {
			return nil
		}
		switch len(cleaned) % 4 {
		case 2:
			cleaned = append(cleaned, '=', '=')
		case 3:
			cleaned = append(cleaned, '=')
		}
		out := make([]byte, base64.StdEncoding.DecodedLen(len(cleaned)))
		n, err := base64.StdEncoding.Decode(out, cleaned)
		if err == nil {
			return out[:n]
		}
		// Fallback to streaming decoder for slightly noisy base64 lines.
		dec, err2 := io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(cleaned)), maxPartBytes))
		if err2 == nil && len(dec) > 0 {
			return dec
		}
		return data
	case "quoted-printable":
		dec, err := io.ReadAll(io.LimitReader(quotedprintable.NewReader(bytes.NewReader(data)), maxPartBytes))
		if err == nil {
			return dec
		}
		return data
	default:
		return data
	}
}

// ---------------- Header, Address, Date, IP & Extension Helpers ----------------

var wordDecoder = mime.WordDecoder{
	CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
		return input, nil
	},
}

func decodeHeaderValue(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if decoded, err := wordDecoder.DecodeHeader(val); err == nil {
		return strings.TrimSpace(decoded)
	}
	return val
}

func decodeHeaderValues(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if d := decodeHeaderValue(v); d != "" {
			out = append(out, d)
		}
	}
	return strings.Join(out, ", ")
}

var fallbackDateLayouts = []string{
	time.RFC1123Z,
	time.RFC1123,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"2 Jan 2006 15:04:05 -0700",
	"2 Jan 2006 15:04:05 MST",
	time.RFC3339,
	"2006-01-02 15:04:05 -0700",
}

func parseMailDate(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := mail.ParseDate(s); err == nil {
		return t.UTC()
	}
	// Strip trailing parenthetical comment like "(UTC)".
	if idx := strings.IndexByte(s, '('); idx > 0 {
		trimmed := strings.TrimSpace(s[:idx])
		if t, err := mail.ParseDate(trimmed); err == nil {
			return t.UTC()
		}
		s = trimmed
	}
	for _, layout := range fallbackDateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

var reIPv4Candidate = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])(\d{1,3}(?:\.\d{1,3}){3})(?:[^0-9.]|$)`)

func extractFirstExternalIPFromReceived(received []string, hdr mail.Header) string {
	for _, h := range received {
		for _, m := range reIPv4Candidate.FindAllStringSubmatch(h, 16) {
			if scripttriage.IsExternalIPv4(m[1]) {
				return m[1]
			}
		}
	}
	for _, key := range []string{"X-Originating-IP", "X-Sender-IP", "X-Source-IP"} {
		for _, h := range hdr[key] {
			for _, m := range reIPv4Candidate.FindAllStringSubmatch(h, 4) {
				if scripttriage.IsExternalIPv4(m[1]) {
					return m[1]
				}
			}
		}
	}
	return ""
}

func isReplyToMismatch(fromRaw, replyToRaw string) bool {
	if strings.TrimSpace(replyToRaw) == "" || strings.TrimSpace(fromRaw) == "" {
		return false
	}
	fromAddr := extractEmailAddress(fromRaw)
	replyAddr := extractEmailAddress(replyToRaw)
	if fromAddr == "" || replyAddr == "" {
		return false
	}
	return !strings.EqualFold(fromAddr, replyAddr)
}

var reAngleEmail = regexp.MustCompile(`([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})`)

func extractEmailAddress(raw string) string {
	if addr, err := mail.ParseAddress(raw); err == nil && addr.Address != "" {
		return strings.ToLower(strings.TrimSpace(addr.Address))
	}
	if m := reAngleEmail.FindStringSubmatch(raw); len(m) > 1 {
		return strings.ToLower(m[1])
	}
	return ""
}

var reParamFilename = regexp.MustCompile(`(?i)\b(?:filename|name)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s;]+))`)

func parseMediaTypeLenient(ctHeader, defaultType string) (string, map[string]string) {
	if strings.TrimSpace(ctHeader) == "" {
		return defaultType, map[string]string{}
	}
	mt, params, err := mime.ParseMediaType(ctHeader)
	if err == nil {
		return strings.ToLower(mt), params
	}
	// Fallback: extract base media type before ';' and name/boundary params.
	parts := strings.SplitN(ctHeader, ";", 2)
	base := strings.ToLower(strings.TrimSpace(parts[0]))
	if base == "" {
		base = defaultType
	}
	params = map[string]string{}
	if m := reParamFilename.FindStringSubmatch(ctHeader); len(m) > 0 {
		for _, g := range m[1:] {
			if g != "" {
				params["name"] = g
				break
			}
		}
	}
	return base, params
}

func parseDispositionLenient(cdHeader string) (string, map[string]string) {
	if strings.TrimSpace(cdHeader) == "" {
		return "", map[string]string{}
	}
	disp, params, err := mime.ParseMediaType(cdHeader)
	if err == nil {
		return strings.ToLower(disp), params
	}
	parts := strings.SplitN(cdHeader, ";", 2)
	base := strings.ToLower(strings.TrimSpace(parts[0]))
	params = map[string]string{}
	if m := reParamFilename.FindStringSubmatch(cdHeader); len(m) > 0 {
		for _, g := range m[1:] {
			if g != "" {
				params["filename"] = g
				break
			}
		}
	}
	return base, params
}

func extractPartFilename(cdParams, ctParams map[string]string) string {
	for _, raw := range []string{cdParams["filename"], ctParams["name"]} {
		name := decodeHeaderValue(raw)
		name = strings.TrimSpace(name)
		if name != "" {
			// Sanitize path traversal components in untrusted MIME filenames.
			name = path.Base(strings.ReplaceAll(name, `\`, "/"))
			if name != "" && name != "." && name != ".." {
				return name
			}
		}
	}
	return ""
}

func extForMediaType(mediaType string) string {
	switch mediaType {
	case "text/html":
		return ".html"
	case "text/plain":
		return ".txt"
	case "application/pdf":
		return ".pdf"
	case "application/zip":
		return ".zip"
	case "application/javascript", "text/javascript":
		return ".js"
	default:
		return ".bin"
	}
}

var decoyFirstExts = map[string]bool{
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true,
	"ppt": true, "pptx": true, "txt": true, "rtf": true, "csv": true,
	"jpg": true, "jpeg": true, "png": true, "gif": true, "bmp": true,
	"tif": true, "tiff": true, "zip": true, "rar": true, "7z": true,
	"invoice": true, "receipt": true, "report": true, "statement": true,
	"order": true, "document": true, "scan": true,
}

var dangerousExts = map[string]bool{
	".hta": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".wsh": true, ".ps1": true, ".psm1": true, ".bat": true,
	".cmd": true, ".exe": true, ".dll": true, ".scr": true, ".com": true,
	".pif": true, ".msi": true, ".lnk": true, ".iso": true, ".img": true,
	".zip": true, ".docm": true, ".xlsm": true, ".pptm": true, ".msc": true,
	".one": true, ".html": true, ".htm": true, ".svg": true, ".cab": true,
	".vhd": true, ".vhdx": true, ".jar": true, ".chm": true, ".sh": true,
	".php": true,
}

func isDangerousExtension(filename string) bool {
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	return dangerousExts[ext]
}

func hasDoubleExtension(filename string) bool {
	base := strings.ToLower(path.Base(strings.TrimSpace(filename)))
	parts := strings.Split(base, ".")
	if len(parts) < 3 {
		return false
	}
	prevExt := parts[len(parts)-2]
	finalExt := "." + parts[len(parts)-1]
	return decoyFirstExts[prevExt] && dangerousExts[finalExt]
}

var triageTargetExts = map[string]bool{
	".html": true, ".htm": true, ".hta": true, ".js": true, ".jse": true,
	".vbs": true, ".vbe": true, ".wsf": true, ".ps1": true, ".psm1": true,
	".bat": true, ".cmd": true, ".sh": true, ".bash": true, ".php": true,
	".phtml": true, ".asp": true, ".aspx": true, ".jsp": true, ".txt": true,
	".svg": true, ".xml": true, ".qml": true,
}

func shouldRunScriptTriage(filename, contentType string, data []byte) bool {
	if len(data) == 0 {
		return false
	}
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	if triageTargetExts[ext] {
		return true
	}
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "html") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "script") ||
		strings.Contains(ct, "hta") {
		return true
	}
	return false
}

var reBodyURL = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>` + "`" + `\)\]\};]+`)

func extractBodyURLs(text string, isHTML bool, dst map[string]bool) {
	if isHTML {
		text = html.UnescapeString(text)
	}
	matches := reBodyURL.FindAllString(text, maxBodyURLs*2)
	for _, m := range matches {
		u := strings.TrimRight(m, `.,;:'")]}\`)
		if len(u) < 10 {
			continue
		}
		dst[u] = true
		if len(dst) >= maxBodyURLs {
			return
		}
	}
}

func extractRawHeaderBlock(raw []byte) string {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx > 0 {
		return string(raw[:idx])
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx > 0 {
		return string(raw[:idx])
	}
	return string(raw)
}

func setExtra(extra map[string]string, k, v string) {
	if v != "" {
		extra[k] = v
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	for maxLen > 0 && !utf8.RuneStart(s[maxLen]) {
		maxLen--
	}
	return s[:maxLen]
}
