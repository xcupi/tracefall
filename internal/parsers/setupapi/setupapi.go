// Package setupapi parses Windows SetupAPI device installation logs
// (C:\Windows\INF\setupapi.dev.log and plain rotations) to recover first-time
// USB and removable-storage installation timestamps, hardware VID/PID, and
// serial numbers.
//
// # Timestamp honesty
//
// Windows SetupAPI writes host local wall-clock timestamps
// ("YYYY/MM/DD HH:MM:SS.mmm") without a UTC offset. When ParseContext.TimeBasis
// is supplied from the collection's SYSTEM hive, timestamps are converted to
// UTC with the recorded fixed bias. Otherwise Event.Timestamp stays zero and
// the exact wall-clock reading is preserved in Extra["local_time_recorded"].
package setupapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName         = "setupapi@1"
	maxLineBytes       = 16 << 10
	maxEvents          = 20_000
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	setupTimeLayout    = "2006/01/02 15:04:05.000"
	setupTimeLayoutSec = "2006/01/02 15:04:05"
)

var (
	setupFileNameRe = regexp.MustCompile(`(?i)^setupapi\.dev(?:\.[0-9_.-]+)?\.log$`)
	sectionHeaderRe = regexp.MustCompile(`^>>>\s+\[(.+?)\]\s*$`)
	sectionStartRe  = regexp.MustCompile(`^>>>\s+Section start\s+([0-9]{4}/[0-9]{2}/[0-9]{2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?)`)
	sectionExitRe   = regexp.MustCompile(`^<<<\s+\[Exit status:\s*([^\]]+)\]`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsSetupAPI }

// Detect matches setupapi.dev.log and plain rotated variants.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	return setupFileNameRe.MatchString(base)
}

// DetectContent recognizes renamed setupapi.dev.log files by their distinctive
// "[Device Install Log]" header.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeSetupAPI(header)
}

// ConfirmContent confirms that a name-matched setupapi.dev.log file holds
// SetupAPI log markers.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeSetupAPI(header)
}

func looksLikeSetupAPI(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	return strings.Contains(text, "[Device Install Log]") ||
		(strings.Contains(text, ">>>  [") && strings.Contains(text, ">>>  Section start"))
}

// Parse reads a setupapi.dev.log without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses setupapi.dev.log using optional host TimeBasis.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

type activeSection struct {
	title       string
	startLine   int
	startRaw    string
	exitStatus  string
	deviceID    string
	driverDesc  string
	driverVer   string
	infName     string
	deviceClass string
	vendor      string
	product     string
	revision    string
	vid         string
	pid         string
	serial      string
	isRelevant  bool
}

// ParseStream streams setupapi.dev.log line-by-line, emitting one
// device_activity event per USB / removable-storage device installation section.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("setupapi: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	rd := bufio.NewReaderSize(f, 128<<10)
	sourceName := filepath.Base(absPath)
	var batch parsers.ParseResult
	batchBytes := 0
	emitted := 0

	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := sink(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		batchBytes = 0
		return nil
	}

	var cur *activeSection
	emitCur := func() error {
		if cur == nil {
			return nil
		}
		s := cur
		cur = nil
		cov.RecordsRead++
		if !s.isRelevant {
			cov.Unmapped++
			return nil
		}
		if emitted >= maxEvents {
			cov.LimitReached = true
			cov.Unmapped++
			return nil
		}
		ev, raw := buildSetupEvent(s, sourceName, pc.TimeBasis)
		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, raw)
		batchBytes += len(raw.Raw) + 256
		emitted++
		cov.Mapped++
		if len(batch.Events) >= batchEvents || batchBytes >= batchByteLimit {
			return flush()
		}
		return nil
	}

	lineNo := 0
	for {
		if lineNo%512 == 0 {
			if err := ctx.Err(); err != nil {
				cov.LimitReached = true
				return cov, err
			}
		}
		line, readErr := readBoundedLine(rd)
		if readErr == io.EOF && line == "" {
			break
		}
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			return cov, readErr
		}
		lineNo++
		trimmed := strings.TrimSpace(line)

		if m := sectionHeaderRe.FindStringSubmatch(trimmed); m != nil {
			if err := emitCur(); err != nil {
				return cov, err
			}
			cur = parseSectionHeader(m[1], lineNo)
		} else if cur != nil {
			if m := sectionStartRe.FindStringSubmatch(trimmed); m != nil {
				cur.startRaw = strings.TrimSpace(m[1])
			} else if m := sectionExitRe.FindStringSubmatch(trimmed); m != nil {
				cur.exitStatus = strings.TrimSpace(m[1])
				if err := emitCur(); err != nil {
					return cov, err
				}
			} else if cur.isRelevant {
				captureSectionDetail(cur, trimmed)
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	if err := emitCur(); err != nil {
		return cov, err
	}
	if err := flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

func parseSectionHeader(title string, lineNo int) *activeSection {
	s := &activeSection{
		title:     clip(title, 512),
		startLine: lineNo,
	}
	// Example titles:
	//   Device Install (Hardware initiated) - USB\VID_0781&PID_5581\4C53000123456789
	//   Device Install (DiInstallDevice) - USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C53000123456789&0
	//   Device Install (Hardware initiated) - SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_SanDisk...
	idx := strings.LastIndex(title, " - ")
	if idx < 0 {
		return s
	}
	devID := strings.TrimSpace(title[idx+3:])
	s.deviceID = clip(devID, 512)
	upper := strings.ToUpper(devID)

	switch {
	case strings.HasPrefix(upper, `USBSTOR\`):
		s.isRelevant = true
		parts := strings.Split(devID, `\`)
		if len(parts) >= 2 {
			s.deviceClass = parts[1]
			s.vendor, s.product, s.revision = parseUSBSTORFields(parts[1])
		}
		if len(parts) >= 3 {
			s.serial = stripInstanceSuffix(parts[2])
		}
	case strings.HasPrefix(upper, `USB\VID_`):
		s.isRelevant = true
		parts := strings.Split(devID, `\`)
		if len(parts) >= 2 {
			s.deviceClass = parts[1]
			s.vid, s.pid = parseVIDPID(parts[1])
		}
		if len(parts) >= 3 {
			s.serial = stripInstanceSuffix(parts[2])
		}
	case strings.Contains(upper, "USBSTOR#") || strings.Contains(upper, `SWD\WPDBUSENUM\`):
		s.isRelevant = true
		s.serial, s.vendor, s.product, s.revision = parseWPDUSBSTOR(devID)
	}
	return s
}

func captureSectionDetail(s *activeSection, line string) {
	lower := strings.ToLower(line)
	if s.driverDesc == "" && strings.Contains(lower, "driver description") {
		if _, after, ok := strings.Cut(line, "="); ok {
			s.driverDesc = clip(strings.TrimSpace(after), 256)
		}
	} else if s.driverVer == "" && strings.Contains(lower, "driver version") {
		if _, after, ok := strings.Cut(line, "="); ok {
			s.driverVer = clip(strings.TrimSpace(after), 128)
		}
	} else if s.infName == "" && strings.Contains(lower, "inf name") {
		if _, after, ok := strings.Cut(line, "="); ok {
			s.infName = clip(strings.TrimSpace(after), 256)
		}
	}
}

func buildSetupEvent(s *activeSection, sourceName string, basis *parsers.TimeBasis) (model.Event, model.RawEvidence) {
	var ts time.Time
	extra := map[string]string{
		"artifact_class":     "windows_setupapi",
		"device_source":      "setupapi_dev_log",
		"section_title":      s.title,
		"device_instance_id": s.deviceID,
		"line_number":        strconv.Itoa(s.startLine),
		"evidence_meaning":   "Windows SetupAPI logged a USB/removable-storage Plug-and-Play device installation section; correlates with SYSTEM\\Enum\\USBSTOR via usb_serial.",
	}

	if s.startRaw != "" {
		extra["local_time_recorded"] = s.startRaw
		localTS, ok := parseSetupTime(s.startRaw)
		if ok && basis != nil {
			ts = localTS.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
			zone := basis.KeyName
			if zone == "" {
				zone = "zone name not recorded"
			}
			extra["timestamp_known"] = "true"
			extra["timestamp_basis"] = fmt.Sprintf(
				"SetupAPI local wall-clock converted with host zone from SYSTEM hive (%s, %s); one fixed offset, DST transitions not applied",
				zone, utcOffsetText(basis.ActiveBiasMinutes))
			if basis.Source != "" {
				extra["timestamp_zone_source"] = basis.Source
			}
		} else if ok {
			extra["timestamp_known"] = "false"
			extra["timestamp_basis"] = "SetupAPI records host local wall-clock time without a time zone offset; preserved in local_time_recorded without fabricating UTC"
		}
	} else {
		extra["timestamp_known"] = "false"
	}

	setIf := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			extra[k] = v
		}
	}
	setIf("usb_serial", s.serial)
	setIf("usb_vid", s.vid)
	setIf("usb_pid", s.pid)
	setIf("usb_vendor", s.vendor)
	setIf("usb_product", s.product)
	setIf("usb_revision", s.revision)
	setIf("usb_device_class", s.deviceClass)
	setIf("driver_description", s.driverDesc)
	setIf("driver_version", s.driverVer)
	setIf("inf_name", s.infName)
	setIf("exit_status", s.exitStatus)

	ref := fmt.Sprintf("setupapi:%s:line:%d", sourceName, s.startLine)
	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventDeviceActivity,
		FilePath:        s.deviceID,
		ArtifactType:    model.ArtifactWindowsSetupAPI,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: ref,
		Extra:           extra,
	}

	rawBlob, _ := json.Marshal(map[string]any{
		"source_file":        sourceName,
		"line_number":        s.startLine,
		"section_title":      s.title,
		"section_start":      s.startRaw,
		"exit_status":        s.exitStatus,
		"device_instance_id": s.deviceID,
		"usb_serial":         s.serial,
		"usb_vid":            s.vid,
		"usb_pid":            s.pid,
		"usb_vendor":         s.vendor,
		"usb_product":        s.product,
		"driver_description": s.driverDesc,
	})
	return ev, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)}
}

func parseSetupTime(s string) (time.Time, bool) {
	if t, err := time.Parse(setupTimeLayout, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(setupTimeLayoutSec, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func parseUSBSTORFields(cls string) (vendor, product, rev string) {
	for _, seg := range strings.Split(cls, "&") {
		upper := strings.ToUpper(seg)
		switch {
		case strings.HasPrefix(upper, "VEN_"):
			vendor = strings.TrimSpace(seg[4:])
		case strings.HasPrefix(upper, "PROD_"):
			product = strings.TrimSpace(seg[5:])
		case strings.HasPrefix(upper, "REV_"):
			rev = strings.TrimSpace(seg[4:])
		}
	}
	return vendor, product, rev
}

func parseVIDPID(seg string) (vid, pid string) {
	for _, tok := range strings.Split(strings.ToUpper(seg), "&") {
		if strings.HasPrefix(tok, "VID_") {
			vid = strings.TrimPrefix(tok, "VID_")
		} else if strings.HasPrefix(tok, "PID_") {
			pid = strings.TrimPrefix(tok, "PID_")
		}
	}
	return vid, pid
}

func parseWPDUSBSTOR(devID string) (serial, vendor, product, rev string) {
	// Format: SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#4C53000123456789&0#{GUID}
	upper := strings.ToUpper(devID)
	idx := strings.Index(upper, "USBSTOR#")
	if idx < 0 {
		return "", "", "", ""
	}
	parts := strings.Split(devID[idx+len("USBSTOR#"):], "#")
	if len(parts) >= 1 {
		vendor, product, rev = parseUSBSTORFields(parts[0])
	}
	if len(parts) >= 2 {
		serial = stripInstanceSuffix(parts[1])
	}
	return serial, vendor, product, rev
}

func stripInstanceSuffix(inst string) string {
	if i := strings.LastIndex(inst, "&"); i > 0 {
		return inst[:i]
	}
	return inst
}

func utcOffsetText(biasMinutes int) string {
	off := -biasMinutes
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, off/60, off%60)
}

func readBoundedLine(rd *bufio.Reader) (string, error) {
	var b []byte
	for {
		chunk, isPrefix, err := rd.ReadLine()
		if len(b)+len(chunk) <= maxLineBytes {
			b = append(b, chunk...)
		}
		if err != nil {
			return string(b), err
		}
		if !isPrefix {
			return string(b), nil
		}
	}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
