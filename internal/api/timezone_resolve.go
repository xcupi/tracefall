package api

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/linuxconfig"
	"tracefall/internal/regf"
	"tracefall/internal/timezone"
)

// maxLinuxTZFileBytes caps reads of /etc/localtime and /etc/timezone during
// host timezone resolution. Standard RFC 8536 TZif files are a few KiB.
const maxLinuxTZFileBytes = 64 << 10

// resolveCollectionTimeZone reads the host time zone from the SYSTEM hive of
// this collection (or, when no Windows SYSTEM hive is present, from Linux
// /etc/localtime or /etc/timezone) and records it on the collection. It runs
// once per collection: a result, or the reason there is none, is kept, so
// later imports do not reopen the evidence.
//
// It only ever reads the collection's own evidence. A zone is never taken from
// another collection or from the server's clock, because the report would
// then state a zone the evidence does not hold.
func (s *Service) resolveCollectionTimeZone(caseID, collectionID string, collection model.Collection) (model.TimeZoneBasis, error) {
	if collection.TimeZone.Recorded || collection.TimeZone.Reason != "" {
		return collection.TimeZone, nil
	}
	tz := s.readCollectionTimeZone(caseID, collectionID, collection)
	if err := s.store.SetCollectionTimeZone(collectionID, tz); err != nil {
		return tz, fmt.Errorf("recording the host time zone: %w", err)
	}
	return tz, nil
}

func (s *Service) readCollectionTimeZone(caseID, collectionID string, collection model.Collection) model.TimeZoneBasis {
	candidates, err := s.systemHiveCandidates(caseID, collectionID)
	if err != nil {
		return model.TimeZoneBasis{Reason: fmt.Sprintf("the collection's SYSTEM hive could not be listed: %v", err)}
	}
	if len(candidates) == 0 {
		if linuxTZ := s.resolveLinuxCollectionTimeZone(caseID, collectionID, collection); linuxTZ.Recorded {
			return linuxTZ
		}
		return model.TimeZoneBasis{Reason: "no SYSTEM hive in this collection, so local-time registry readings are not converted to UTC"}
	}
	reason := "the SYSTEM hive could not be read"
	for _, sf := range candidates {
		path, ok := s.materializeForRead(caseID, collectionID, collection, sf)
		if !ok {
			continue
		}
		h, err := regf.OpenReplayed(path, regf.DefaultLimits())
		if err != nil {
			reason = fmt.Sprintf("%s could not be read as a registry hive", sf.Path)
			continue
		}
		b := timezone.FromSystemHive(h)
		h.Close()
		if b.Recorded {
			return model.TimeZoneBasis{
				Recorded:          true,
				KeyName:           b.KeyName,
				ActiveBiasMinutes: b.ActiveBiasMinutes,
				ValueUsed:         b.ValueUsed,
				ControlSet:        b.ControlSet,
				Source:            fmt.Sprintf("SYSTEM hive %s, %s\\TimeZoneInformation %s", sf.Path, b.ControlSet, b.ValueUsed),
			}
		}
		reason = b.Reason
	}
	return model.TimeZoneBasis{Reason: reason}
}

// resolveLinuxCollectionTimeZone resolves the host time zone of a Linux
// collection when no Windows SYSTEM hive was found. It checks /etc/localtime
// (RFC 8536 TZif binary) first and falls back to /etc/timezone (IANA zone
// name), converting the east-of-UTC offset into Tracefall's signed bias
// convention (UTC = local + ActiveBiasMinutes).
func (s *Service) resolveLinuxCollectionTimeZone(caseID, collectionID string, collection model.Collection) model.TimeZoneBasis {
	files, err := s.store.ListSourceFilesByCollection(collectionID)
	if err != nil {
		return model.TimeZoneBasis{}
	}

	var localtimeExact, localtimeOther, timezoneFiles []model.SourceFile
	for _, sf := range files {
		if sf.DeletedAt != nil || sf.CaseID != caseID {
			continue
		}
		norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(sf.Path, `\`, "/"), "/"))
		if norm == "" {
			continue
		}
		p := "/" + norm
		switch {
		case strings.HasSuffix(p, "/etc/localtime"):
			localtimeExact = append(localtimeExact, sf)
		case path.Base(p) == "localtime" && strings.Contains(p, "/etc/"):
			localtimeOther = append(localtimeOther, sf)
		case strings.HasSuffix(p, "/etc/timezone"):
			timezoneFiles = append(timezoneFiles, sf)
		}
	}

	for _, sf := range append(localtimeExact, localtimeOther...) {
		diskPath, ok := s.materializeForRead(caseID, collectionID, collection, sf)
		if !ok {
			continue
		}
		data, err := readBoundedFile(diskPath, maxLinuxTZFileBytes)
		if err != nil {
			continue
		}
		info, err := linuxconfig.ParseTZif(data)
		if err != nil {
			continue
		}
		keyName := info.POSIXTZ
		if keyName == "" {
			keyName = info.Abbreviation
		}
		if keyName == "" {
			keyName = "UTC" + info.UTCOffsetString
		}
		return model.TimeZoneBasis{
			Recorded:          true,
			KeyName:           keyName,
			ActiveBiasMinutes: -(info.UTCOffsetSeconds / 60),
			ValueUsed:         "TZif",
			Source:            "linux_localtime_tzif",
		}
	}

	for _, sf := range timezoneFiles {
		diskPath, ok := s.materializeForRead(caseID, collectionID, collection, sf)
		if !ok {
			continue
		}
		data, err := readBoundedFile(diskPath, maxLinuxTZFileBytes)
		if err != nil {
			continue
		}
		name, ok := parseLinuxEtcTimezoneName(data)
		if !ok {
			continue
		}
		loc, ok := loadLinuxIANALocation(name)
		if !ok {
			continue
		}
		offsetSeconds := standardLocationOffsetSeconds(loc)
		return model.TimeZoneBasis{
			Recorded:          true,
			KeyName:           name,
			ActiveBiasMinutes: -(offsetSeconds / 60),
			ValueUsed:         "IANA",
			Source:            "linux_etc_timezone",
		}
	}

	return model.TimeZoneBasis{}
}

func readBoundedFile(filePath string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() || info.Size() == 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d outside (0, %d]", info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("read size %d outside (0, %d]", len(data), maxBytes)
	}
	return data, nil
}

func parseLinuxEtcTimezoneName(data []byte) (string, bool) {
	if len(data) == 0 || bytes.IndexByte(data, 0) >= 0 {
		return "", false
	}
	text := string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Never treat "Local" as an IANA zone; that would resolve the server's clock.
		if len(line) > 64 || strings.ContainsAny(line, " \t\r\n:") || strings.EqualFold(line, "local") {
			return "", false
		}
		return line, true
	}
	return "", false
}

func loadLinuxIANALocation(name string) (*time.Location, bool) {
	if name == "" || strings.EqualFold(name, "local") {
		return nil, false
	}
	if loc, err := time.LoadLocation(name); err == nil && loc != nil {
		return loc, true
	}
	switch strings.ToUpper(name) {
	case "UTC", "ETC/UTC", "GMT", "ETC/GMT", "UCT", "UNIVERSAL", "ZULU":
		return time.UTC, true
	default:
		return nil, false
	}
}

// standardLocationOffsetSeconds returns the location's non-DST UTC offset in
// seconds east of UTC using deterministic reference dates (never time.Now).
func standardLocationOffsetSeconds(loc *time.Location) int {
	ref := time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC).In(loc)
	if ref.IsDST() {
		alt := time.Date(2026, time.July, 15, 0, 0, 0, 0, time.UTC).In(loc)
		if !alt.IsDST() {
			ref = alt
		}
	}
	_, offsetSeconds := ref.Zone()
	return offsetSeconds
}

// collectionTimeZoneForParse is the basis the parsers of a collection see:
// nil when none is recorded, so parsers keep local readings as they are.
func collectionTimeZoneForParse(tz model.TimeZoneBasis) *parsers.TimeBasis {
	if !tz.Recorded {
		return nil
	}
	return &parsers.TimeBasis{ActiveBiasMinutes: tz.ActiveBiasMinutes, KeyName: tz.KeyName, Source: tz.Source}
}

// logTimeZoneFailure keeps a store failure visible without stopping the
// import: the import still runs, without a zone, and the report says so.
func logTimeZoneFailure(caseID, collectionID string, err error) {
	if err != nil {
		slog.Warn("import: host time zone not recorded", "case", caseID, "collection", collectionID, "error", err)
	}
}
