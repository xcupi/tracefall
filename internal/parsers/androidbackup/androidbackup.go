// Package androidbackup parses Android system, backup, package, ADB, and
// UsageStats forensic artifacts (SANS FOR585.1 & FOR585.2):
//   - Android ADB Backup (*.ab): binary header ("ANDROID BACKUP"), encryption
//     posture (none vs AES-256), and bounded zlib/tar inventory of apps/*
//   - packages.xml / packages.list / dumpsys_package*.txt: installed APKs,
//     installer provenance (Play Store vs sideloaded), install/update times,
//     and granted high-risk permissions (Accessibility, Device Admin, SMS, Audio)
//   - adb_keys: authorized USB/wireless ADB host RSA public keys (key body redacted)
//   - Android UsageStats XML (usagestats/*/*.xml): per-app activity timestamps
package androidbackup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "androidbackup@1"
	abMagic         = "ANDROID BACKUP\n"
	maxFileBytes    = 128 << 20
	maxTarExpand    = 64 << 20
	maxEventsPerRun = 5000
)

var (
	dumpsysPkgRe       = regexp.MustCompile(`^\s*Package\s+\[([A-Za-z0-9._-]+)\]`)
	dumpsysInstallerRe = regexp.MustCompile(`installerPackageName=(\S+)`)
	dumpsysInstallTSRe = regexp.MustCompile(`firstInstallTime=([0-9]{4}-[0-9]{2}-[0-9]{2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2})`)
	highRiskPerms      = map[string]bool{
		"android.permission.BIND_ACCESSIBILITY_SERVICE": true,
		"android.permission.BIND_DEVICE_ADMIN":          true,
		"android.permission.READ_SMS":                   true,
		"android.permission.RECEIVE_SMS":                true,
		"android.permission.SEND_SMS":                   true,
		"android.permission.RECORD_AUDIO":               true,
		"android.permission.CAMERA":                     true,
		"android.permission.ACCESS_FINE_LOCATION":       true,
		"android.permission.ACCESS_BACKGROUND_LOCATION": true,
		"android.permission.READ_CALL_LOG":              true,
		"android.permission.PROCESS_OUTGOING_CALLS":     true,
		"android.permission.SYSTEM_ALERT_WINDOW":        true,
		"android.permission.REQUEST_INSTALL_PACKAGES":   true,
	}
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactAndroidSystem }

func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)
	switch {
	case strings.HasSuffix(base, ".ab"):
		return true
	case base == "packages.xml" || base == "packages.list" || base == "adb_keys":
		return true
	case (strings.HasPrefix(base, "dumpsys_package") || base == "package_dump.txt") && strings.HasSuffix(base, ".txt"):
		return true
	case strings.HasSuffix(base, ".xml") && strings.Contains(norm, "usagestats/"):
		return true
	}
	return false
}

func (p *Parser) ConfirmContent(header []byte) bool {
	s := string(header)
	if strings.HasPrefix(s, abMagic) {
		return true
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "<packages>") || strings.Contains(low, "<usagestats") || strings.Contains(low, "package [") {
		return true
	}
	// packages.list: "com.example.app 10123 0 /data/user/0/com.example.app ..."
	// adb_keys: base64 RSA blob + " user@host"
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) >= 4 && strings.Contains(fields[0], ".") && strings.HasPrefix(fields[3], "/data/") {
			if _, err := strconv.Atoi(fields[1]); err == nil {
				return true
			}
		}
		if len(fields) == 2 && strings.HasPrefix(fields[0], "QAAAA") && strings.Contains(fields[1], "@") {
			return true
		}
	}
	return false
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("androidbackup: file %d bytes exceeds limit", st.Size())
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	norm := strings.ToLower(strings.ReplaceAll(evPath, "\\", "/"))
	base := path.Base(norm)

	switch {
	case strings.HasSuffix(base, ".ab"):
		return p.parseABFile(absPath, evPath)
	case base == "packages.xml":
		return p.parsePackagesXML(absPath, evPath)
	case base == "packages.list":
		return p.parsePackagesList(absPath, evPath)
	case base == "adb_keys":
		return p.parseADBKeys(absPath, evPath)
	case strings.Contains(norm, "usagestats/"):
		return p.parseUsageStatsXML(absPath, evPath)
	default:
		return p.parseDumpsysPackage(absPath, evPath)
	}
}

func (p *Parser) parseABFile(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	br := bufio.NewReader(f)
	line1, err := br.ReadString('\n')
	if err != nil || line1 != abMagic {
		return parsers.ParseResult{}, fmt.Errorf("androidbackup: invalid .ab magic")
	}
	verLine, _ := br.ReadString('\n')
	compLine, _ := br.ReadString('\n')
	encLine, _ := br.ReadString('\n')

	ver := strings.TrimSpace(verLine)
	comp := strings.TrimSpace(compLine)
	enc := strings.TrimSpace(encLine)
	encrypted := !strings.EqualFold(enc, "none")

	var res parsers.ParseResult
	summary := fmt.Sprintf("Android ADB backup version=%s compressed=%s encryption=%s", ver, comp, enc)
	res.Events = append(res.Events, model.Event{
		ArtifactType:    model.ArtifactAndroidSystem,
		EventType:       model.EventMobileSystemLifecycle,
		FilePath:        evPath,
		CommandLine:     summary,
		SourceReference: "ab:header",
		Parser:          parserName,
		Confidence:      0.95,
		Extra: map[string]string{
			"platform":       "android",
			"record_kind":    "adb_backup_header",
			"backup_version": ver,
			"compressed":     comp,
			"encryption":     enc,
			"encrypted":      fmt.Sprintf("%t", encrypted),
		},
	})
	res.Raw = append(res.Raw, model.RawEvidence{SourceReference: "ab:header", Raw: summary})

	if encrypted {
		return res, nil
	}

	var tarStream io.Reader = br
	if comp == "1" {
		zr, err := zlib.NewReader(br)
		if err != nil {
			return res, nil
		}
		defer zr.Close()
		tarStream = io.LimitReader(zr, maxTarExpand)
	} else {
		tarStream = io.LimitReader(br, maxTarExpand)
	}

	tr := tar.NewReader(tarStream)
	pkgCounts := map[string]int{}
	idx := 0
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		name := strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./")
		if strings.Contains(name, "..") {
			continue
		}
		parts := strings.Split(name, "/")
		pkg := ""
		if len(parts) >= 2 && parts[0] == "apps" {
			pkg = parts[1]
		}
		if pkg == "" {
			continue
		}
		pkgCounts[pkg]++
		if pkgCounts[pkg] > 1 || len(res.Events) >= maxEventsPerRun {
			continue
		}
		idx++
		ref := fmt.Sprintf("ab:app:%d:%s", idx, pkg)
		ts := hdr.ModTime.UTC()
		if ts.Year() < 2005 || ts.Year() > 2099 {
			ts = time.Time{}
		}
		line := fmt.Sprintf("ADB backup contains app package %s (first entry %s, %d bytes)", pkg, name, hdr.Size)
		res.Events = append(res.Events, model.Event{
			Timestamp:       ts,
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       model.EventMobilePackage,
			FilePath:        name,
			CommandLine:     line,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra: map[string]string{
				"platform":     "android",
				"record_kind":  "adb_backup_app",
				"package_name": pkg,
				"first_entry":  name,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: line})
	}
	return res, nil
}

func (p *Parser) parsePackagesXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))

	type pkgInfo struct {
		name      string
		codePath  string
		installer string
		installTS time.Time
		perms     []string
	}
	var cur *pkgInfo
	var res parsers.ParseResult
	idx := 0

	flush := func() {
		if cur == nil || cur.name == "" || len(res.Events) >= maxEventsPerRun {
			cur = nil
			return
		}
		idx++
		ref := fmt.Sprintf("packages_xml:%d:%s", idx, cur.name)
		permStr := strings.Join(cur.perms, ",")
		sideloaded := isSideloadedInstaller(cur.installer, cur.codePath)
		summary := fmt.Sprintf("Android package %s installer=%q codePath=%s high_risk_perms=[%s]", cur.name, cur.installer, cur.codePath, permStr)
		res.Events = append(res.Events, model.Event{
			Timestamp:       cur.installTS,
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       model.EventMobilePackage,
			FilePath:        cur.codePath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":          "android",
				"record_kind":       "installed_package",
				"package_name":      cur.name,
				"installer":         cur.installer,
				"sideloaded":        fmt.Sprintf("%t", sideloaded),
				"granted_high_risk": permStr,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		cur = nil
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "package":
				flush()
				pi := &pkgInfo{}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "name":
						pi.name = a.Value
					case "codePath":
						pi.codePath = a.Value
					case "installer":
						pi.installer = a.Value
					case "it", "ft":
						if pi.installTS.IsZero() {
							if ms, err := strconv.ParseInt(a.Value, 16, 64); err == nil && ms > 1e11 {
								pi.installTS = time.UnixMilli(ms).UTC()
							}
						}
					}
				}
				cur = pi
			case "item":
				if cur != nil {
					var permName, granted string
					for _, a := range t.Attr {
						if a.Name.Local == "name" {
							permName = a.Value
						} else if a.Name.Local == "granted" {
							granted = a.Value
						}
					}
					if (granted == "" || strings.EqualFold(granted, "true")) && highRiskPerms[permName] {
						cur.perms = append(cur.perms, permName)
					}
				}
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "package") {
				flush()
			}
		}
	}
	flush()
	return res, nil
}

func (p *Parser) parsePackagesList(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 4 {
			continue
		}
		pkg, uid, debugFlag, dataDir := fields[0], fields[1], fields[2], fields[3]
		ref := fmt.Sprintf("packages_list:line:%d", lineNo)
		summary := fmt.Sprintf("Android package %s uid=%s debuggable=%s dir=%s", pkg, uid, debugFlag, dataDir)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       model.EventMobilePackage,
			FilePath:        dataDir,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.9,
			Extra: map[string]string{
				"platform":     "android",
				"record_kind":  "packages_list",
				"package_name": pkg,
				"uid":          uid,
				"debuggable":   debugFlag,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
	}
	return res, sc.Err()
}

func (p *Parser) parseADBKeys(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		hostComment := "unknown"
		if len(fields) >= 2 {
			hostComment = fields[1]
		}
		ref := fmt.Sprintf("adb_keys:line:%d", lineNo)
		summary := fmt.Sprintf("Authorized Android ADB RSA host key: %s", hostComment)
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       model.EventMobileSystemLifecycle,
			User:            hostComment,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":    "android",
				"record_kind": "adb_authorized_key",
				"adb_host":    hostComment,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: fmt.Sprintf("adb_key [REDACTED] %s", hostComment)})
	}
	return res, sc.Err()
}

func (p *Parser) parseUsageStatsXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var res parsers.ParseResult
	var baseTS int64
	if b, err := strconv.ParseInt(strings.TrimSuffix(path.Base(evPath), path.Ext(evPath)), 10, 64); err == nil && b > 1e11 {
		baseTS = b
	}
	idx := 0
	for {
		tok, err := dec.Token()
		if err != nil || len(res.Events) >= maxEventsPerRun {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if strings.EqualFold(se.Name.Local, "package") {
			var pkg, lastActive, totalTime string
			for _, a := range se.Attr {
				switch a.Name.Local {
				case "package":
					pkg = a.Value
				case "lastTimeActive":
					lastActive = a.Value
				case "totalTimeActive":
					totalTime = a.Value
				}
			}
			if pkg == "" {
				continue
			}
			var ts time.Time
			if v, err := strconv.ParseInt(lastActive, 10, 64); err == nil {
				if v > 1e11 {
					ts = time.UnixMilli(v).UTC()
				} else if baseTS > 0 && v >= 0 {
					ts = time.UnixMilli(baseTS + v).UTC()
				}
			}
			idx++
			ref := fmt.Sprintf("usagestats:%d:%s", idx, pkg)
			summary := fmt.Sprintf("Android UsageStats package=%s total_active_ms=%s", pkg, totalTime)
			res.Events = append(res.Events, model.Event{
				Timestamp:       ts,
				ArtifactType:    model.ArtifactAndroidSystem,
				EventType:       model.EventMobileSystemLifecycle,
				FilePath:        evPath,
				CommandLine:     summary,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.9,
				Extra: map[string]string{
					"platform":        "android",
					"record_kind":     "usagestats_package",
					"package_name":    pkg,
					"total_active_ms": totalTime,
				},
			})
			res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		}
	}
	return res, nil
}

func (p *Parser) parseDumpsysPackage(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 512*1024)

	var curPkg, curInstaller string
	var curTS time.Time
	var curPerms []string
	idx := 0
	flush := func() {
		if curPkg == "" || len(res.Events) >= maxEventsPerRun {
			curPkg, curInstaller, curTS, curPerms = "", "", time.Time{}, nil
			return
		}
		idx++
		ref := fmt.Sprintf("dumpsys_pkg:%d:%s", idx, curPkg)
		permStr := strings.Join(curPerms, ",")
		sideloaded := isSideloadedInstaller(curInstaller, "")
		summary := fmt.Sprintf("dumpsys package %s installer=%q high_risk_perms=[%s]", curPkg, curInstaller, permStr)
		res.Events = append(res.Events, model.Event{
			Timestamp:       curTS,
			ArtifactType:    model.ArtifactAndroidSystem,
			EventType:       model.EventMobilePackage,
			FilePath:        evPath,
			CommandLine:     summary,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra: map[string]string{
				"platform":          "android",
				"record_kind":       "dumpsys_package",
				"package_name":      curPkg,
				"installer":         curInstaller,
				"sideloaded":        fmt.Sprintf("%t", sideloaded),
				"granted_high_risk": permStr,
			},
		})
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: summary})
		curPkg, curInstaller, curTS, curPerms = "", "", time.Time{}, nil
	}

	for sc.Scan() {
		line := sc.Text()
		if m := dumpsysPkgRe.FindStringSubmatch(line); len(m) == 2 {
			flush()
			curPkg = m[1]
			continue
		}
		if curPkg == "" {
			continue
		}
		if m := dumpsysInstallerRe.FindStringSubmatch(line); len(m) == 2 {
			curInstaller = m[1]
		}
		if m := dumpsysInstallTSRe.FindStringSubmatch(line); len(m) == 2 {
			if ts, err := time.Parse("2006-01-02 15:04:05", m[1]); err == nil {
				curTS = ts.UTC()
			}
		}
		if strings.Contains(line, "granted=true") {
			trim := strings.TrimSpace(line)
			perm := strings.SplitN(trim, ":", 2)[0]
			if highRiskPerms[perm] {
				curPerms = append(curPerms, perm)
			}
		}
	}
	flush()
	return res, sc.Err()
}

func isSideloadedInstaller(installer, codePath string) bool {
	if strings.HasPrefix(codePath, "/system/") || strings.HasPrefix(codePath, "/vendor/") || strings.HasPrefix(codePath, "/product/") {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(installer))
	switch low {
	case "com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia":
		return false
	case "", "null", "com.android.packageinstaller", "com.google.android.packageinstaller", "com.android.shell":
		return true
	}
	return false
}
