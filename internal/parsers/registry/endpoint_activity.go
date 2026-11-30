package registry

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/regf"
)

// Endpoint user-activity and device-tracking extractors for SYSTEM and
// NTUSER.DAT hives:
//
//   - SYSTEM: USBSTOR, USB (VID/PID), MountedDevices
//   - NTUSER.DAT: MountPoints2, Terminal Server Client (Default MRU & Servers),
//     WordWheelQuery, Explorer FeatureUsage (AppSwitched, AppLaunch, ShowJumpView)
//
// Each extractor is a clean no-op when the relevant keys are absent from a
// hive, and every extractor enforces explicit entry bounds against oversized
// or malformed hives.

const (
	pathMountPoints2     = `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`
	pathTSCDefault       = `Software\Microsoft\Terminal Server Client\Default`
	pathTSCServers       = `Software\Microsoft\Terminal Server Client\Servers`
	pathWordWheelQuery   = `Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`
	pathFeatureUsageRoot = `Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage`

	maxUSBDeviceEvents    = 2000
	maxMountPoints2Events = 1000
	maxRDPClientEvents    = 500
	maxWordWheelEvents    = 500
	maxFeatureUsagePerKey = 1000
)

// endpointActivityEvents extracts USB/device tracking, RDP client history,
// Explorer search history (WordWheelQuery), and FeatureUsage counters from
// SYSTEM and NTUSER.DAT hives.
func (p Parser) endpointActivityEvents(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence
	collect := func(e []model.Event, r []model.RawEvidence) {
		events = append(events, e...)
		raws = append(raws, r...)
	}

	switch hiveType {
	case HiveSystem:
		collect(p.usbAndMountedDeviceEvents(h, hiveType, host))
	case HiveNTUser:
		collect(p.mountPoints2Events(h, hiveType, host, user))
		collect(p.rdpClientHistoryEvents(h, hiveType, host, user))
		collect(p.wordWheelQueryEvents(h, hiveType, host, user))
		collect(p.featureUsageEvents(h, hiveType, host, user))
	}
	return events, raws
}

// ---------------- SYSTEM: USBSTOR, USB, MountedDevices ----------------

func (p Parser) usbAndMountedDeviceEvents(h *regf.Hive, hiveType HiveType, host string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	cs, _ := selectedControlSet(h)
	if cs == "" {
		if _, err := h.OpenKey("ControlSet001"); err == nil {
			cs = "ControlSet001"
		}
	}

	if cs != "" {
		// 1. ControlSetNNN\Enum\USBSTOR\<deviceClass>\<serialInstance>
		usbstorRoot := cs + `\Enum\USBSTOR`
		for _, devClassKey := range sortedChildren(h, usbstorRoot) {
			if len(events) >= maxUSBDeviceEvents {
				break
			}
			ven, prod, rev := parseUSBSTORClass(devClassKey.Name)
			for _, instKey := range sortedChildren(h, devClassKey.Path) {
				if len(events) >= maxUSBDeviceEvents {
					break
				}
				serial := stripUSBInstanceSuffix(instKey.Name)
				vals := valueMap(instKey.Values)
				friendly := vals["friendlyname"]
				desc := vals["devicedesc"]
				mfg := vals["mfg"]
				parentID := vals["parentidprefix"]
				containerID := vals["containerid"]

				keyPath := rootedPath(hiveType, instKey.Path)
				display := friendly
				if display == "" {
					display = devClassKey.Name
				}

				extra := map[string]string{
					"artifact_class":      "usb_device",
					"device_source":       "usbstor",
					"registry_key":        keyPath,
					"registry_last_write": instKey.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
					"usb_device_class":    devClassKey.Name,
					"usb_instance_id":     instKey.Name,
					"usb_serial":          serial,
					"evidence_meaning":    "Windows PnP manager recorded this USB mass-storage device under Enum\\USBSTOR. The serial number identifies the physical device instance.",
					"timestamp_meaning":   "Registry key last-write time for the USBSTOR device instance key.",
					"timestamp_source":    "registry key last-write FILETIME",
				}
				setNonEmpty(extra, "usb_vendor", ven)
				setNonEmpty(extra, "usb_product", prod)
				setNonEmpty(extra, "usb_revision", rev)
				setNonEmpty(extra, "usb_friendly_name", friendly)
				setNonEmpty(extra, "usb_device_desc", desc)
				setNonEmpty(extra, "usb_manufacturer", mfg)
				setNonEmpty(extra, "usb_parent_id_prefix", parentID)
				setNonEmpty(extra, "usb_container_id", containerID)

				// Optional PnP property timestamps ({83da6326-97a6-4088-9453-a1923f573b29}\0064..0067).
				attachPnPPropertyTimes(h, instKey.Path, extra)

				ev := model.Event{
					Timestamp:       instKey.LastWrite.UTC(),
					Host:            host,
					EventType:       model.EventDeviceActivity,
					FilePath:        display,
					RegistryPath:    keyPath,
					ArtifactType:    model.ArtifactUSBDevice,
					Parser:          parserName,
					Confidence:      0.9,
					SourceReference: "usb:usbstor:" + keyPath,
					Extra:           extra,
				}
				rawJSON, _ := json.Marshal(map[string]any{
					"source":        "usbstor",
					"key_path":      keyPath,
					"last_write":    instKey.LastWrite.UTC(),
					"device_class":  devClassKey.Name,
					"instance_id":   instKey.Name,
					"serial":        serial,
					"vendor":        ven,
					"product":       prod,
					"revision":      rev,
					"friendly_name": friendly,
					"parent_id":     parentID,
					"container_id":  containerID,
				})
				events = append(events, ev)
				raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
			}
		}

		// 2. ControlSetNNN\Enum\USB\VID_xxxx&PID_xxxx\<serial>
		usbRoot := cs + `\Enum\USB`
		for _, vidPidKey := range sortedChildren(h, usbRoot) {
			if len(events) >= maxUSBDeviceEvents {
				break
			}
			vid, pid, ok := parseUSBVIDPID(vidPidKey.Name)
			if !ok {
				continue
			}
			for _, instKey := range sortedChildren(h, vidPidKey.Path) {
				if len(events) >= maxUSBDeviceEvents {
					break
				}
				vals := valueMap(instKey.Values)
				friendly := vals["friendlyname"]
				desc := vals["devicedesc"]
				svc := vals["service"]
				parentID := vals["parentidprefix"]
				containerID := vals["containerid"]
				location := vals["locationinformation"]

				keyPath := rootedPath(hiveType, instKey.Path)
				display := friendly
				if display == "" {
					display = desc
				}
				if display == "" {
					display = vidPidKey.Name
				}

				extra := map[string]string{
					"artifact_class":      "usb_device",
					"device_source":       "usb_enum",
					"registry_key":        keyPath,
					"registry_last_write": instKey.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
					"usb_vid":             vid,
					"usb_pid":             pid,
					"usb_vid_pid":         vidPidKey.Name,
					"usb_serial":          instKey.Name,
					"evidence_meaning":    "Windows PnP manager recorded this USB device (VID/PID and serial/instance) under Enum\\USB.",
					"timestamp_meaning":   "Registry key last-write time for the Enum\\USB device instance key.",
					"timestamp_source":    "registry key last-write FILETIME",
				}
				setNonEmpty(extra, "usb_friendly_name", friendly)
				setNonEmpty(extra, "usb_device_desc", desc)
				setNonEmpty(extra, "usb_service", svc)
				setNonEmpty(extra, "usb_parent_id_prefix", parentID)
				setNonEmpty(extra, "usb_container_id", containerID)
				setNonEmpty(extra, "usb_location", location)
				attachPnPPropertyTimes(h, instKey.Path, extra)

				ev := model.Event{
					Timestamp:       instKey.LastWrite.UTC(),
					Host:            host,
					EventType:       model.EventDeviceActivity,
					FilePath:        display,
					RegistryPath:    keyPath,
					ArtifactType:    model.ArtifactUSBDevice,
					Parser:          parserName,
					Confidence:      0.9,
					SourceReference: "usb:enum:" + keyPath,
					Extra:           extra,
				}
				rawJSON, _ := json.Marshal(map[string]any{
					"source":        "usb_enum",
					"key_path":      keyPath,
					"last_write":    instKey.LastWrite.UTC(),
					"vid":           vid,
					"pid":           pid,
					"serial":        instKey.Name,
					"friendly_name": friendly,
					"device_desc":   desc,
					"service":       svc,
					"parent_id":     parentID,
					"container_id":  containerID,
				})
				events = append(events, ev)
				raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
			}
		}
	}

	// 3. SYSTEM\MountedDevices (\DosDevices\<X>: and \??\Volume{GUID})
	if mk, err := h.OpenKey("MountedDevices"); err == nil {
		keyPath := rootedPath(hiveType, mk.Path)
		for _, v := range mk.Values {
			if len(events) >= maxUSBDeviceEvents {
				break
			}
			lowerName := strings.ToLower(v.Name)
			driveLetter := ""
			volumeGUID := ""
			switch {
			case strings.HasPrefix(lowerName, `\dosdevices\`):
				driveLetter = strings.TrimPrefix(v.Name, v.Name[:len(`\DosDevices\`)])
			case strings.HasPrefix(lowerName, `\??\volume{`):
				volumeGUID = strings.TrimPrefix(v.Name, v.Name[:len(`\??\Volume`)])
			default:
				continue
			}

			decoded, mbrSig, partOff := decodeMountedDeviceData(v.Data)
			extra := map[string]string{
				"artifact_class":      "usb_device",
				"device_source":       "mounted_devices",
				"registry_key":        keyPath,
				"registry_value_name": v.Name,
				"registry_last_write": mk.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
				"mounted_target":      v.Name,
				"evidence_meaning":    "Windows Mount Manager mapped this drive letter or volume GUID to a storage device identifier in SYSTEM\\MountedDevices.",
				"timestamp_meaning":   "MountedDevices key last-write time; shared across all values in the key.",
				"timestamp_source":    "registry key last-write FILETIME",
			}
			setNonEmpty(extra, "drive_letter", driveLetter)
			setNonEmpty(extra, "volume_guid", volumeGUID)
			setNonEmpty(extra, "mounted_device_data", decoded)
			setNonEmpty(extra, "mbr_disk_signature", mbrSig)
			setNonEmpty(extra, "partition_offset", partOff)

			filePath := v.Name
			if decoded != "" {
				filePath = v.Name + " -> " + decoded
			}

			ev := model.Event{
				Timestamp:       mk.LastWrite.UTC(),
				Host:            host,
				EventType:       model.EventDeviceActivity,
				FilePath:        filePath,
				RegistryPath:    keyPath + `\` + v.Name,
				ArtifactType:    model.ArtifactUSBDevice,
				Parser:          parserName,
				Confidence:      0.8,
				SourceReference: "usb:mounted:" + keyPath + `\` + v.Name,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"source":              "mounted_devices",
				"key_path":            keyPath,
				"last_write":          mk.LastWrite.UTC(),
				"value_name":          v.Name,
				"drive_letter":        driveLetter,
				"volume_guid":         volumeGUID,
				"mounted_device_data": decoded,
				"mbr_disk_signature":  mbrSig,
				"partition_offset":    partOff,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
		}
	}

	return events, raws
}

// ---------------- NTUSER.DAT: MountPoints2 ----------------

func (p Parser) mountPoints2Events(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	kids := sortedChildren(h, pathMountPoints2)
	if len(kids) == 0 {
		return nil, nil
	}
	var events []model.Event
	var raws []model.RawEvidence
	for _, k := range kids {
		if len(events) >= maxMountPoints2Events {
			break
		}
		name := strings.TrimSpace(k.Name)
		if name == "" {
			continue
		}
		keyPath := rootedPath(hiveType, k.Path)
		extra := map[string]string{
			"artifact_class":      "usb_device",
			"registry_key":        keyPath,
			"registry_last_write": k.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
			"mountpoint_entry":    name,
			"timestamp_meaning":   "MountPoints2 subkey last-write time for this user-mounted volume or network share.",
			"timestamp_source":    "registry key last-write FILETIME",
		}
		addUserContext(extra, user)

		filePath := name
		switch {
		case strings.HasPrefix(name, "##"):
			share := `\\` + strings.ReplaceAll(strings.TrimPrefix(name, "##"), "#", `\`)
			extra["device_source"] = "mountpoints2_network"
			extra["network_share"] = share
			extra["evidence_meaning"] = "Explorer recorded this remote network share under the user's MountPoints2 key."
			filePath = share
		case strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}"):
			extra["device_source"] = "mountpoints2_volume"
			extra["volume_guid"] = name
			extra["evidence_meaning"] = "Explorer recorded this volume GUID under the user's MountPoints2 key, linking the volume to this user account."
		default:
			// Single drive-letter subkeys (C, D, ...) carry little value without a GUID or share.
			continue
		}

		ev := model.Event{
			Timestamp:       k.LastWrite.UTC(),
			Host:            host,
			User:            user,
			EventType:       model.EventDeviceActivity,
			FilePath:        filePath,
			RegistryPath:    keyPath,
			ArtifactType:    model.ArtifactUSBDevice,
			Parser:          parserName,
			Confidence:      0.85,
			SourceReference: "mountpoints2:" + keyPath,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source":     extra["device_source"],
			"key_path":   keyPath,
			"last_write": k.LastWrite.UTC(),
			"entry":      name,
			"file_path":  filePath,
		})
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
	}
	return events, raws
}

// ---------------- NTUSER.DAT: RDP Client History (Terminal Server Client) ----------------

func (p Parser) rdpClientHistoryEvents(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	var events []model.Event
	var raws []model.RawEvidence

	// 1. Terminal Server Client\Default (MRU0..MRU9)
	if k, err := h.OpenKey(pathTSCDefault); err == nil {
		keyPath := rootedPath(hiveType, k.Path)
		for _, v := range k.Values {
			if len(events) >= maxRDPClientEvents {
				break
			}
			if !strings.HasPrefix(strings.ToLower(v.Name), "mru") {
				continue
			}
			target := strings.TrimSpace(v.String())
			if target == "" {
				continue
			}
			extra := map[string]string{
				"artifact_class":      "rdp_client_mru",
				"rdp_source":          "tsc_default_mru",
				"rdp_target":          target,
				"mru_slot":            v.Name,
				"registry_key":        keyPath,
				"registry_value_name": v.Name,
				"registry_last_write": k.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
				"evidence_meaning":    "Windows Remote Desktop Client (mstsc.exe) recorded this outbound RDP destination in Terminal Server Client\\Default.",
				"timestamp_meaning":   "Terminal Server Client\\Default key last-write time (dates the most recent MRU0 update, not older slots).",
				"timestamp_source":    "registry key last-write FILETIME",
			}
			addUserContext(extra, user)

			ev := model.Event{
				Timestamp:       k.LastWrite.UTC(),
				Host:            host,
				User:            user,
				EventType:       model.EventRDPClientHistory,
				NetworkDest:     extractIPFromTarget(target),
				FilePath:        target,
				RegistryPath:    keyPath + `\` + v.Name,
				ArtifactType:    model.ArtifactRDPClientMRU,
				Parser:          parserName,
				Confidence:      0.85,
				SourceReference: "rdp_mru:" + keyPath + `\` + v.Name,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"source":     "tsc_default_mru",
				"key_path":   keyPath,
				"last_write": k.LastWrite.UTC(),
				"slot":       v.Name,
				"target":     target,
			})
			events = append(events, ev)
			raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
		}
	}

	// 2. Terminal Server Client\Servers\<target> (UsernameHint, CertHash)
	for _, k := range sortedChildren(h, pathTSCServers) {
		if len(events) >= maxRDPClientEvents {
			break
		}
		target := strings.TrimSpace(k.Name)
		if target == "" {
			continue
		}
		vals := valueMap(k.Values)
		usernameHint := vals["usernamehint"]
		hasCertHash := vals["certhash"] != ""

		keyPath := rootedPath(hiveType, k.Path)
		extra := map[string]string{
			"artifact_class":      "rdp_client_mru",
			"rdp_source":          "tsc_servers",
			"rdp_target":          target,
			"registry_key":        keyPath,
			"registry_last_write": k.LastWrite.UTC().Format("2006-01-02T15:04:05Z"),
			"evidence_meaning":    "Windows Remote Desktop Client recorded this previously contacted RDP server subkey (with optional UsernameHint and server CertHash).",
			"timestamp_meaning":   "Terminal Server Client\\Servers\\<host> subkey last-write time.",
			"timestamp_source":    "registry key last-write FILETIME",
		}
		setNonEmpty(extra, "username_hint", usernameHint)
		if hasCertHash {
			extra["cert_hash_present"] = "true"
		}
		addUserContext(extra, user)

		ev := model.Event{
			Timestamp:       k.LastWrite.UTC(),
			Host:            host,
			User:            user,
			EventType:       model.EventRDPClientHistory,
			NetworkDest:     extractIPFromTarget(target),
			FilePath:        target,
			RegistryPath:    keyPath,
			ArtifactType:    model.ArtifactRDPClientMRU,
			Parser:          parserName,
			Confidence:      0.9,
			SourceReference: "rdp_server:" + keyPath,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source":            "tsc_servers",
			"key_path":          keyPath,
			"last_write":        k.LastWrite.UTC(),
			"target":            target,
			"username_hint":     usernameHint,
			"cert_hash_present": hasCertHash,
		})
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
	}

	return events, raws
}

// ---------------- NTUSER.DAT: WordWheelQuery ----------------

func (p Parser) wordWheelQueryEvents(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	k, err := h.OpenKey(pathWordWheelQuery)
	if err != nil {
		return nil, nil
	}
	order := mruOrder(k.Values)
	var events []model.Event
	var raws []model.RawEvidence
	for _, v := range k.Values {
		if len(events) >= maxWordWheelEvents {
			break
		}
		if isMRUBookkeeping(v.Name) {
			continue
		}
		query := ""
		if v.Type == regf.RegBinary {
			query = strings.TrimSpace(firstUTF16(v.Data, 512))
		} else {
			query = strings.TrimSpace(v.String())
		}
		if query == "" {
			continue
		}
		ev, raw := mruEvent(mruSpec{
			eventType:     model.EventUserSearchQuery,
			artifactType:  model.ArtifactWordWheelQuery,
			artifactClass: "wordwheel_query",
			keyPath:       rootedPath(hiveType, pathWordWheelQuery),
			valueName:     v.Name,
			value:         query,
			filePath:      query,
			lastWrite:     k.LastWrite,
			position:      mruPosition(order, v.Name),
			host:          host,
			user:          user,
			evidenceMeaning: "Windows Explorer recorded this search term in WordWheelQuery when the user " +
				"searched from File Explorer or the Start menu.",
			timestampMeaning: "WordWheelQuery key last-write time; dates only the most recent search (MRU position 0).",
			extra: map[string]string{
				"search_query": query,
			},
		})
		events = append(events, ev)
		raws = append(raws, raw)
	}
	return events, raws
}

// ---------------- NTUSER.DAT: Explorer FeatureUsage ----------------

func (p Parser) featureUsageEvents(h *regf.Hive, hiveType HiveType, host, user string) ([]model.Event, []model.RawEvidence) {
	subkeys := []string{"AppSwitched", "AppLaunch", "ShowJumpView"}
	var events []model.Event
	var raws []model.RawEvidence

	for _, sub := range subkeys {
		relPath := pathFeatureUsageRoot + `\` + sub
		k, err := h.OpenKey(relPath)
		if err != nil {
			continue
		}
		emitted := 0
		for _, v := range k.Values {
			if emitted >= maxFeatureUsagePerKey {
				break
			}
			appID := strings.TrimSpace(v.Name)
			if appID == "" || appID == "(default)" {
				continue
			}
			var count uint32
			if v.Type == regf.RegDWord && len(v.Data) >= 4 {
				count = binary.LittleEndian.Uint32(v.Data[:4])
			} else if n, err := strconv.ParseUint(strings.TrimSpace(v.String()), 10, 32); err == nil {
				count = uint32(n)
			} else {
				continue
			}

			ev, raw := mruEvent(mruSpec{
				eventType:     model.EventAppFeatureUsage,
				artifactType:  model.ArtifactFeatureUsage,
				artifactClass: "feature_usage",
				keyPath:       rootedPath(hiveType, relPath),
				valueName:     appID,
				value:         strconv.FormatUint(uint64(count), 10),
				filePath:      appID,
				lastWrite:     k.LastWrite,
				host:          host,
				user:          user,
				evidenceMeaning: "Windows Explorer FeatureUsage recorded GUI application interaction count (" + sub + ") " +
					"for this user profile.",
				timestampMeaning: "FeatureUsage\\" + sub + " key last-write time; shared across all values under this subkey.",
				extra: map[string]string{
					"feature_usage_category": sub,
					"usage_count":            strconv.FormatUint(uint64(count), 10),
					"app_identifier":         appID,
				},
			})
			events = append(events, ev)
			raws = append(raws, raw)
			emitted++
		}
	}
	return events, raws
}

// ---------------- Helpers ----------------

func valueMap(values []regf.Value) map[string]string {
	m := make(map[string]string, len(values))
	for _, v := range values {
		m[strings.ToLower(v.Name)] = strings.TrimSpace(v.String())
	}
	return m
}

func setNonEmpty(m map[string]string, k, v string) {
	if s := strings.TrimSpace(v); s != "" {
		m[k] = s
	}
}

func parseUSBSTORClass(name string) (vendor, product, revision string) {
	for _, seg := range strings.Split(name, "&") {
		switch {
		case strings.HasPrefix(seg, "Ven_"):
			vendor = strings.TrimSpace(strings.TrimPrefix(seg, "Ven_"))
		case strings.HasPrefix(seg, "Prod_"):
			product = strings.TrimSpace(strings.TrimPrefix(seg, "Prod_"))
		case strings.HasPrefix(seg, "Rev_"):
			revision = strings.TrimSpace(strings.TrimPrefix(seg, "Rev_"))
		}
	}
	return vendor, product, revision
}

func stripUSBInstanceSuffix(inst string) string {
	if i := strings.LastIndex(inst, "&"); i > 0 {
		return inst[:i]
	}
	return inst
}

func parseUSBVIDPID(name string) (vid, pid string, ok bool) {
	upper := strings.ToUpper(name)
	if !strings.HasPrefix(upper, "VID_") {
		return "", "", false
	}
	for _, seg := range strings.Split(upper, "&") {
		switch {
		case strings.HasPrefix(seg, "VID_"):
			vid = strings.TrimPrefix(seg, "VID_")
		case strings.HasPrefix(seg, "PID_"):
			pid = strings.TrimPrefix(seg, "PID_")
		}
	}
	return vid, pid, vid != "" && pid != ""
}

func attachPnPPropertyTimes(h *regf.Hive, instPath string, extra map[string]string) {
	const propGUID = `{83da6326-97a6-4088-9453-a1923f573b29}`
	propFields := []struct {
		sub   string
		field string
	}{
		{"0064", "pnp_install_time"},
		{"0065", "pnp_first_install_time"},
		{"0066", "pnp_last_arrival_time"},
		{"0067", "pnp_last_removal_time"},
	}
	for _, pf := range propFields {
		pk, err := h.OpenKey(instPath + `\Properties\` + propGUID + `\` + pf.sub)
		if err != nil {
			continue
		}
		for _, v := range pk.Values {
			if (v.Name == "" || strings.EqualFold(v.Name, "(default)")) && len(v.Data) >= 8 {
				ft := binary.LittleEndian.Uint64(v.Data[:8])
				if ts := filetimeToUTC(ft); !ts.IsZero() {
					extra[pf.field] = ts.Format("2006-01-02T15:04:05Z")
				}
				break
			}
		}
	}
}

func filetimeToUTC(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft <= epochDiff {
		return time.Time{}
	}
	ns := (ft - epochDiff) * 100
	t := time.Unix(0, int64(ns)).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}

func decodeMountedDeviceData(data []byte) (decoded, mbrSig, partOff string) {
	if len(data) == 12 {
		sig := binary.LittleEndian.Uint32(data[0:4])
		off := binary.LittleEndian.Uint64(data[4:12])
		return fmt.Sprintf("MBR disk signature 0x%08X offset %d", sig, off),
			fmt.Sprintf("0x%08X", sig),
			strconv.FormatUint(off, 10)
	}
	if len(data) >= 8 && len(data)%2 == 0 {
		if s := firstUTF16(data, 512); len(s) >= 4 {
			return s, "", ""
		}
	}
	if len(data) > 0 {
		n := len(data)
		if n > 32 {
			n = 32
		}
		return "0x" + hex.EncodeToString(data[:n]), "", ""
	}
	return "", "", ""
}

func extractIPFromTarget(target string) string {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}
