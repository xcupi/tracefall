// Package wmirepository normalizes selected native WMI snapshot objects.
package wmirepository

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/wmirepo"
	"unicode/utf8"
)

const (
	maxCommandLineBytes = 2048
	maxScriptTextBytes  = 2048
	maxQueryBytes       = 1024
	maxMetaBytes        = 512
)

var errMissingCompanions = fmt.Errorf("%w: missing companion WMI repository files (INDEX.BTR / MAPPING*.MAP required alongside OBJECTS.DATA)", wmirepo.ErrMissingBundle)

type Parser struct{}

func New() *Parser                  { return &Parser{} }
func (Parser) Name() string         { return "wmirepository@1" }
func (Parser) ArtifactType() string { return model.ArtifactWMIRepository }
func (Parser) Detect(p string) bool {
	return strings.EqualFold(path.Base(strings.ReplaceAll(p, `\`, "/")), "OBJECTS.DATA")
}
func (Parser) Parse(string) (parsers.ParseResult, error) {
	return parsers.ParseResult{}, errMissingCompanions
}
func (Parser) ParseWithContext(abs string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	result := parsers.ParseResult{}
	if !filepath.IsAbs(ctx.EvidenceRoot) || len(ctx.BundleFiles) < 3 || len(ctx.BundleFiles) > 5 {
		return result, errMissingCompanions
	}
	files := map[string]wmirepo.File{}
	members := map[string]parsers.BundleFile{}
	paths := map[string]bool{}
	for _, member := range ctx.BundleFiles {
		if !wmirepo.BundleRole(member.Role) || member.SourceFileID == "" || paths[member.Path] {
			return result, errMissingCompanions
		}
		if _, ok := members[member.Role]; ok {
			return result, errMissingCompanions
		}
		if member.Role == "OBJECTS.DATA" && (member.Path != ctx.EvidencePath || filepath.Clean(abs) != filepath.Join(ctx.EvidenceRoot, filepath.FromSlash(member.Path))) {
			return result, errMissingCompanions
		}
		f, err := openMember(ctx.EvidenceRoot, member.Path)
		if err != nil {
			return result, err
		}
		defer f.Close()
		stat, err := f.Stat()
		if err != nil {
			return result, errMissingCompanions
		}
		files[member.Role] = wmirepo.File{Reader: f, Size: stat.Size()}
		members[member.Role] = member
		paths[member.Path] = true
	}
	decoded, err := wmirepo.ReadBundle(files)
	if err != nil {
		if errors.Is(err, wmirepo.ErrMissingBundle) {
			return result, fmt.Errorf("%w: missing companion WMI repository files (INDEX.BTR / MAPPING*.MAP required alongside OBJECTS.DATA)", err)
		}
		return result, err
	}
	h := sha256.New()
	for _, f := range decoded.Files {
		member := members[f.Name]
		if member.SHA256 != "" && member.SHA256 != f.SHA256 {
			return result, fmt.Errorf("%w: admitted bundle digest mismatch", wmirepo.ErrCorrupt)
		}
		fmt.Fprintf(h, "%s\x00%s\x00", f.Name, f.SHA256)
	}
	repositoryID := fmt.Sprintf("%x", h.Sum(nil))
	scope := wmirepo.Scope{CaseID: "bundle-local", CollectionID: "bundle-local", RepositoryID: repositoryID}
	objects := []wmirepo.ScopedObject{}
	for _, o := range decoded.Snapshot.Objects {
		ns := strings.SplitN(o.NativeKey, "/", 2)[0]
		objects = append(objects, wmirepo.ScopedObject{Scope: scope, NamespaceID: ns, NativeKey: o.NativeKey, Class: o.Class, Keys: o.KeyProperties})
	}
	for _, o := range decoded.Snapshot.Objects {
		ns := strings.SplitN(o.NativeKey, "/", 2)[0]
		extra := map[string]string{
			"wmi_class":             o.Class,
			"wmi_namespace_id":      ns,
			"wmi_native_key":        o.NativeKey,
			"wmi_repository_sha256": repositoryID,
			"wmi_record_sha256":     o.Record.SHA256,
			"wmi_property_count":    strconv.Itoa(len(o.Properties)),
			"timestamp_basis":       "undated configuration snapshot; repository FILETIMEs retained only as metadata in raw evidence",
			"wmi_semantics":         "configuration only; no firing, execution, actor, maliciousness or authorization established",
			"claim_note":            "point-in-time WMI repository snapshot proving configured persistence, not execution timestamp",
		}
		var commandLine string
		switch o.Class {
		case "CommandLineEventConsumer":
			extra["wmi_consumer_type"] = "CommandLineEventConsumer"
			cmdTemplate := boundUTF8(propString(o, "CommandLineTemplate"), maxCommandLineBytes)
			execPath := boundUTF8(propString(o, "ExecutablePath"), maxCommandLineBytes)
			consumerName := boundUTF8(propString(o, "Name"), maxMetaBytes)
			if cmdTemplate != "" {
				commandLine = cmdTemplate
				extra["wmi_command_line"] = cmdTemplate
			} else if execPath != "" {
				commandLine = execPath
			}
			if execPath != "" {
				extra["wmi_executable_path"] = execPath
			}
			if consumerName != "" {
				extra["wmi_consumer_name"] = consumerName
			}
		case "ActiveScriptEventConsumer":
			extra["wmi_consumer_type"] = "ActiveScriptEventConsumer"
			scriptText := boundUTF8(propString(o, "ScriptText"), maxScriptTextBytes)
			scriptFile := boundUTF8(propString(o, "ScriptFileName"), maxMetaBytes)
			engine := boundUTF8(propString(o, "ScriptingEngine"), maxMetaBytes)
			consumerName := boundUTF8(propString(o, "Name"), maxMetaBytes)
			if scriptText != "" {
				commandLine = scriptText
				extra["wmi_script_text"] = scriptText
			} else if scriptFile != "" {
				commandLine = scriptFile
			}
			if scriptFile != "" {
				extra["wmi_script_filename"] = scriptFile
			}
			if engine != "" {
				extra["wmi_scripting_engine"] = engine
			}
			if consumerName != "" {
				extra["wmi_consumer_name"] = consumerName
			}
		case "__EventFilter":
			filterName := boundUTF8(propString(o, "Name"), maxMetaBytes)
			query := boundUTF8(propString(o, "Query"), maxQueryBytes)
			queryLang := boundUTF8(propString(o, "QueryLanguage"), maxMetaBytes)
			if filterName != "" {
				extra["wmi_filter_name"] = filterName
			}
			if query != "" {
				extra["wmi_query"] = query
			}
			if queryLang != "" {
				extra["wmi_query_language"] = queryLang
			}
		case "__FilterToConsumerBinding":
			for _, role := range []string{"Filter", "Consumer"} {
				v, ok := o.Properties[role]
				literal, isString := v.Value.(string)
				resolved := wmirepo.ReferenceResolution{Status: "unresolved", Reason: "reference_unavailable"}
				if ok && isString && v.Presence != "uninitialized" {
					resolved = wmirepo.ResolveReference(literal, ns, scope, objects)
				}
				prefix := strings.ToLower(role)
				extra[prefix+"_reference_status"] = resolved.Status
				extra[prefix+"_reference_reason"] = resolved.Reason
				if resolved.TargetNativeKey != "" {
					extra[prefix+"_native_key"] = resolved.TargetNativeKey
				}
			}
			if filterRef := boundUTF8(propString(o, "Filter"), maxQueryBytes); filterRef != "" {
				extra["wmi_filter_ref"] = filterRef
			}
			if consumerRef := boundUTF8(propString(o, "Consumer"), maxQueryBytes); consumerRef != "" {
				extra["wmi_consumer_ref"] = consumerRef
			}
		}
		ref := o.NativeKey
		raw, err := json.Marshal(struct {
			Object            wmirepo.Instance
			Members           []parsers.BundleFile
			Files             []wmirepo.FileDigest
			MappingName       string
			MappingGeneration uint32
		}{o, ctx.BundleFiles, decoded.Files, decoded.MappingName, decoded.MappingGeneration})
		if err != nil {
			return parsers.ParseResult{}, err
		}
		result.Events = append(result.Events, model.Event{
			EventType:       model.EventWMISnapshot,
			ArtifactType:    model.ArtifactWMIRepository,
			Parser:          "wmirepository@1",
			CommandLine:     commandLine,
			SourceReference: ref,
			Extra:           extra,
		})
		result.Raw = append(result.Raw, model.RawEvidence{SourceReference: ref, Raw: string(raw)})
	}
	for _, cp := range decoded.Snapshot.CustomClassPayloads {
		extra := map[string]string{
			"wmi_class":             cp.Class,
			"wmi_property_name":     cp.Property,
			"wmi_property_default":  boundUTF8(cp.RawValue, maxScriptTextBytes),
			"wmi_decoded_payload":   boundUTF8(cp.DecodedPayload, maxCommandLineBytes),
			"wmi_payload_encoding":  cp.Encoding,
			"wmi_fileless_storage":  "true",
			"wmi_namespace_id":      cp.NamespaceID,
			"wmi_native_key":        cp.NativeKey,
			"wmi_repository_sha256": repositoryID,
			"wmi_record_sha256":     cp.Record.SHA256,
			"timestamp_basis":       "undated configuration snapshot; repository FILETIMEs retained only as metadata in raw evidence",
			"wmi_semantics":         "static custom WMI class property payload; proves repository-resident storage, not execution timestamp",
			"claim_note":            "point-in-time WMI repository custom class default property containing an encoded or suspicious execution payload",
		}
		cmd := boundUTF8(cp.DecodedPayload, maxCommandLineBytes)
		if cmd == "" {
			cmd = boundUTF8(cp.RawValue, maxCommandLineBytes)
		}
		ref := cp.NativeKey + ":" + cp.Property
		raw, err := json.Marshal(struct {
			CustomClassPayload wmirepo.CustomClassPayload
			Members            []parsers.BundleFile
			Files              []wmirepo.FileDigest
			MappingName        string
			MappingGeneration  uint32
		}{cp, ctx.BundleFiles, decoded.Files, decoded.MappingName, decoded.MappingGeneration})
		if err != nil {
			return parsers.ParseResult{}, err
		}
		result.Events = append(result.Events, model.Event{
			EventType:       model.EventWMISnapshot,
			ArtifactType:    model.ArtifactWMIRepository,
			Parser:          "wmirepository@1",
			CommandLine:     cmd,
			SourceReference: ref,
			Extra:           extra,
		})
		result.Raw = append(result.Raw, model.RawEvidence{SourceReference: ref, Raw: string(raw)})
	}
	n := len(result.Events)
	result.Coverage = &model.ParseCoverage{RecordsRead: n, Mapped: n, Undated: n, EmittedEvents: &n, Notes: []string{"Active indexed instances of seven selected standard classes only; no deleted carving, firing or OS execution evidence.", "Namespace literals are not resolved: all present active namespace IDs are enumerated and retained as hash IDs.", "Bounded consumer commands/scripts, filter queries, and binding references are projected onto EventWMISnapshot; full properties, SIDs, and raw FILETIME metadata remain in raw evidence."}}
	unavailable := 0
	for _, c := range decoded.Snapshot.Coverage {
		if c.Status == "schema_unavailable" {
			unavailable++
		}
	}
	result.Coverage.Notes = append(result.Coverage.Notes, fmt.Sprintf("Namespace IDs: %d; selected-class namespace combinations without available schema: %d. Missing schema for present indexed instances fails the source, never a successful zero.", len(decoded.Snapshot.NamespaceIDs), unavailable))
	return result, nil
}

func propString(o wmirepo.Instance, name string) string {
	if v, ok := o.Properties[name]; ok {
		if v.Presence == "uninitialized" {
			return ""
		}
		if s, ok := v.Value.(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	for k, v := range o.Properties {
		if strings.EqualFold(k, name) {
			if v.Presence == "uninitialized" {
				return ""
			}
			if s, ok := v.Value.(string); ok {
				return strings.TrimSpace(s)
			}
			return ""
		}
	}
	return ""
}

func boundUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
