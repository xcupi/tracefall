package archivetriage

import (
	"archive/zip"
	"encoding/asn1"
	"encoding/xml"
	"io"
	"path"
	"sort"
	"strings"
)

const (
	maxNuSpecBytes    int64 = 64 << 10
	maxSignatureBytes int64 = 128 << 10
)

var (
	// NuGet repository signature signed attribute OIDs (Microsoft / NuGet spec):
	//   1.3.6.1.4.1.311.84.2.1.1.1 = nuget-v3-service-index-url (IA5String)
	//   1.3.6.1.4.1.311.84.2.1.1.2 = nuget-package-owners (SEQUENCE OF UTF8String)
	oidNuGetServiceIndex  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 84, 2, 1, 1, 1}
	oidNuGetPackageOwners = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 84, 2, 1, 1, 2}
)

type nugetMetadata struct {
	PackageID         string
	PackageVersion    string
	NuSpecAuthors     string
	NuSpecOwners      string
	RepositoryOwners  []string
	ServiceIndexURL   string
	InstallHooks      []string
	OwnerAuthorDiffer bool
}

type nuspecDoc struct {
	Metadata struct {
		ID      string `xml:"id"`
		Version string `xml:"version"`
		Authors string `xml:"authors"`
		Owners  string `xml:"owners"`
	} `xml:"metadata"`
}

func isNuGetPath(logicalPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(logicalPath), `\`, "/"))
	return strings.HasSuffix(norm, ".nupkg")
}

func isNuGetInstallHookEntry(entryName string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(entryName), `\`, "/"))
	norm = strings.TrimPrefix(norm, "./")
	base := path.Base(norm)
	switch {
	case strings.HasPrefix(norm, "tools/") && (base == "init.ps1" || base == "install.ps1" || base == "uninstall.ps1"):
		return true
	case (strings.HasPrefix(norm, "build/") || strings.HasPrefix(norm, "buildtransitive/")) && strings.HasSuffix(base, ".targets"):
		return true
	default:
		return false
	}
}

// inspectNuGetPackage reads only bounded metadata members (.nuspec and
// .signature.p7s) from a .nupkg ZIP archive without extracting payloads.
func inspectNuGetPackage(r io.ReaderAt, size int64, entries []archiveEntry) *nugetMetadata {
	meta := &nugetMetadata{}
	hookSet := map[string]bool{}
	for _, ent := range entries {
		if isNuGetInstallHookEntry(ent.EntryName) {
			hookSet[ent.EntryName] = true
		}
	}
	for h := range hookSet {
		meta.InstallHooks = append(meta.InstallHooks, h)
	}
	sort.Strings(meta.InstallHooks)

	zr, err := zip.NewReader(r, size)
	if err != nil {
		return meta
	}
	var readSpec, readSig bool
	for _, zf := range zr.File {
		norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(zf.Name), `\`, "/"))
		norm = strings.TrimPrefix(norm, "./")
		if !readSpec && !strings.Contains(norm, "/") && strings.HasSuffix(norm, ".nuspec") {
			readSpec = true
			if data := readBoundedZipMember(zf, maxNuSpecBytes); len(data) > 0 {
				var doc nuspecDoc
				if err := xml.Unmarshal(data, &doc); err == nil {
					meta.PackageID = strings.TrimSpace(doc.Metadata.ID)
					meta.PackageVersion = strings.TrimSpace(doc.Metadata.Version)
					meta.NuSpecAuthors = strings.TrimSpace(doc.Metadata.Authors)
					meta.NuSpecOwners = strings.TrimSpace(doc.Metadata.Owners)
				}
			}
		} else if !readSig && norm == ".signature.p7s" {
			readSig = true
			if data := readBoundedZipMember(zf, maxSignatureBytes); len(data) > 0 {
				owners, svcURL := parseNuGetSignatureASN1(data)
				meta.RepositoryOwners = owners
				meta.ServiceIndexURL = svcURL
			}
		}
		if readSpec && readSig {
			break
		}
	}

	if len(meta.RepositoryOwners) > 0 && meta.NuSpecAuthors != "" {
		meta.OwnerAuthorDiffer = !nugetOwnerMatchesAuthor(meta.RepositoryOwners, meta.NuSpecAuthors)
	}
	return meta
}

func readBoundedZipMember(zf *zip.File, limit int64) []byte {
	rc, err := zf.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}

func nugetOwnerMatchesAuthor(repoOwners []string, nuspecAuthors string) bool {
	authLow := strings.ToLower(strings.TrimSpace(nuspecAuthors))
	for _, owner := range repoOwners {
		o := strings.ToLower(strings.TrimSpace(owner))
		if o != "" && strings.Contains(authLow, o) {
			return true
		}
	}
	return false
}

// parseNuGetSignatureASN1 walks a DER-encoded PKCS#7 .signature.p7s tree to
// locate NuGet repository signature attributes (nuget-package-owners and
// nuget-v3-service-index-url). Bounded by depth to remain safe on hostile DER.
func parseNuGetSignatureASN1(der []byte) (owners []string, serviceIndex string) {
	ownerSet := map[string]bool{}
	var walk func(buf []byte, depth int)
	walk = func(buf []byte, depth int) {
		if depth > 24 || len(buf) == 0 {
			return
		}
		rest := buf
		for len(rest) > 0 {
			var rv asn1.RawValue
			next, err := asn1.Unmarshal(rest, &rv)
			if err != nil {
				return
			}
			rest = next
			if rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagSequence && rv.IsCompound {
				// Check if this SEQUENCE starts with one of the NuGet attribute OIDs.
				var oid asn1.ObjectIdentifier
				afterOID, oerr := asn1.Unmarshal(rv.Bytes, &oid)
				if oerr == nil {
					switch {
					case oid.Equal(oidNuGetPackageOwners):
						extractStringsFromDER(afterOID, 0, func(s string) {
							s = strings.TrimSpace(s)
							if s != "" {
								ownerSet[s] = true
							}
						})
						continue
					case oid.Equal(oidNuGetServiceIndex):
						extractStringsFromDER(afterOID, 0, func(s string) {
							s = strings.TrimSpace(s)
							if s != "" && serviceIndex == "" {
								serviceIndex = s
							}
						})
						continue
					}
				}
			}
			if rv.IsCompound || (rv.Class == asn1.ClassContextSpecific && len(rv.Bytes) > 0) {
				walk(rv.Bytes, depth+1)
			}
		}
	}
	walk(der, 0)
	for o := range ownerSet {
		owners = append(owners, o)
	}
	sort.Strings(owners)
	return owners, serviceIndex
}

func extractStringsFromDER(buf []byte, depth int, emit func(string)) {
	if depth > 8 || len(buf) == 0 {
		return
	}
	rest := buf
	for len(rest) > 0 {
		var rv asn1.RawValue
		next, err := asn1.Unmarshal(rest, &rv)
		if err != nil {
			return
		}
		rest = next
		if rv.IsCompound {
			extractStringsFromDER(rv.Bytes, depth+1, emit)
			continue
		}
		if rv.Class == asn1.ClassUniversal {
			switch rv.Tag {
			case asn1.TagUTF8String, asn1.TagIA5String, asn1.TagPrintableString, asn1.TagGeneralString:
				emit(string(rv.Bytes))
			}
		}
	}
}

func (m *nugetMetadata) applyToExtra(extra map[string]string) {
	if m == nil {
		return
	}
	extra["package_ecosystem"] = "nuget"
	if m.PackageID != "" {
		extra["package_id"] = m.PackageID
	}
	if m.PackageVersion != "" {
		extra["package_version"] = m.PackageVersion
	}
	if m.NuSpecAuthors != "" {
		extra["nuspec_authors"] = m.NuSpecAuthors
	}
	if m.NuSpecOwners != "" {
		extra["nuspec_owners"] = m.NuSpecOwners
	}
	if len(m.RepositoryOwners) > 0 {
		extra["nuget_repository_owners"] = strings.Join(m.RepositoryOwners, ",")
	}
	if m.ServiceIndexURL != "" {
		extra["nuget_service_index"] = m.ServiceIndexURL
	}
	if len(m.InstallHooks) > 0 {
		extra["nuget_install_hooks"] = strings.Join(m.InstallHooks, ",")
	}
	if m.OwnerAuthorDiffer {
		extra["nuget_owner_author_mismatch"] = "true"
	}
}
