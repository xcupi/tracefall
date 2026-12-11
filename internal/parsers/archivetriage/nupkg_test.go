package archivetriage

import (
	"archive/zip"
	"bytes"
	"encoding/asn1"
	"os"
	"path/filepath"
	"testing"
)

func buildNuGetTestSignatureDER(t *testing.T, owner, svcURL string) []byte {
	t.Helper()
	type attrOwners struct {
		OID    asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}
	ownerSeq, err := asn1.Marshal([]string{owner})
	if err != nil {
		t.Fatal(err)
	}
	a1, err := asn1.Marshal(attrOwners{
		OID:    oidNuGetPackageOwners,
		Values: []asn1.RawValue{{FullBytes: ownerSeq}},
	})
	if err != nil {
		t.Fatal(err)
	}
	svcVal, err := asn1.MarshalWithParams(svcURL, "ia5")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := asn1.Marshal(attrOwners{
		OID:    oidNuGetServiceIndex,
		Values: []asn1.RawValue{{FullBytes: svcVal}},
	})
	if err != nil {
		t.Fatal(err)
	}
	outer, err := asn1.Marshal([]asn1.RawValue{{FullBytes: a1}, {FullBytes: a2}})
	if err != nil {
		t.Fatal(err)
	}
	return outer
}

func TestArchiveTriage_NuGetSupplyChainHookAndSignatureOwners(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	w1, _ := zw.Create("Contoso.Helper.nuspec")
	_, _ = w1.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2011/10/nuspec.xsd">
  <metadata>
    <id>Contoso.Helper</id>
    <version>1.2.3-beta</version>
    <authors>Trusted Library Author</authors>
    <owners>Trusted Library Author</owners>
  </metadata>
</package>`))

	w2, _ := zw.Create("tools/init.ps1")
	_, _ = w2.Write([]byte(`Write-Output "hook"`))

	w3, _ := zw.Create(".signature.p7s")
	_, _ = w3.Write(buildNuGetTestSignatureDER(t, "untrusted-uploader", "https://api.nuget.org/v3/index.json"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(t.TempDir(), "contoso.helper.1.2.3-beta.nupkg")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	parser := New()
	if !parser.Detect(p) {
		t.Fatal("Detect failed for .nupkg")
	}
	if !parser.DetectPath(p) {
		t.Fatal("DetectPath rejected .nupkg")
	}
	res, err := parser.Parse(p)
	if err != nil {
		t.Fatalf("Parse .nupkg: %v", err)
	}

	var hookEv, sumEv bool
	for _, ev := range res.Events {
		switch ev.EventType {
		case EventArchiveSuspiciousEntry:
			if ev.Extra["entry_name"] == "tools/init.ps1" && ev.Extra["high_risk_reason"] == "nuget_install_script_hook" {
				hookEv = true
				if ev.Extra["package_id"] != "Contoso.Helper" || ev.Extra["nuget_repository_owners"] != "untrusted-uploader" {
					t.Errorf("unexpected hook extra: %+v", ev.Extra)
				}
				if ev.Extra["nuget_owner_author_mismatch"] != "true" {
					t.Errorf("expected nuget_owner_author_mismatch=true, got %+v", ev.Extra)
				}
			}
		case EventArchiveInspected:
			sumEv = true
			if ev.Extra["package_ecosystem"] != "nuget" || ev.Extra["package_version"] != "1.2.3-beta" {
				t.Errorf("unexpected summary extra: %+v", ev.Extra)
			}
			if ev.Extra["nuget_service_index"] != "https://api.nuget.org/v3/index.json" {
				t.Errorf("missing nuget_service_index: %+v", ev.Extra)
			}
			if ev.Extra["nuget_install_hooks"] != "tools/init.ps1" {
				t.Errorf("missing nuget_install_hooks: %+v", ev.Extra)
			}
		}
	}
	if !hookEv || !sumEv {
		t.Fatalf("expected both hook entry and summary event; got hookEv=%t sumEv=%t", hookEv, sumEv)
	}
}
