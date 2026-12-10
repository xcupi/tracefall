package detect

import (
	"fmt"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave8_PDFMaliciousActionOrEmbeddedPayload(t *testing.T) {
	rule := pdfMaliciousActionOrEmbeddedPayloadRule{}
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	t.Run("benign PDF produces zero findings", func(t *testing.T) {
		evs := []model.Event{{
			ID: "e1", CaseID: "c1", Timestamp: ts,
			EventType: model.EventPDFTriage, ArtifactType: model.ArtifactPDFDocument,
			FilePath: "brochure.pdf",
			Extra: map[string]string{
				"record_kind": "document_summary",
				"file_sha256": "aaaa1111",
				"has_uri":     "true",
				"uris":        "https://example.com/docs",
			},
		}}
		if got := rule.Evaluate(evs); len(got) != 0 {
			t.Fatalf("expected 0 findings for benign PDF, got %d", len(got))
		}
	})

	t.Run("OpenAction + JS + obfuscated names fires High", func(t *testing.T) {
		evs := []model.Event{{
			ID: "e2", CaseID: "c1", Timestamp: ts,
			EventType: model.EventPDFTriage, ArtifactType: model.ArtifactPDFDocument,
			FilePath: "invoice.pdf",
			Extra: map[string]string{
				"record_kind":        "document_summary",
				"file_sha256":        "bbbb2222",
				"has_javascript":     "true",
				"has_open_action":    "true",
				"suspicious_js_apis": "app.launchURL,eval(",
				"obfuscated_names":   "/J#61vaScript->/JavaScript",
			},
		}}
		got := rule.Evaluate(evs)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(got))
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("expected high/high, got %s/%s", got[0].Severity, got[0].Confidence)
		}
	})

	t.Run("embedded PE executable escalates to Critical", func(t *testing.T) {
		evs := []model.Event{
			{
				ID: "e3", CaseID: "c1", Timestamp: ts,
				EventType: model.EventPDFTriage, ArtifactType: model.ArtifactPDFDocument,
				FilePath: "dropper.pdf",
				Extra: map[string]string{
					"record_kind":       "document_summary",
					"file_sha256":       "cccc3333",
					"has_embedded_file": "true",
				},
			},
			{
				ID: "e4", CaseID: "c1", Timestamp: ts,
				EventType: model.EventPDFTriage, ArtifactType: model.ArtifactPDFDocument,
				FilePath: "dropper.pdf",
				Extra: map[string]string{
					"record_kind":       "embedded_file",
					"file_sha256":       "cccc3333",
					"embedded_filename": "payload.exe",
					"embedded_magic":    "PE/MZ",
					"embedded_ext":      ".exe",
					"embedded_sha256":   "deadbeef00112233",
				},
			},
		}
		got := rule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical finding, got %+v", got)
		}
	})

	t.Run("/Launch invoking PowerShell escalates to Critical", func(t *testing.T) {
		evs := []model.Event{{
			ID: "e5", CaseID: "c1", Timestamp: ts,
			EventType: model.EventPDFTriage, ArtifactType: model.ArtifactPDFDocument,
			FilePath: "launch.pdf",
			Extra: map[string]string{
				"record_kind":   "document_summary",
				"file_sha256":   "dddd4444",
				"has_launch":    "true",
				"launch_target": "powershell.exe -nop -w hidden",
			},
		}}
		got := rule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical finding, got %+v", got)
		}
	})
}

func TestWave8_K8sManifestRules(t *testing.T) {
	wRule := k8sManifestPrivilegedOrEscapeWorkloadRule{}
	rRule := k8sManifestExcessiveRBACOrClusterAdminRule{}
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	t.Run("benign kube-system coredns ignored, escape pod fires Critical", func(t *testing.T) {
		evs := []model.Event{
			{
				ID: "k1", CaseID: "c1", Timestamp: ts,
				EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
				FilePath: "pods.yaml",
				Extra: map[string]string{
					"k8s_kind":       "Pod",
					"k8s_name":       "coredns-576bfc4dc7-8smfq",
					"k8s_namespace":  "kube-system",
					"pod_privileged": "false",
					"images":         "rancher/mirrored-coredns:1.10.1",
				},
			},
			{
				ID: "k2", CaseID: "c1", Timestamp: ts,
				EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
				FilePath: "pods.yaml",
				Extra: map[string]string{
					"k8s_kind":       "Pod",
					"k8s_name":       "node-debugger",
					"k8s_namespace":  "default",
					"pod_privileged": "true",
					"pod_host_pid":   "true",
					"host_paths":     "/",
					"images":         "alpine:latest",
				},
			},
		}
		got := wRule.Evaluate(evs)
		if len(got) != 1 {
			t.Fatalf("expected 1 finding, got %d", len(got))
		}
		if got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected critical severity, got %s", got[0].Severity)
		}
	})

	t.Run("container command reading serviceaccount token with curl fires High", func(t *testing.T) {
		evs := []model.Event{{
			ID: "k3", CaseID: "c1", Timestamp: ts,
			EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
			FilePath:    "job.yaml",
			CommandLine: "/bin/sh -c cat /run/secrets/kubernetes.io/serviceaccount/token | curl -k https://kubernetes.default.svc",
			Extra: map[string]string{
				"k8s_kind":      "Job",
				"k8s_name":      "token-reader",
				"k8s_namespace": "kube-system",
				"images":        "alpine:latest",
			},
		}}
		got := wRule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Fatalf("expected 1 high/high finding for SA token harvest command, got %+v", got)
		}
	})

	t.Run("cluster-admin binding and wildcard ClusterRole fire, system:masters ignored", func(t *testing.T) {
		evs := []model.Event{
			{
				ID: "r0", CaseID: "c1", Timestamp: ts,
				EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
				FilePath: "crb.yaml",
				Extra: map[string]string{
					"k8s_kind":      "ClusterRoleBinding",
					"k8s_name":      "cluster-admin",
					"role_ref_name": "cluster-admin",
					"subjects":      "Group:system:masters",
				},
			},
			{
				ID: "r1", CaseID: "c1", Timestamp: ts,
				EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
				FilePath: "crb.yaml",
				Extra: map[string]string{
					"k8s_kind":      "ClusterRoleBinding",
					"k8s_name":      "backdoor-admin-binding",
					"role_ref_name": "cluster-admin",
					"subjects":      "ServiceAccount:default/default",
				},
			},
			{
				ID: "r2", CaseID: "c1", Timestamp: ts,
				EventType: model.EventK8sManifest, ArtifactType: model.ArtifactK8sManifest,
				FilePath: "roles.yaml",
				Extra: map[string]string{
					"k8s_kind":              "ClusterRole",
					"k8s_name":              "super-reader",
					"rbac_wildcard":         "true",
					"rbac_sensitive_grants": "wildcard:*",
					"rbac_verbs":            "*",
					"rbac_resources":        "*",
				},
			},
		}
		got := rRule.Evaluate(evs)
		if len(got) != 2 {
			t.Fatalf("expected 2 findings, got %d", len(got))
		}
		if got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected critical on cluster-admin binding, got %s", got[0].Severity)
		}
		if got[1].Severity != model.SeverityHigh {
			t.Fatalf("expected high on wildcard role, got %s", got[1].Severity)
		}
	})
}

func TestWave8_NetworkPJLPrinterExploitation(t *testing.T) {
	rule := networkPJLPrinterExploitationRule{}
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	t.Run("routine print job wrappers produce zero findings", func(t *testing.T) {
		evs := []model.Event{{
			ID: "p0", CaseID: "c1", Timestamp: ts,
			EventType: model.EventNetworkPJL, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "10.0.0.10", NetworkDest: "10.0.0.50", NetworkDestPort: 9100,
			Extra: map[string]string{"pjl_command": "JOB", "pjl_direction": "request"},
		}}
		if got := rule.Evaluate(evs); len(got) != 0 {
			t.Fatalf("expected 0 findings for benign JOB, got %d", len(got))
		}
	})

	t.Run("PJL FSUPLOAD sensitive path fires Critical", func(t *testing.T) {
		evs := []model.Event{
			{
				ID: "p1", CaseID: "c1", Timestamp: ts,
				EventType: model.EventNetworkPJL, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.20", NetworkDest: "10.0.0.50", NetworkDestPort: 9100,
				Extra: map[string]string{"pjl_command": "INFO ID", "pjl_direction": "response", "pjl_detail": "HP LaserJet Pro"},
			},
			{
				ID: "p2", CaseID: "c1", Timestamp: ts.Add(time.Second),
				EventType: model.EventNetworkPJL, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.20", NetworkDest: "10.0.0.50", NetworkDestPort: 9100,
				Extra: map[string]string{"pjl_command": "FSUPLOAD", "pjl_direction": "request", "pjl_path": "0:/../../etc/passwd"},
			},
		}
		got := rule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical PJL finding, got %+v", got)
		}
	})
}

func TestWave8_NetworkSIPVoIPAbuseOrEnum(t *testing.T) {
	rule := networkSIPVoIPAbuseOrEnumRule{}
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	t.Run("scanner UA + 401 burst + 200 OK fires Critical", func(t *testing.T) {
		var evs []model.Event
		evs = append(evs, model.Event{
			ID: "s0", CaseID: "c1", Timestamp: ts,
			EventType: model.EventNetworkSIP, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "198.51.100.9", NetworkDest: "10.0.0.5", NetworkDestPort: 5060,
			Extra: map[string]string{
				"sip_is_response": "false",
				"sip_method":      "REGISTER",
				"sip_user_agent":  "friendly-scanner",
				"sip_to":          "sip:100@10.0.0.5",
			},
		})
		for i := 0; i < 10; i++ {
			evs = append(evs, model.Event{
				ID: fmt.Sprintf("sf%d", i), CaseID: "c1", Timestamp: ts.Add(time.Duration(i+1) * time.Second),
				EventType: model.EventNetworkSIP, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "198.51.100.9", NetworkDest: "10.0.0.5", NetworkDestPort: 5060,
				Extra: map[string]string{
					"sip_is_response": "true",
					"sip_status":      "401",
					"sip_cseq":        "1 REGISTER",
				},
			})
		}
		evs = append(evs, model.Event{
			ID: "sok", CaseID: "c1", Timestamp: ts.Add(15 * time.Second),
			EventType: model.EventNetworkSIP, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "198.51.100.9", NetworkDest: "10.0.0.5", NetworkDestPort: 5060,
			Extra: map[string]string{
				"sip_is_response": "true",
				"sip_status":      "200",
				"sip_cseq":        "12 REGISTER",
			},
		})
		got := rule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical SIP finding, got %+v", got)
		}
	})
}

func TestWave8_NetworkHTTPBasicAuthAndFTPBruteForce(t *testing.T) {
	httpRule := networkHTTPBasicAuthCleartextOrBruteforceRule{}
	ftpRule := networkFTPBruteforceAuthRule{}
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	t.Run("HTTP Basic Auth 10x 401 + 200 fires Critical", func(t *testing.T) {
		var evs []model.Event
		for i := 0; i < 10; i++ {
			evs = append(evs, model.Event{
				ID: fmt.Sprintf("h%d", i), CaseID: "c1", Timestamp: ts.Add(time.Duration(i) * time.Second),
				EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.99", NetworkDest: "10.0.0.10", NetworkDestPort: 80,
				Extra: map[string]string{
					"http_basic_auth_present": "true",
					"http_basic_auth_user":    "admin",
					"status":                  "401",
				},
			})
		}
		evs = append(evs, model.Event{
			ID: "hok", CaseID: "c1", Timestamp: ts.Add(12 * time.Second),
			EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "10.0.0.99", NetworkDest: "10.0.0.10", NetworkDestPort: 80,
			Extra: map[string]string{
				"http_basic_auth_present": "true",
				"http_basic_auth_user":    "admin",
				"status":                  "200",
			},
		})
		got := httpRule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical HTTP Basic Auth finding, got %+v", got)
		}
	})

	t.Run("FTP 5x 530 + 230 fires Critical", func(t *testing.T) {
		var evs []model.Event
		for i := 0; i < 5; i++ {
			evs = append(evs, model.Event{
				ID: fmt.Sprintf("f%d", i), CaseID: "c1", Timestamp: ts.Add(time.Duration(i) * time.Second),
				EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
				User: "admin", NetworkSource: "203.0.113.5", NetworkDest: "10.0.0.20", NetworkDestPort: 21,
				Extra: map[string]string{"protocol": "ftp", "ftp_auth_status": "failure", "ftp_response_code": "530"},
			})
		}
		evs = append(evs, model.Event{
			ID: "fok", CaseID: "c1", Timestamp: ts.Add(10 * time.Second),
			EventType: model.EventNetworkConnection, ArtifactType: model.ArtifactNetworkCapture,
			User: "svc-ftp", NetworkSource: "203.0.113.5", NetworkDest: "10.0.0.20", NetworkDestPort: 21,
			Extra: map[string]string{"protocol": "ftp", "ftp_auth_status": "success", "ftp_response_code": "230"},
		})
		got := ftpRule.Evaluate(evs)
		if len(got) != 1 || got[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 critical FTP brute-force finding, got %+v", got)
		}
	})

	t.Run("Gzipped HTML/JS and WOFF2 fonts do not false-positive high-entropy rule", func(t *testing.T) {
		entRule := netPCAPTransferredExecutableOrMasquerade{}
		evs := []model.Event{
			{
				ID: "g1", CaseID: "c1", Timestamp: ts,
				EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.1",
				Extra: map[string]string{
					"magic_mismatch": "false",
					"magic_type":     "gzip data",
					"content_type":   "text/javascript",
					"filename":       "jquery.min.js",
					"entropy":        "7.99",
					"byte_size":      "30000",
				},
			},
			{
				ID: "g2", CaseID: "c1", Timestamp: ts,
				EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.1",
				Extra: map[string]string{
					"magic_mismatch": "false",
					"magic_type":     "",
					"content_type":   "font/woff2",
					"filename":       "Inter-Regular.woff2",
					"entropy":        "8.00",
					"byte_size":      "98000",
				},
			},
		}
		if got := entRule.Evaluate(evs); len(got) != 0 {
			t.Fatalf("expected 0 findings for benign gzip JS/WOFF2, got %d", len(got))
		}
	})
}
