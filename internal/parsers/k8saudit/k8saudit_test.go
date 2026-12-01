package k8saudit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/parsers"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestMetadata(t *testing.T) {
	p := New()
	if got := p.Name(); got != "k8saudit@1" {
		t.Fatalf("Name() = %q, want %q", got, "k8saudit@1")
	}
	if got := p.ArtifactType(); got != artifactK8sAuditLog {
		t.Fatalf("ArtifactType() = %q, want %q", got, artifactK8sAuditLog)
	}
}

func TestDetectFilenames(t *testing.T) {
	p := New()
	positives := []string{
		"var/log/kubernetes/kube-audit.log",
		"logs/kube_audit_20260615.jsonl",
		"cluster/k8s-audit-export.json",
		"cluster/k8s_audit_events.ndjson",
		"controlplane/apiserver-audit-2026.log.gz",
		"controlplane/kubernetes-audit.json.gz",
		"controlplane/kubernetes_audit.jsonl.gz",
		`C:\evidence\k8s\Kube-Audit-2026.LOG.GZ`,
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"/var/log/audit/audit.log",
		"var/log/audit/audit.log",
		"audit.log",
		"audit.log.1",
		"audit.json",
		"logs/kube-audit.csv",
		"logs/k8s-audit.txt",
		"aws/cloudtrail_2026.json",
		"gcp/cloudaudit_2026.json",
		"azure/activitylog.json",
		"ids/suricata_eve.json",
		"docker/container-json.log",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	singleV1 := []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"RequestResponse","auditID":"00000000-0000-0000-0000-000000000001","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod-app/pods","verb":"create","user":{"username":"ops@example.com","groups":["system:authenticated"]},"sourceIPs":["198.51.100.10"],"stageTimestamp":"2026-06-15T12:00:00.123456Z"}`)
	singleV1Beta1 := []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1beta1","level":"Metadata","auditID":"00000000-0000-0000-0000-000000000002","stage":"ResponseComplete","requestURI":"/api/v1/secrets","verb":"list","stageTimestamp":"2026-06-15T12:01:00Z"}`)
	arrayBOM := []byte("\xef\xbb\xbf[" + string(singleV1) + "]")
	eventList := []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[{"auditID":"00000000-0000-0000-0000-000000000003","stage":"ResponseComplete","verb":"get","requestURI":"/api/v1/namespaces/default/pods/web-01"}]}`)

	var bigNDJSON bytes.Buffer
	for i := 0; i < 40; i++ {
		bigNDJSON.Write(singleV1)
		bigNDJSON.WriteByte('\n')
	}
	gzFull := gzipBytes(t, bigNDJSON.Bytes())
	gzTrunc := gzFull
	if len(gzTrunc) > parsers.SniffLength {
		gzTrunc = gzTrunc[:parsers.SniffLength]
	}

	positives := []struct {
		name string
		data []byte
	}{
		{"single_v1", singleV1},
		{"single_v1beta1", singleV1Beta1},
		{"array_with_bom", arrayBOM},
		{"event_list", eventList},
		{"gzip_full", gzFull},
		{"gzip_truncated_512", gzTrunc},
	}
	for _, tc := range positives {
		if !p.DetectContent(tc.data) {
			t.Errorf("%s: DetectContent = false, want true", tc.name)
		}
		if !p.ConfirmContent(tc.data) {
			t.Errorf("%s: ConfirmContent = false, want true", tc.name)
		}
	}

	negatives := []struct {
		name string
		data []byte
	}{
		{"linux_auditd", []byte(`type=SYSCALL msg=audit(1781524800.123:456): arch=c000003e syscall=59 success=yes exit=0 a0=55a1 items=2 ppid=100 pid=200 uid=0 gid=0 comm="sh" exe="/bin/sh"`)},
		{"aws_cloudtrail", []byte(`{"Records":[{"eventVersion":"1.08","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-06-15T10:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey"}]}`)},
		{"gcp_audit", []byte(`{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","serviceName":"iam.googleapis.com","methodName":"google.iam.admin.v1.CreateServiceAccountKey"},"timestamp":"2026-06-15T10:00:00Z"}`)},
		{"azure_activity", []byte(`{"records":[{"time":"2026-06-15T10:00:00Z","resourceId":"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-01","operationName":"Microsoft.Compute/virtualMachines/runCommand/action","category":"Administrative"}]}`)},
		{"docker_log", []byte(`{"log":"server started\n","stream":"stdout","time":"2026-06-15T10:00:00.123456Z"}`)},
		{"suricata_eve", []byte(`{"timestamp":"2026-06-15T10:00:00.000000+0000","flow_id":12345,"event_type":"alert","src_ip":"192.0.2.10","src_port":51234,"dest_ip":"198.51.100.20","dest_port":443}`)},
		{"velociraptor", []byte(`{"Fqdn":"node-01.example.com","ClientId":"C.0000000000000001","Artifact":"Linux.Sys.Pslist"}`)},
		{"k8s_core_event_not_audit", []byte(`{"kind":"Event","apiVersion":"v1","metadata":{"name":"pod-01.17a","namespace":"default"},"reason":"Scheduled"}`)},
		{"k8s_pod_manifest", []byte(`{"kind":"Pod","apiVersion":"v1","metadata":{"name":"web-01","namespace":"default"},"spec":{"containers":[{"name":"web","image":"nginx:1.25"}]}}`)},
		{"k8s_audit_missing_audit_id", []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","verb":"get","requestURI":"/api/v1/pods"}`)},
		{"k8s_audit_missing_verb", []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"00000000-0000-0000-0000-000000000009","requestURI":"/api/v1/pods"}`)},
		{"binary_nul", []byte("{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\x00\"verb\":\"get\",\"auditID\":\"1\"}")},
		{"plain_text", []byte("not json at all")},
		{"short_input", []byte("{}")},
	}
	for _, tc := range negatives {
		if p.DetectContent(tc.data) {
			t.Errorf("%s: DetectContent = true, want false", tc.name)
		}
		if p.ConfirmContent(tc.data) {
			t.Errorf("%s: ConfirmContent = true, want false", tc.name)
		}
	}
}

func TestParseFormats(t *testing.T) {
	p := New()

	rec1 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"audit-0001","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/prod-app/pods/web-01","verb":"get","user":{"username":"alice@example.com","groups":["system:authenticated","platform-ops"]},"sourceIPs":["198.51.100.14","192.0.2.1"],"userAgent":"kubectl/v1.30.0","objectRef":{"resource":"pods","namespace":"prod-app","name":"web-01","apiVersion":"v1"},"responseStatus":{"code":200},"requestReceivedTimestamp":"2026-06-15T12:00:00.100000Z","stageTimestamp":"2026-06-15T12:00:00.250000Z"}`
	rec2 := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"audit-0002","stage":"RequestReceived","requestURI":"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings","verb":"list","user":{"username":"system:serviceaccount:ci-tools:deployer","groups":["system:serviceaccounts","system:serviceaccounts:ci-tools"]},"sourceIPs":["203.0.113.22"],"userAgent":"ci-agent/2.1","objectRef":{"resource":"clusterrolebindings","apiGroup":"rbac.authorization.k8s.io","apiVersion":"v1"},"requestReceivedTimestamp":"2026-06-15T12:05:00Z"}`

	cases := []struct {
		name string
		file string
		data []byte
	}{
		{"ndjson", "kube-audit.log", []byte(rec1 + "\n" + rec2 + "\n")},
		{"json_array", "k8s-audit.json", []byte("[" + rec1 + "," + rec2 + "]")},
		{"event_list_items", "kubernetes-audit.json", []byte(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[` + rec1 + `,` + rec2 + `]}`)},
		{"gzip_ndjson", "apiserver-audit.log.gz", gzipBytes(t, []byte(rec1+"\n"+rec2+"\n"))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempFile(t, tc.file, tc.data)
			res, err := p.Parse(path)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if len(res.Events) != 2 || len(res.Raw) != 2 {
				t.Fatalf("got %d events / %d raw, want 2/2", len(res.Events), len(res.Raw))
			}

			ev0 := res.Events[0]
			wantTS0 := time.Date(2026, 6, 15, 12, 0, 0, 250000000, time.UTC)
			if !ev0.Timestamp.Equal(wantTS0) {
				t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
			}
			if ev0.Host != "k8s:prod-app" {
				t.Errorf("ev0.Host = %q, want %q", ev0.Host, "k8s:prod-app")
			}
			if ev0.User != "alice@example.com" {
				t.Errorf("ev0.User = %q, want %q", ev0.User, "alice@example.com")
			}
			if ev0.NetworkSource != "198.51.100.14" {
				t.Errorf("ev0.NetworkSource = %q, want %q", ev0.NetworkSource, "198.51.100.14")
			}
			if ev0.EventType != eventK8sAuditEntry || ev0.ArtifactType != artifactK8sAuditLog || ev0.Parser != parserName {
				t.Errorf("ev0 metadata = (%q,%q,%q)", ev0.EventType, ev0.ArtifactType, ev0.Parser)
			}
			wantExtras0 := map[string]string{
				"cloud_provider": "kubernetes",
				"audit_id":       "audit-0001",
				"stage":          "ResponseComplete",
				"verb":           "get",
				"username":       "alice@example.com",
				"user_groups":    "system:authenticated,platform-ops",
				"source_ip":      "198.51.100.14",
				"user_agent":     "kubectl/v1.30.0",
				"resource":       "pods",
				"namespace":      "prod-app",
				"object_name":    "web-01",
				"request_uri":    "/api/v1/namespaces/prod-app/pods/web-01",
				"response_code":  "200",
			}
			for k, want := range wantExtras0 {
				if got := ev0.Extra[k]; got != want {
					t.Errorf("ev0.Extra[%q] = %q, want %q", k, got, want)
				}
			}
			if ev0.Extra["claim_note"] == "" {
				t.Errorf("ev0.Extra[claim_note] is empty")
			}

			ev1 := res.Events[1]
			wantTS1 := time.Date(2026, 6, 15, 12, 5, 0, 0, time.UTC)
			if !ev1.Timestamp.Equal(wantTS1) {
				t.Errorf("ev1.Timestamp = %v, want %v (fallback to requestReceivedTimestamp)", ev1.Timestamp, wantTS1)
			}
			if ev1.Host != "k8s:cluster" {
				t.Errorf("ev1.Host = %q, want %q", ev1.Host, "k8s:cluster")
			}
			if ev1.Extra["api_group"] != "rbac.authorization.k8s.io" {
				t.Errorf("ev1.Extra[api_group] = %q, want rbac.authorization.k8s.io", ev1.Extra["api_group"])
			}
		})
	}
}

func TestSecurityWorkloadRBACExecAndImpersonation(t *testing.T) {
	p := New()

	privPod := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-pod-1","stage":"ResponseComplete",
		"verb":"create","requestURI":"/api/v1/namespaces/kube-system/pods",
		"user":{"username":"ci-bot@example.com","groups":["system:authenticated"]},
		"impersonatedUser":{"username":"system:admin","groups":["system:masters"]},
		"sourceIPs":["192.0.2.55"],"userAgent":"kubectl/v1.30.0",
		"objectRef":{"resource":"pods","namespace":"kube-system","name":"escape-pod"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T13:00:00Z",
		"requestObject":{
			"kind":"Pod","apiVersion":"v1",
			"metadata":{"name":"escape-pod","namespace":"kube-system"},
			"spec":{
				"hostPID":true,"hostNetwork":true,"hostIPC":true,
				"containers":[{"name":"shell","image":"alpine:3.19","securityContext":{"privileged":true}}],
				"volumes":[
					{"name":"host-root","hostPath":{"path":"/"}},
					{"name":"sock","hostPath":{"path":"/var/run/docker.sock"}},
					{"name":"dup-root","hostPath":{"path":"/"}}
				]
			}
		}
	}`

	daemonSet := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-ds-2","stage":"ResponseComplete",
		"verb":"create","requestURI":"/apis/apps/v1/namespaces/kube-system/daemonsets",
		"user":{"username":"deployer@example.com","groups":["system:authenticated"]},
		"sourceIPs":["198.51.100.77"],
		"objectRef":{"resource":"daemonsets","apiGroup":"apps","namespace":"kube-system","name":"node-agent"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T13:01:00Z",
		"requestObject":{
			"kind":"DaemonSet","apiVersion":"apps/v1",
			"spec":{
				"template":{
					"spec":{
						"hostPID":true,
						"initContainers":[{"name":"bootstrap","image":"busybox:1.36","securityContext":{"privileged":true}}],
						"containers":[{"name":"agent","image":"busybox:1.36"}],
						"volumes":[{"name":"host-etc","hostPath":{"path":"/etc"}}]
					}
				}
			}
		}
	}`

	cronJob := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-cj-3","stage":"ResponseComplete",
		"verb":"create","requestURI":"/apis/batch/v1/namespaces/ops/cronjobs",
		"user":{"username":"scheduler@example.com"},
		"sourceIPs":["198.51.100.78"],
		"objectRef":{"resource":"cronjobs","apiGroup":"batch","namespace":"ops","name":"nightly-maint"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T13:01:30Z",
		"requestObject":{
			"kind":"CronJob","apiVersion":"batch/v1",
			"spec":{
				"jobTemplate":{
					"spec":{
						"template":{
							"spec":{
								"hostNetwork":true,
								"containers":[{"name":"maint","image":"alpine:3.19","securityContext":{"privileged":true}}],
								"volumes":[{"name":"host-var","hostPath":{"path":"/var/log"}}]
							}
						}
					}
				}
			}
		}
	}`

	crb := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-rbac-4","stage":"ResponseComplete",
		"verb":"create","requestURI":"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
		"user":{"username":"admin@example.com","groups":["system:masters"]},
		"sourceIPs":["203.0.113.88"],
		"objectRef":{"resource":"clusterrolebindings","apiGroup":"rbac.authorization.k8s.io","name":"escalate-binding"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T13:02:00Z",
		"requestObject":{
			"kind":"ClusterRoleBinding","apiVersion":"rbac.authorization.k8s.io/v1",
			"metadata":{"name":"escalate-binding"},
			"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"cluster-admin"},
			"subjects":[
				{"kind":"ServiceAccount","name":"ci-runner","namespace":"ci-tools"},
				{"kind":"User","name":"ops@example.com"}
			]
		}
	}`

	podExec := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-exec-5","stage":"ResponseStarted",
		"verb":"create","requestURI":"/api/v1/namespaces/prod-app/pods/api-01/exec?command=sh&command=-c&command=cat+%2Fvar%2Frun%2Fsecrets%2Fkubernetes.io%2Fserviceaccount%2Fnamespace&container=api&stdin=true&stdout=true",
		"user":{"username":"dev@example.com","groups":["system:authenticated"]},
		"sourceIPs":["192.0.2.99"],
		"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod-app","name":"api-01"},
		"responseStatus":{"code":101},
		"stageTimestamp":"2026-06-15T13:03:00Z"
	}`

	payload := strings.Join([]string{privPod, daemonSet, cronJob, crb, podExec}, "\n")
	path := writeTempFile(t, "kube-audit-sec.jsonl", []byte(payload))

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 5 {
		t.Fatalf("got %d events, want 5", len(res.Events))
	}

	// 1. Privileged Pod + impersonation + host namespaces + hostPaths
	evPod := res.Events[0]
	if evPod.Extra["impersonated_user"] != "system:admin" {
		t.Errorf("impersonated_user = %q, want system:admin", evPod.Extra["impersonated_user"])
	}
	for _, k := range []string{"pod_privileged", "pod_host_pid", "pod_host_network", "pod_host_ipc"} {
		if evPod.Extra[k] != "true" {
			t.Errorf("pod Extra[%q] = %q, want true", k, evPod.Extra[k])
		}
	}
	if evPod.Extra["host_paths"] != "/,/var/run/docker.sock" {
		t.Errorf("pod host_paths = %q, want %q", evPod.Extra["host_paths"], "/,/var/run/docker.sock")
	}

	// 2. DaemonSet via spec.template.spec + initContainers
	evDS := res.Events[1]
	if evDS.Extra["pod_privileged"] != "true" || evDS.Extra["pod_host_pid"] != "true" {
		t.Errorf("daemonset security flags = priv:%q hostPID:%q", evDS.Extra["pod_privileged"], evDS.Extra["pod_host_pid"])
	}
	if evDS.Extra["pod_host_network"] != "" || evDS.Extra["pod_host_ipc"] != "" {
		t.Errorf("daemonset unexpected flags hostNet:%q hostIPC:%q", evDS.Extra["pod_host_network"], evDS.Extra["pod_host_ipc"])
	}
	if evDS.Extra["host_paths"] != "/etc" {
		t.Errorf("daemonset host_paths = %q, want /etc", evDS.Extra["host_paths"])
	}

	// 3. CronJob via spec.jobTemplate.spec.template.spec
	evCJ := res.Events[2]
	if evCJ.Extra["pod_privileged"] != "true" || evCJ.Extra["pod_host_network"] != "true" || evCJ.Extra["host_paths"] != "/var/log" {
		t.Errorf("cronjob extracted = priv:%q hostNet:%q hostPaths:%q", evCJ.Extra["pod_privileged"], evCJ.Extra["pod_host_network"], evCJ.Extra["host_paths"])
	}

	// 4. ClusterRoleBinding
	evCRB := res.Events[3]
	if evCRB.Host != "k8s:cluster" {
		t.Errorf("CRB Host = %q, want k8s:cluster", evCRB.Host)
	}
	if evCRB.Extra["cluster_role_ref"] != "cluster-admin" {
		t.Errorf("cluster_role_ref = %q, want cluster-admin", evCRB.Extra["cluster_role_ref"])
	}
	if evCRB.Extra["binding_subjects"] != "ServiceAccount:ci-runner,User:ops@example.com" {
		t.Errorf("binding_subjects = %q, want ServiceAccount:ci-runner,User:ops@example.com", evCRB.Extra["binding_subjects"])
	}

	// 5. pods/exec URI command decoding
	evExec := res.Events[4]
	wantCmd := "sh -c cat /var/run/secrets/kubernetes.io/serviceaccount/namespace"
	if evExec.Extra["subresource"] != "exec" {
		t.Errorf("subresource = %q, want exec", evExec.Extra["subresource"])
	}
	if evExec.Extra["exec_command"] != wantCmd {
		t.Errorf("exec_command = %q, want %q", evExec.Extra["exec_command"], wantCmd)
	}
	if evExec.CommandLine != wantCmd {
		t.Errorf("CommandLine = %q, want %q", evExec.CommandLine, wantCmd)
	}
}

func TestZeroSecretLeakage(t *testing.T) {
	p := New()

	canaries := []string{
		"U1VQRVJfU0VDUkVUX0RBVEFfQ0FOQVJZ",     // Secret data base64 value
		"PLAIN_STRINGDATA_CANARY_9911",         // Secret stringData value
		"LAST_APPLIED_SECRET_CANARY_7722",      // Embedded Secret in last-applied-configuration
		"PATCH_SECRET_DATA_CANARY_8833",        // Strategic merge patch data on secrets resource
		"JSON_PATCH_SECRET_CANARY_6644",        // JSON patch value on /data/db_pass
		"TOKEN_REQUEST_CANARY_5566",            // status.token on TokenRequest
		"ENV_DB_PASSWORD_CANARY_4455",          // Pod container EnvVar DB_PASSWORD
		"PRIVATE_KEY_BODY_CANARY_3344",         // PEM private key body
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", // JWT header/payload canary
		"JWT_SIG_CANARY_2233",                  // JWT signature canary
		"BEARER_HEADER_CANARY_1122",            // Bearer token in userAgent
		"EXEC_MYSQL_PASS_CANARY_9090",          // exec command mysql -p<pass>
		"EXEC_URL_PASS_CANARY_8080",            // exec command https://user:pass@host
		"EXEC_BEARER_CANARY_7070",              // exec command Authorization: Bearer <tok>
		"URI_QUERY_TOKEN_CANARY_6060",          // requestURI ?token=...
		"EXEC_ENV_SECRET_CANARY_5050",          // exec command DB_PASSWORD=...
	}

	secretCreate := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-leak-1","stage":"ResponseComplete",
		"verb":"create","requestURI":"/api/v1/namespaces/prod-app/secrets?token=URI_QUERY_TOKEN_CANARY_6060",
		"user":{"username":"ops@example.com"},
		"sourceIPs":["198.51.100.10"],
		"userAgent":"custom-client Authorization: Bearer BEARER_HEADER_CANARY_1122",
		"objectRef":{"resource":"secrets","namespace":"prod-app","name":"app-creds"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T14:00:00Z",
		"requestObject":{
			"kind":"Secret","apiVersion":"v1",
			"metadata":{
				"name":"app-creds","namespace":"prod-app",
				"annotations":{
					"kubectl.kubernetes.io/last-applied-configuration":"{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"data\":{\"nested\":\"LAST_APPLIED_SECRET_CANARY_7722\"}}"
				}
			},
			"type":"Opaque",
			"data":{"db_key":"U1VQRVJfU0VDUkVUX0RBVEFfQ0FOQVJZ"},
			"stringData":{"api_secret":"PLAIN_STRINGDATA_CANARY_9911"}
		},
		"responseObject":{
			"kind":"Secret","apiVersion":"v1",
			"metadata":{"name":"app-creds","namespace":"prod-app"},
			"data":{"db_key":"U1VQRVJfU0VDUkVUX0RBVEFfQ0FOQVJZ"}
		}
	}`

	// Patch on secrets without repeating "kind":"Secret" in requestObject.
	secretPatch := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-leak-2","stage":"ResponseComplete",
		"verb":"patch","requestURI":"/api/v1/namespaces/prod-app/secrets/app-creds",
		"user":{"username":"ops@example.com"},
		"sourceIPs":["198.51.100.10"],
		"objectRef":{"resource":"secrets","namespace":"prod-app","name":"app-creds"},
		"responseStatus":{"code":200},
		"stageTimestamp":"2026-06-15T14:01:00Z",
		"requestObject":{
			"data":{"tls.key":"PATCH_SECRET_DATA_CANARY_8833"},
			"ops":[{"op":"replace","path":"/data/db_pass","value":"JSON_PATCH_SECRET_CANARY_6644"}]
		}
	}`

	// TokenRequest + PEM + JWT + Pod EnvVar secret
	tokenAndPod := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-leak-3","stage":"ResponseComplete",
		"verb":"create","requestURI":"/api/v1/namespaces/prod-app/serviceaccounts/app/token",
		"user":{"username":"kubelet@example.com"},
		"sourceIPs":["192.0.2.44"],
		"objectRef":{"resource":"serviceaccounts","subresource":"token","namespace":"prod-app","name":"app"},
		"responseStatus":{"code":201},
		"stageTimestamp":"2026-06-15T14:02:00Z",
		"requestObject":{
			"kind":"Pod","apiVersion":"v1",
			"spec":{
				"containers":[{
					"name":"app",
					"env":[
						{"name":"APP_MODE","value":"production"},
						{"name":"DB_PASSWORD","value":"ENV_DB_PASSWORD_CANARY_4455"}
					]
				}]
			},
			"privateKey":"-----BEGIN RSA PRIVATE KEY-----\nPRIVATE_KEY_BODY_CANARY_3344\n-----END RSA PRIVATE KEY-----"
		},
		"responseObject":{
			"kind":"TokenRequest","apiVersion":"authentication.k8s.io/v1",
			"status":{
				"token":"TOKEN_REQUEST_CANARY_5566",
				"jwt":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeXN0ZW06c2EifQ.JWT_SIG_CANARY_2233"
			}
		}
	}`

	// pods/exec carrying multiple command-line secret shapes
	execSecrets := `{
		"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"sec-leak-4","stage":"ResponseStarted",
		"verb":"create",
		"requestURI":"/api/v1/namespaces/prod-app/pods/db-01/exec?command=sh&command=-c&command=mysql+-u+root+-pEXEC_MYSQL_PASS_CANARY_9090+%26%26+curl+-H+%22Authorization%3A+Bearer+EXEC_BEARER_CANARY_7070%22+https%3A%2F%2Fadmin%3AEXEC_URL_PASS_CANARY_8080%40api.example.com%2Fv1+%26%26+export+DB_PASSWORD%3DEXEC_ENV_SECRET_CANARY_5050&container=db",
		"user":{"username":"ops@example.com"},
		"sourceIPs":["203.0.113.19"],
		"objectRef":{"resource":"pods","subresource":"exec","namespace":"prod-app","name":"db-01"},
		"responseStatus":{"code":101},
		"stageTimestamp":"2026-06-15T14:03:00Z"
	}`

	path := writeTempFile(t, "k8s-audit-secrets.jsonl", []byte(strings.Join([]string{
		secretCreate, secretPatch, tokenAndPod, execSecrets,
	}, "\n")))

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 4 || len(res.Raw) != 4 {
		t.Fatalf("got %d events / %d raw, want 4/4", len(res.Events), len(res.Raw))
	}

	// Verify ZERO canary leakage across all Events (Extra, CommandLine, full JSON) and all RawEvidence.
	for i := range res.Events {
		evJSON, merr := json.Marshal(res.Events[i])
		if merr != nil {
			t.Fatalf("marshal event %d: %v", i, merr)
		}
		evStr := string(evJSON)
		rawStr := res.Raw[i].Raw
		for _, canary := range canaries {
			if strings.Contains(evStr, canary) {
				t.Errorf("event[%d] leaked secret canary %q in %s", i, canary, evStr)
			}
			if strings.Contains(rawStr, canary) {
				t.Errorf("raw[%d] leaked secret canary %q in %s", i, canary, rawStr)
			}
		}
	}

	// Ensure benign fields were preserved alongside redaction.
	if res.Events[0].Extra["object_name"] != "app-creds" || res.Events[0].Extra["resource"] != "secrets" {
		t.Errorf("benign secret metadata lost: %+v", res.Events[0].Extra)
	}
	if !strings.Contains(res.Raw[2].Raw, `"production"`) {
		t.Errorf("benign env var APP_MODE=production should be preserved in raw: %s", res.Raw[2].Raw)
	}
	if res.Events[3].CommandLine == "" || !strings.Contains(res.Events[3].CommandLine, "mysql -u root") {
		t.Errorf("redacted exec command lost command skeleton: %q", res.Events[3].CommandLine)
	}
}

func TestStreamingCoverageInvariantsAndEdgeCases(t *testing.T) {
	p := New()

	// Build 300 valid dated records, 5 valid undated records, and 3 unmapped JSON objects
	// to exercise multi-batch flushing (batchEvents=256) and coverage accounting.
	var buf bytes.Buffer
	const validDated = 300
	const validUndated = 5
	const unmappedCount = 3

	for i := 0; i < validDated; i++ {
		fmt.Fprintf(&buf, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"batch-%04d","stage":"ResponseComplete","verb":"get","requestURI":"/api/v1/namespaces/prod/pods/p-%d","user":{"username":"svc@example.com"},"sourceIPs":["192.0.2.10"],"objectRef":{"resource":"pods","namespace":"prod","name":"p-%d"},"responseStatus":{"code":200},"stageTimestamp":"2026-06-15T15:00:%02d.%03dZ"}`+"\n", i, i, i, i%60, i)
	}
	for i := 0; i < validUndated; i++ {
		fmt.Fprintf(&buf, `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"undated-%02d","stage":"ResponseComplete","verb":"list","requestURI":"/api/v1/pods","user":{"username":"svc@example.com"}}`+"\n", i)
	}
	buf.WriteString("{}\n")
	buf.WriteString(`{"not_an_audit_event":true}` + "\n")
	buf.WriteString(`{"kind":"Pod","apiVersion":"v1","metadata":{"name":"ignored"}}` + "\n")

	path := writeTempFile(t, "kube-audit-stream.jsonl", buf.Bytes())

	var received, undated, batches int
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		batches++
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch %d event/raw mismatch: %d vs %d", batches, len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("batch %d[%d] source ref mismatch: %q vs %q", batches, i, ev.SourceReference, batch.Raw[i].SourceReference)
			}
			if ev.Timestamp.IsZero() {
				undated++
			}
		}
		received += len(batch.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if batches < 2 {
		t.Errorf("expected multiple batches for %d events, got %d", validDated+validUndated, batches)
	}

	// Verify exact isolate_stream.go invariants.
	if cov == nil || cov.EmittedEvents == nil {
		t.Fatalf("expected non-nil coverage and EmittedEvents")
	}
	emitted := *cov.EmittedEvents
	wantMapped := validDated + validUndated
	wantTotal := wantMapped + unmappedCount

	if emitted != received {
		t.Errorf("emitted (%d) != received (%d)", emitted, received)
	}
	if emitted < cov.Mapped {
		t.Errorf("emitted (%d) < cov.Mapped (%d)", emitted, cov.Mapped)
	}
	if cov.Mapped != wantMapped {
		t.Errorf("cov.Mapped = %d, want %d", cov.Mapped, wantMapped)
	}
	if cov.Unmapped != unmappedCount {
		t.Errorf("cov.Unmapped = %d, want %d", cov.Unmapped, unmappedCount)
	}
	if cov.Mapped+cov.Unmapped != cov.RecordsRead || cov.RecordsRead != wantTotal {
		t.Errorf("RecordsRead invariant failed: Mapped=%d Unmapped=%d RecordsRead=%d want=%d", cov.Mapped, cov.Unmapped, cov.RecordsRead, wantTotal)
	}
	if cov.Undated != undated || cov.Undated != validUndated {
		t.Errorf("cov.Undated = %d, undated = %d, want %d", cov.Undated, undated, validUndated)
	}
	if cov.RecordsFailed != 0 || cov.LimitReached {
		t.Errorf("unexpected failure/limit flags: RecordsFailed=%d LimitReached=%v", cov.RecordsFailed, cov.LimitReached)
	}

	// Empty file returns clean zero coverage.
	emptyPath := writeTempFile(t, "kube-audit-empty.log", nil)
	emptyCov, err := p.ParseStream(context.Background(), emptyPath, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("sink should not be called on empty file")
		return nil
	})
	if err != nil || emptyCov == nil || emptyCov.RecordsRead != 0 || *emptyCov.EmittedEvents != 0 {
		t.Errorf("empty file result = (%+v, %v)", emptyCov, err)
	}

	// Sink error propagation stops streaming immediately.
	sinkErr := errors.New("stop-now")
	sinkCalls := 0
	_, err = p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		sinkCalls++
		return sinkErr
	})
	if !errors.Is(err, sinkErr) || sinkCalls != 1 {
		t.Errorf("sink error test: err=%v sinkCalls=%d, want stop-now and 1", err, sinkCalls)
	}

	// Context cancellation stops streaming.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.ParseStream(cctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context err = %v, want context.Canceled", err)
	}

	// Nil sink returns error.
	if _, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, nil); err == nil {
		t.Errorf("nil sink returned nil error")
	}

	// Malformed JSON reports RecordsFailed and error.
	badPath := writeTempFile(t, "kube-audit-bad.json", []byte(`{"kind":"Event","apiVersion":"audit.k8s.io/v1",`))
	badCov, err := p.ParseStream(context.Background(), badPath, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil })
	if err == nil || badCov == nil || badCov.RecordsFailed == 0 {
		t.Errorf("malformed json: cov=%+v err=%v", badCov, err)
	}

	// ParseWithContext matches Parse.
	res1, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	res2, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "var/log/kubernetes/kube-audit.log"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res1.Events) != len(res2.Events) || len(res1.Events) != wantMapped {
		t.Errorf("Parse (%d) vs ParseWithContext (%d), want %d", len(res1.Events), len(res2.Events), wantMapped)
	}
}
