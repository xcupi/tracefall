package softether

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func syntheticCertBase64(t *testing.T, cn string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	for _, path := range []string{
		"Program Files/SoftEther VPN Server/vpn_server.config",
		"vpn_bridge.config",
		"VPN_CLIENT.CONFIG",
		"ProgramData/relay/custom.cfg",
	} {
		if !p.Detect(path) {
			t.Errorf("Detect(%q) = false, want true", path)
		}
	}
	for _, path := range []string{"config.ini", "vpn.conf", "server.json"} {
		if p.Detect(path) {
			t.Errorf("Detect(%q) = true, want false", path)
		}
	}

	goodHeader := []byte("# Software Configuration File\r\n# ---------------------------\r\ndeclare root\r\n{\r\n}\r\n")
	if !p.ConfirmContent(goodHeader) {
		t.Error("ConfirmContent rejected valid SoftEther header")
	}
	for name, bad := range map[string][]byte{
		"generic cfg": []byte("[section]\nkey=value\n"),
		"binary":      {0x00, 0x01, 0x02, '#', ' ', 'S'},
		"empty":       nil,
	} {
		if p.ConfirmContent(bad) {
			t.Errorf("ConfirmContent accepted %s", name)
		}
	}
}

func TestParseCascadeConfig(t *testing.T) {
	certB64 := syntheticCertBase64(t, "relay-node.example.invalid")
	cfg := `# Software Configuration File
# ---------------------------

declare root
{
	declare VirtualHUB
	{
		declare DEFAULT
		{
			declare CascadeList
			{
				declare Cascade0
				{
					byte ServerCert ` + certB64 + `
					declare ClientAuth
					{
						uint AuthType 2
						string Username relay_svc
						byte HashedPassword AAAAAAAAAAAAAAAAAAAAAAAAAAAA
					}
					declare ClientOption
					{
						string Hostname 203.0.113.55
						string HubName RELAYHUB
						uint Port 443
					}
				}
				declare Cascade1
				{
					string Hostname 198.51.100.10
					string HubName BACKUP
					uint Port 5555
					string Username backup_ops
					string ServerCert CN=backup-relay.example.invalid,O=Example
					string VirtualHostIp 192.0.2.1
					string VirtualHostMacAddress 5E-00-53-01-02-03
				}
			}
			declare SecureNAT
			{
				declare VirtualHost
				{
					string VirtualHostIp 198.51.100.1
					string VirtualHostMacAddress 5E-00-53-AA-BB-CC
				}
			}
		}
	}
}
`
	dir := t.TempDir()
	fp := filepath.Join(dir, "vpn_bridge.config")
	if err := os.WriteFile(fp, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "ProgramData/SoftEther/vpn_bridge.config"})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got events=%d raw=%d, want 2/2", len(res.Events), len(res.Raw))
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventSoftEtherCascadeConfig || e0.ArtifactType != model.ArtifactSoftEtherConfig {
		t.Fatalf("unexpected e0 types: %q / %q", e0.EventType, e0.ArtifactType)
	}
	if e0.NetworkDest != "203.0.113.55" || e0.NetworkDestPort != 443 || e0.User != "relay_svc" {
		t.Errorf("unexpected e0 network/user: dest=%q port=%d user=%q", e0.NetworkDest, e0.NetworkDestPort, e0.User)
	}
	if e0.Extra["hub_name"] != "RELAYHUB" || e0.Extra["server_cert_cn"] != "relay-node.example.invalid" ||
		e0.Extra["virtual_host_ip"] != "198.51.100.1" || e0.Extra["virtual_host_mac"] != "5E-00-53-AA-BB-CC" {
		t.Errorf("unexpected e0 extra: %+v", e0.Extra)
	}

	e1 := res.Events[1]
	if e1.NetworkDest != "198.51.100.10" || e1.NetworkDestPort != 5555 || e1.User != "backup_ops" {
		t.Errorf("unexpected e1 network/user: dest=%q port=%d user=%q", e1.NetworkDest, e1.NetworkDestPort, e1.User)
	}
	if e1.Extra["server_cert_cn"] != "backup-relay.example.invalid" || e1.Extra["virtual_host_ip"] != "192.0.2.1" || e1.Extra["virtual_host_mac"] != "5E-00-53-01-02-03" {
		t.Errorf("unexpected e1 extra: %+v", e1.Extra)
	}
	if e0.ComputeDedupHash() == e1.ComputeDedupHash() {
		t.Error("distinct cascades collapsed to same dedup hash")
	}
}
