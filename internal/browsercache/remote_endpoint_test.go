package browsercache

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildPickleEndpoint(ip string, port uint32) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(ip)))
	buf.WriteString(ip)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	_ = binary.Write(&buf, binary.LittleEndian, port)
	return buf.Bytes()
}

func TestParseChromiumRemoteEndpoint(t *testing.T) {
	t.Run("ipv4_with_padding", func(t *testing.T) {
		// "198.51.100.42" is 13 bytes -> 3 NUL alignment bytes before port 8080.
		tail := append([]byte{0x00, 0x00, 0x00, 0x00}, buildPickleEndpoint("198.51.100.42", 8080)...)
		ip, port, ok := parseChromiumRemoteEndpoint(tail)
		if !ok || ip != "198.51.100.42" || port != 8080 {
			t.Fatalf("got (%q, %d, %v), want (198.51.100.42, 8080, true)", ip, port, ok)
		}
	})

	t.Run("ipv6_literal", func(t *testing.T) {
		tail := buildPickleEndpoint("2001:db8::42", 443)
		ip, port, ok := parseChromiumRemoteEndpoint(tail)
		if !ok || ip != "2001:db8::42" || port != 443 {
			t.Fatalf("got (%q, %d, %v), want (2001:db8::42, 443, true)", ip, port, ok)
		}
	})

	t.Run("invalid_port_or_non_ip_rejected", func(t *testing.T) {
		if ip, port, ok := parseChromiumRemoteEndpoint(buildPickleEndpoint("198.51.100.42", 0)); ok {
			t.Errorf("port 0 should be rejected, got (%q, %d)", ip, port)
		}
		if ip, port, ok := parseChromiumRemoteEndpoint(buildPickleEndpoint("not-an-ip-host", 80)); ok {
			t.Errorf("hostname should be rejected, got (%q, %d)", ip, port)
		}
		if _, _, ok := parseChromiumRemoteEndpoint([]byte{1, 2, 3}); ok {
			t.Errorf("short buffer should be rejected")
		}
	})
}
