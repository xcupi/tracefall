package pcap

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

const (
	sshMsgKexInit     = 20
	maxSSHBannerBytes = 256
)

// inspectSSH extracts SSH-2.0 / SSH-1.99 identification banners and computes
// Salesforce HASSH (client) / HASSHServer (server) MD5 fingerprints from
// SSH_MSG_KEXINIT (RFC 4253 section 7.1) payloads.
func (a *analyzer) inspectSSH(f *flow, toServer bool, p []byte) {
	if len(p) == 0 || f.conv == nil {
		return
	}
	// Check for ASCII SSH banner at the start of a segment.
	if bytes.HasPrefix(p, []byte("SSH-")) {
		end := bytes.IndexByte(p, '\n')
		line := p
		if end >= 0 {
			line = p[:end]
		}
		banner := strings.TrimRight(string(line), "\r\n ")
		if len(banner) > maxSSHBannerBytes {
			banner = banner[:maxSSHBannerBytes]
		}
		if len(banner) >= 7 {
			f.isSSH = true
			if f.conv.Application == "" {
				f.conv.Application = "ssh"
			}
			if toServer {
				if f.conv.SSHClientBanner == "" {
					f.conv.SSHClientBanner = banner
				}
			} else {
				if f.conv.SSHServerBanner == "" {
					f.conv.SSHServerBanner = banner
				}
			}
			// A TCP segment may pack both the banner and the KEXINIT packet together.
			if end >= 0 && end+1 < len(p) {
				p = p[end+1:]
			} else {
				return
			}
		}
	}

	if !f.isSSH {
		return
	}
	if toServer && f.conv.HASSH != "" {
		return
	}
	if !toServer && f.conv.HASSHServer != "" {
		return
	}

	if hash, ok := parseSSHKexInitHASSH(p, toServer); ok {
		if toServer {
			f.conv.HASSH = hash
		} else {
			f.conv.HASSHServer = hash
		}
	}
}

// parseSSHKexInitHASSH parses an SSH binary packet containing SSH_MSG_KEXINIT
// (type 20) and returns the MD5 hex HASSH (isClient=true) or HASSHServer
// (isClient=false) fingerprint.
func parseSSHKexInitHASSH(p []byte, isClient bool) (string, bool) {
	// Binary packet: uint32 packet_length, byte padding_length, byte msg_code (20), 16-byte cookie.
	if len(p) < 22 {
		return "", false
	}
	pktLen := binary.BigEndian.Uint32(p[0:4])
	if pktLen < 18 || pktLen > 65536 {
		return "", false
	}
	if p[5] != sshMsgKexInit {
		return "", false
	}

	end := 4 + int(pktLen)
	if end > len(p) {
		end = len(p)
	}
	padLen := int(p[4])
	if end-padLen > 22 {
		end -= padLen
	}
	b := p[22:end] // skip 4-byte len + 1-byte pad + 1-byte code + 16-byte cookie

	// Read the 8 algorithm name-lists needed for HASSH / HASSHServer:
	// 0: kex_algorithms
	// 1: server_host_key_algorithms
	// 2: encryption_algorithms_client_to_server
	// 3: encryption_algorithms_server_to_client
	// 4: mac_algorithms_client_to_server
	// 5: mac_algorithms_server_to_client
	// 6: compression_algorithms_client_to_server
	// 7: compression_algorithms_server_to_client
	var lists [8]string
	for i := 0; i < 8; i++ {
		if len(b) < 4 {
			return "", false
		}
		n := int(binary.BigEndian.Uint32(b[0:4]))
		if n < 0 || n > 16384 || len(b) < 4+n {
			return "", false
		}
		lists[i] = string(b[4 : 4+n])
		b = b[4+n:]
	}

	var raw string
	if isClient {
		raw = lists[0] + ";" + lists[2] + ";" + lists[4] + ";" + lists[6]
	} else {
		raw = lists[0] + ";" + lists[3] + ";" + lists[5] + ";" + lists[7]
	}
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:]), true
}
