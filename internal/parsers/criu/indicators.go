package criu

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

var (
	ghostPathRe = regexp.MustCompile(`(?:/tmp/|/dev/shm/|/var/tmp/)[a-zA-Z0-9._/@+%-]{1,256}(?:\s*\(deleted\))?`)

	stratumURLRe = regexp.MustCompile(`(?i)\bstratum(?:2)?\+(?:tcp|ssl|tls)://([a-zA-Z0-9._-]+):(\d{1,5})(?:/[^\s"'<>]*)?`)
	ipPortRe     = regexp.MustCompile(`\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}):(\d{1,5})\b`)
	poolDomainRe = regexp.MustCompile(`(?i)\b([a-z0-9.-]*(?:pool|stratum|monero|xmr|minexmr|supportxmr|nanopool|f2pool|herominers|hashvault|2miners|nicehash|moneroocean)[a-z0-9.-]*\.[a-z]{2,12}):(\d{1,5})\b`)

	// Cryptocurrency wallets:
	// - Monero standard (95 chars starting with 4 or 8) or integrated (106 chars).
	moneroWalletRe = regexp.MustCompile(`\b([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?)\b`)
	// - Bitcoin Bech32 (bc1...).
	btcBech32WalletRe = regexp.MustCompile(`\b(bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,59})\b`)
	// - Ethereum 0x... (only emitted when mining/wallet context is present nearby).
	ethWalletRe = regexp.MustCompile(`\b(0x[0-9a-fA-F]{40})\b`)
	// - Stratum JSON-RPC mining methods.
	stratumJSONRPCRe = regexp.MustCompile(`(?i)"method"\s*:\s*"(mining\.(?:subscribe|authorize|submit|notify)|login|submit)"`)

	// JWT token: header.payload.signature (base64url JSON header and payload).
	jwtTokenRe = regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{4,})\.(eyJ[A-Za-z0-9_-]{8,})\.([A-Za-z0-9_-]{8,})\b`)
)

func isGhostOrSuspiciousPath(p string) bool {
	lp := strings.ToLower(strings.TrimSpace(p))
	if strings.Contains(lp, "(deleted)") {
		return true
	}
	return strings.HasPrefix(lp, "/tmp/") ||
		strings.HasPrefix(lp, "/dev/shm/") ||
		strings.HasPrefix(lp, "/var/tmp/")
}

func normalizeGhostPath(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	deleted := false
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "(deleted)"); idx >= 0 {
		deleted = true
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.TrimRight(s, `.,;:'")]}`)
	return s, deleted
}

func findGhostPathsInString(s string) []string {
	return ghostPathRe.FindAllString(s, 32)
}

func scanGhostPathsFromText(text, ref string, b *eventBuilder) {
	for _, raw := range findGhostPathsInString(text) {
		if b.full() {
			break
		}
		cleanPath, isDel := normalizeGhostPath(raw)
		if len(cleanPath) < 6 {
			continue
		}
		extra := map[string]string{
			"ghost_path": cleanPath,
		}
		if isDel {
			extra["deleted"] = "true"
		}
		b.emit(
			"ghost:"+cleanPath,
			model.Event{
				EventType:       EventCRIUGhostFile,
				FilePath:        clip(cleanPath, maxFieldLen),
				SourceReference: ref,
				Confidence:      0.90,
				Extra:           extra,
			},
			map[string]any{"source": b.sourcePath, "ghost_path": cleanPath, "deleted": isDel, "ref": ref},
		)
	}
}

func scanIndicatorsInBytes(data []byte, baseOffset int64, sourceKind string, b *eventBuilder) {
	// Walk printable ASCII runs so offsets are preserved accurately for memory dumps.
	start := -1
	for i := 0; i <= len(data) && !b.full(); i++ {
		var printable bool
		if i < len(data) {
			c := data[i]
			printable = (c >= 0x20 && c <= 0x7e) || c == '\t'
		}
		if printable {
			if start < 0 {
				start = i
			}
			// Flush very long runs in overlapping slices.
			if i-start >= 8192 {
				seg := string(data[start:i])
				off := baseOffset + int64(start)
				scanIndicatorsInText(seg, fmt.Sprintf("%s:0x%x", sourceKind, off), off, sourceKind, b)
				start = i - 512
			}
		} else {
			if start >= 0 && i-start >= 10 {
				seg := string(data[start:i])
				off := baseOffset + int64(start)
				scanIndicatorsInText(seg, fmt.Sprintf("%s:0x%x", sourceKind, off), off, sourceKind, b)
			}
			start = -1
		}
	}
}

func scanIndicatorsInText(text, ref string, memOffset int64, sourceKind string, b *eventBuilder) {
	scanIndicatorsInTextWithTime(text, ref, memOffset, sourceKind, time.Time{}, "", b)
}

func scanIndicatorsInTextWithTime(text, ref string, memOffset int64, sourceKind string, ts time.Time, tsBasis string, b *eventBuilder) {
	if text == "" || b.full() {
		return
	}

	// 1. Stratum / mining pool URLs.
	for _, m := range stratumURLRe.FindAllStringSubmatch(text, 16) {
		if b.full() {
			break
		}
		fullURL, host, portStr := m[0], m[1], m[2]
		port, _ := strconv.Atoi(portStr)
		if port <= 0 || port > 65535 {
			continue
		}
		extra := map[string]string{
			"endpoint":       fmt.Sprintf("%s:%d", host, port),
			"stratum_url":    fullURL,
			"protocol":       "stratum",
			"indicator_type": "mining_pool",
			"source_kind":    sourceKind,
		}
		if memOffset > 0 {
			extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}
		b.emit(
			"stratum:"+strings.ToLower(fullURL),
			model.Event{
				Timestamp:       ts,
				EventType:       EventCRIUNetworkEndpoint,
				NetworkDest:     host,
				NetworkDestPort: port,
				SourceReference: ref,
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{"source": b.sourcePath, "stratum_url": fullURL, "host": host, "port": port, "offset": memOffset},
		)
	}

	// 2. Pool domain:port endpoints (without stratum+ prefix).
	for _, m := range poolDomainRe.FindAllStringSubmatch(text, 16) {
		if b.full() {
			break
		}
		host, portStr := m[1], m[2]
		port, _ := strconv.Atoi(portStr)
		if port <= 0 || port > 65535 {
			continue
		}
		ep := fmt.Sprintf("%s:%d", host, port)
		extra := map[string]string{
			"endpoint":       ep,
			"pool_url":       ep,
			"protocol":       "tcp",
			"indicator_type": "mining_pool",
			"source_kind":    sourceKind,
		}
		if memOffset > 0 {
			extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}
		b.emit(
			"pool_ep:"+strings.ToLower(ep),
			model.Event{
				Timestamp:       ts,
				EventType:       EventCRIUNetworkEndpoint,
				NetworkDest:     host,
				NetworkDestPort: port,
				SourceReference: ref,
				Confidence:      0.90,
				Extra:           extra,
			},
			map[string]any{"source": b.sourcePath, "endpoint": ep, "indicator_type": "mining_pool", "offset": memOffset},
		)
	}

	// 3. Raw IPv4:port endpoints.
	scanNetworkEndpointsFromTextWithTime(text, ref, memOffset, sourceKind, ts, tsBasis, b)

	// 4. Stratum JSON-RPC mining traffic indicator.
	if m := stratumJSONRPCRe.FindStringSubmatch(text); len(m) == 2 {
		low := strings.ToLower(text)
		// Require mining context for generic "login"/"submit" methods.
		method := strings.ToLower(m[1])
		if strings.HasPrefix(method, "mining.") ||
			strings.Contains(low, "xmrig") ||
			strings.Contains(low, "stratum") ||
			strings.Contains(low, `"algo"`) ||
			strings.Contains(low, `"job_id"`) ||
			strings.Contains(low, `"nonce"`) {
			extra := map[string]string{
				"indicator_type": "stratum_jsonrpc",
				"stratum_method": method,
				"source_kind":    sourceKind,
				"preview":        clip(text, 512),
			}
			if memOffset > 0 {
				extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
			}
			if tsBasis != "" {
				extra["timestamp_basis"] = tsBasis
			}
			b.emit(
				"stratum_rpc:"+method+":"+clip(text, 80),
				model.Event{
					Timestamp:       ts,
					EventType:       EventCRIUMemoryIndicator,
					SourceReference: ref,
					Confidence:      0.95,
					Extra:           extra,
				},
				map[string]any{"source": b.sourcePath, "indicator_type": "stratum_jsonrpc", "method": method, "preview": clip(text, 512)},
			)
		}
	}

	// 5. Cryptocurrency wallet addresses.
	emitWallet := func(currency, addr string) {
		if b.full() {
			return
		}
		extra := map[string]string{
			"indicator_type":  "crypto_wallet",
			"wallet_currency": currency,
			"wallet_address":  addr,
			"source_kind":     sourceKind,
		}
		if memOffset > 0 {
			extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}
		b.emit(
			"wallet:"+currency+":"+addr,
			model.Event{
				Timestamp:       ts,
				EventType:       EventCRIUMemoryIndicator,
				SourceReference: ref,
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{"source": b.sourcePath, "indicator_type": "crypto_wallet", "currency": currency, "wallet_address": addr, "offset": memOffset},
		)
	}
	for _, m := range moneroWalletRe.FindAllStringSubmatch(text, 8) {
		emitWallet("monero", m[1])
	}
	for _, m := range btcBech32WalletRe.FindAllStringSubmatch(text, 8) {
		emitWallet("bitcoin", m[1])
	}
	lowText := strings.ToLower(text)
	if strings.Contains(lowText, "wallet") || strings.Contains(lowText, "stratum") || strings.Contains(lowText, "eth") || strings.Contains(lowText, "miner") {
		for _, m := range ethWalletRe.FindAllStringSubmatch(text, 8) {
			emitWallet("ethereum", m[1])
		}
	}

	// 6. JWT payload claims extraction.
	for _, m := range jwtTokenRe.FindAllStringSubmatch(text, 16) {
		if b.full() {
			break
		}
		hdrB64, payB64, sigB64 := m[1], m[2], m[3]
		decoded, ok := decodeJWT(hdrB64, payB64, sigB64)
		if !ok {
			continue
		}
		extra := map[string]string{
			"indicator_type":  "jwt_claims",
			"source_kind":     sourceKind,
			"jwt_fingerprint": decoded.fingerprint,
			"jwt_claims_json": clip(decoded.claimsJSON, 2048),
		}
		if decoded.alg != "" {
			extra["jwt_alg"] = decoded.alg
		}
		if decoded.kid != "" {
			extra["jwt_kid"] = decoded.kid
		}
		if decoded.sub != "" {
			extra["jwt_subject"] = decoded.sub
		}
		if decoded.iss != "" {
			extra["jwt_issuer"] = decoded.iss
		}
		if decoded.aud != "" {
			extra["jwt_audience"] = decoded.aud
		}
		if decoded.role != "" {
			extra["jwt_role"] = decoded.role
		}
		if decoded.email != "" {
			extra["jwt_email"] = decoded.email
		}
		if decoded.exp != "" {
			extra["jwt_exp"] = decoded.exp
		}
		if decoded.iat != "" {
			extra["jwt_iat"] = decoded.iat
		}
		if decoded.k8sNamespace != "" {
			extra["k8s_namespace"] = decoded.k8sNamespace
		}
		if decoded.k8sServiceAccount != "" {
			extra["k8s_service_account"] = decoded.k8sServiceAccount
		}
		if memOffset > 0 {
			extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}
		b.emit(
			"jwt:"+decoded.fingerprint,
			model.Event{
				Timestamp:       ts,
				User:            decoded.userHint(),
				EventType:       EventCRIUMemoryIndicator,
				SourceReference: ref,
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{
				"source":          b.sourcePath,
				"indicator_type":  "jwt_claims",
				"jwt_alg":         decoded.alg,
				"jwt_fingerprint": decoded.fingerprint,
				"jwt_claims":      decoded.claims,
				"offset":          memOffset,
			},
		)
	}
}

func scanNetworkEndpointsFromText(text, ref string, memOffset int64, b *eventBuilder) {
	scanNetworkEndpointsFromTextWithTime(text, ref, memOffset, b.fileKind, time.Time{}, "", b)
}

func scanNetworkEndpointsFromTextWithTime(text, ref string, memOffset int64, sourceKind string, ts time.Time, tsBasis string, b *eventBuilder) {
	// Skip plain URLs already matched by stratum regex only by dedup key; emit raw IP:port endpoints.
	for _, m := range ipPortRe.FindAllStringSubmatch(text, 32) {
		if b.full() {
			break
		}
		ipStr, portStr := m[1], m[2]
		if !isValidIPv4(ipStr) || ipStr == "0.0.0.0" {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		ep := fmt.Sprintf("%s:%d", ipStr, port)
		extra := map[string]string{
			"endpoint":    ep,
			"protocol":    "tcp",
			"source_kind": sourceKind,
		}
		if memOffset > 0 {
			extra["memory_offset"] = fmt.Sprintf("0x%x", memOffset)
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}
		b.emit(
			"ep:"+ep,
			model.Event{
				Timestamp:       ts,
				EventType:       EventCRIUNetworkEndpoint,
				NetworkDest:     ipStr,
				NetworkDestPort: port,
				SourceReference: ref,
				Confidence:      0.85,
				Extra:           extra,
			},
			map[string]any{"source": b.sourcePath, "endpoint": ep, "offset": memOffset},
		)
	}
}

func isValidIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

type decodedJWT struct {
	alg               string
	kid               string
	sub               string
	iss               string
	aud               string
	role              string
	email             string
	username          string
	exp               string
	iat               string
	k8sNamespace      string
	k8sServiceAccount string
	fingerprint       string
	claimsJSON        string
	claims            map[string]any
}

func (j decodedJWT) userHint() string {
	for _, s := range []string{j.username, j.email, j.sub, j.k8sServiceAccount} {
		if s != "" {
			return s
		}
	}
	return ""
}

func decodeJWT(hdrB64, payB64, sigB64 string) (decodedJWT, bool) {
	if len(hdrB64) > 512 || len(payB64) > 8192 || len(sigB64) > 1024 {
		return decodedJWT{}, false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(hdrB64)
	if err != nil {
		return decodedJWT{}, false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || len(hdr) == 0 {
		return decodedJWT{}, false
	}
	alg, _ := hdr["alg"].(string)
	typ, _ := hdr["typ"].(string)
	if alg == "" && !strings.EqualFold(typ, "jwt") {
		return decodedJWT{}, false
	}

	payBytes, err := base64.RawURLEncoding.DecodeString(payB64)
	if err != nil {
		return decodedJWT{}, false
	}
	var claims map[string]any
	if err := json.Unmarshal(payBytes, &claims); err != nil || len(claims) == 0 {
		return decodedJWT{}, false
	}

	sum := sha256.Sum256([]byte(hdrB64 + "." + payB64 + "." + sigB64))
	out := decodedJWT{
		alg:         alg,
		fingerprint: hex.EncodeToString(sum[:8]),
		claims:      claims,
	}
	if kid, ok := hdr["kid"].(string); ok {
		out.kid = kid
	}

	strClaim := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := claims[k]; ok {
				switch t := v.(type) {
				case string:
					if t != "" {
						return t
					}
				case []any:
					var ss []string
					for _, item := range t {
						if s, ok := item.(string); ok && s != "" {
							ss = append(ss, s)
						}
					}
					if len(ss) > 0 {
						sort.Strings(ss)
						return strings.Join(ss, ",")
					}
				case bool:
					if t {
						return "true"
					}
				}
			}
		}
		return ""
	}
	timeClaim := func(key string) string {
		v, ok := claims[key]
		if !ok {
			return ""
		}
		switch t := v.(type) {
		case float64:
			if t > 1e9 && t < 4e9 {
				return time.Unix(int64(t), 0).UTC().Format(time.RFC3339)
			}
			return strconv.FormatInt(int64(t), 10)
		case string:
			return t
		}
		return ""
	}

	out.sub = strClaim("sub")
	out.iss = strClaim("iss")
	out.aud = strClaim("aud")
	out.role = strClaim("role", "roles", "scope", "groups")
	out.email = strClaim("email")
	out.username = strClaim("preferred_username", "username", "user", "name")
	out.exp = timeClaim("exp")
	out.iat = timeClaim("iat")
	out.k8sNamespace = strClaim("kubernetes.io/serviceaccount/namespace")
	out.k8sServiceAccount = strClaim("kubernetes.io/serviceaccount/service-account.name")
	if k8sObj, ok := claims["kubernetes.io"].(map[string]any); ok {
		if ns, ok := k8sObj["namespace"].(string); ok && out.k8sNamespace == "" {
			out.k8sNamespace = ns
		}
		if sa, ok := k8sObj["serviceaccount"].(map[string]any); ok {
			if name, ok := sa["name"].(string); ok && out.k8sServiceAccount == "" {
				out.k8sServiceAccount = name
			}
		}
	}

	if normJSON, err := json.Marshal(claims); err == nil {
		out.claimsJSON = string(normJSON)
	}
	return out, true
}

// Unused import guard.
var _ = url.Parse
