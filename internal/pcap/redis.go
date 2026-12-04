package pcap

import (
	"bytes"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	defaultMaxRedis     = 512
	maxRedisBufBytes    = 64 << 10 // 64 KiB rolling buffer cap per flow
	maxRedisArgCapture  = 1024     // max bytes retained per argument for preview/inspection
	maxRedisArgsPreview = 512      // max sanitized argument preview length
	maxRedisArrayArgs   = 128      // sanity cap on RESP array element count
	maxRedisBulkLen     = 64 << 20 // 64 MiB max single bulk string length
)

var (
	reRedisSSHKey   = regexp.MustCompile(`(?i)\b(?:ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{24,}`)
	reRedisCronLine = regexp.MustCompile(`(?m)(?:^|\n)\s*(?:\*|\d+(?:[/-]\d+)?)\s+(?:\*|\d+(?:[/-]\d+)?)\s+(?:\*|\d+(?:[/-]\d+)?)\s+(?:\*|\d+(?:[/-]\d+)?)\s+(?:\*|\d+(?:[/-]\d+)?)\s+(?:root\s+)?(?:/|curl|wget|bash|sh|nc|python)`)
	reRedisWebshell = regexp.MustCompile(`(?i)<\?php\b|<%|\b(?:eval|system|passthru|shell_exec)\s*\(`)
)

// RedisRecord captures one security-relevant cleartext Redis RESP command
// observed on TCP/6379 (or confirmed RESP2 streams on non-standard ports),
// along with high-risk enterprise compromise indicators.
type RedisRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Command    string   // uppercased Redis verb (e.g. "SLAVEOF", "CONFIG", "MODULE", "EVAL")
	Args       string   // bounded sanitized argument preview with credentials redacted
	Indicators []string // high-risk forensic indicators
}

type redisState struct {
	buf          []byte
	cmdTime      time.Time
	inArray      bool
	arrayExpect  int
	args         []string
	inBulk       bool
	bulkRem      int
	bulkTrunc    bool
	bulkCap      []byte
	needBulkCRLF int // 0, 1, or 2 bytes of trailing \r\n remaining after bulk payload
	dead         bool
}

// redisKnownVerbs lists genuine Redis command verbs used to validate inline
// commands and port-agnostic RESP2 streams without false positives.
var redisKnownVerbs = map[string]bool{
	"PING": true, "INFO": true, "AUTH": true, "HELLO": true, "QUIT": true,
	"CLIENT": true, "CONFIG": true, "SLAVEOF": true, "REPLICAOF": true,
	"MODULE": true, "EVAL": true, "EVALSHA": true, "EVAL_RO": true, "EVALSHA_RO": true,
	"SCRIPT": true, "FCALL": true, "FCALL_RO": true, "FUNCTION": true,
	"SAVE": true, "BGSAVE": true, "BGREWRITEAOF": true, "LASTSAVE": true,
	"FLUSHALL": true, "FLUSHDB": true, "ACL": true, "SHUTDOWN": true,
	"DEBUG": true, "MIGRATE": true, "RESTORE": true, "PSYNC": true, "SYNC": true,
	"REPLCONF": true, "SELECT": true, "DBSIZE": true, "KEYS": true, "SCAN": true,
	"GET": true, "SET": true, "MGET": true, "MSET": true, "HSET": true, "HMSET": true,
	"DEL": true, "EXPIRE": true, "ECHO": true, "COMMAND": true, "CLUSTER": true,
	"SENTINEL": true, "MONITOR": true, "SLOWLOG": true, "ROLE": true,
}

// redisAdminRecordVerbs are security-relevant commands emitted as RedisRecord
// events; routine cache reads/heartbeats (PING/GET/MGET/SELECT) are silently
// parsed without flooding timeline output.
var redisAdminRecordVerbs = map[string]bool{
	"SLAVEOF": true, "REPLICAOF": true, "MODULE": true, "CONFIG": true,
	"EVAL": true, "EVALSHA": true, "EVAL_RO": true, "EVALSHA_RO": true,
	"SCRIPT": true, "FUNCTION": true, "FCALL": true, "FCALL_RO": true,
	"SAVE": true, "BGSAVE": true, "BGREWRITEAOF": true,
	"FLUSHALL": true, "FLUSHDB": true, "AUTH": true, "ACL": true,
	"SHUTDOWN": true, "DEBUG": true, "MIGRATE": true, "RESTORE": true,
	"INFO": true, "CLIENT": true, "REPLCONF": true, "PSYNC": true, "SYNC": true,
	"MONITOR": true, "ROLE": true,
}

func (a *analyzer) inspectRedis(f *flow, toServer bool, t time.Time, p []byte) bool {
	if !toServer || len(p) == 0 {
		return false
	}
	if !f.isRedis && f.server.port != 6379 {
		// Allow high-confidence RESP2 array detection on non-standard ports
		// only when the packet clearly begins with a valid RESP2 command frame.
		if !looksLikeRESP2Command(p) {
			return false
		}
	}
	if f.redis == nil {
		f.redis = &redisState{}
	}
	st := f.redis
	if st.dead {
		return false
	}

	// Abort immediately if the flow upgraded to TLS.
	if !f.isRedis && len(st.buf) == 0 && len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 && p[2] <= 0x04 {
		st.dead = true
		return false
	}

	matched := false
	for len(p) > 0 {
		// Fast path: currently consuming a RESP bulk string body (may be large).
		if st.inBulk {
			if st.bulkRem > 0 {
				take := min(st.bulkRem, len(p))
				if len(st.bulkCap) < maxRedisArgCapture {
					want := min(take, maxRedisArgCapture-len(st.bulkCap))
					st.bulkCap = append(st.bulkCap, p[:want]...)
				}
				if take > maxRedisArgCapture || len(st.bulkCap) >= maxRedisArgCapture {
					st.bulkTrunc = true
				}
				p = p[take:]
				st.bulkRem -= take
				if st.bulkRem > 0 {
					return matched
				}
				st.needBulkCRLF = 2
			}
			for st.needBulkCRLF > 0 && len(p) > 0 {
				p = p[1:]
				st.needBulkCRLF--
			}
			if st.needBulkCRLF > 0 {
				return matched
			}
			st.args = append(st.args, string(st.bulkCap))
			st.bulkCap = st.bulkCap[:0]
			st.bulkTrunc = false
			st.inBulk = false
			if len(st.args) >= st.arrayExpect {
				st.inArray = false
				if a.emitRedisCommand(f, st.cmdTime, st.args) {
					matched = true
				}
				st.args = st.args[:0]
			}
			continue
		}

		// Accumulate control line bytes into st.buf up to the next CRLF/LF.
		if len(st.buf)+len(p) > maxRedisBufBytes {
			// Oversized unframed garbage -> not cleartext Redis.
			st.dead = true
			return matched
		}
		st.buf = append(st.buf, p...)
		p = nil

		for len(st.buf) > 0 && !st.inBulk {
			nl := bytes.IndexByte(st.buf, '\n')
			if nl < 0 {
				break
			}
			lineBytes := st.buf[:nl]
			if len(lineBytes) > 0 && lineBytes[len(lineBytes)-1] == '\r' {
				lineBytes = lineBytes[:len(lineBytes)-1]
			}
			st.buf = st.buf[nl+1:]

			if st.inArray {
				// Expecting $<len> bulk string header.
				if len(lineBytes) < 2 || lineBytes[0] != '$' {
					st.dead = true
					return matched
				}
				blen, err := strconv.Atoi(string(lineBytes[1:]))
				if err != nil || blen < -1 || blen > maxRedisBulkLen {
					st.dead = true
					return matched
				}
				if blen <= 0 {
					st.args = append(st.args, "")
					if len(st.args) >= st.arrayExpect {
						st.inArray = false
						if a.emitRedisCommand(f, st.cmdTime, st.args) {
							matched = true
						}
						st.args = st.args[:0]
					}
					continue
				}
				st.inBulk = true
				st.bulkRem = blen
				st.bulkTrunc = false
				st.bulkCap = st.bulkCap[:0]
				// Push remaining buffered bytes back into p so the bulk consumer handles them.
				if len(st.buf) > 0 {
					p = append([]byte(nil), st.buf...)
					st.buf = st.buf[:0]
				}
				break
			}

			// Not in an array: either a RESP2 multibulk header (*N) or an inline command.
			trimmed := bytes.TrimSpace(lineBytes)
			if len(trimmed) == 0 {
				continue
			}
			if trimmed[0] == '*' {
				argc, err := strconv.Atoi(string(trimmed[1:]))
				if err != nil || argc < 1 || argc > maxRedisArrayArgs {
					st.dead = true
					return matched
				}
				st.inArray = true
				st.arrayExpect = argc
				st.args = st.args[:0]
				st.cmdTime = t.UTC()
				continue
			}

			// Inline Redis command (common with netcat / manual Redis exploitation).
			tokens := splitRedisInline(string(trimmed))
			if len(tokens) == 0 {
				continue
			}
			verb := strings.ToUpper(tokens[0])
			if !isPlausibleRedisVerb(verb, f.isRedis) {
				if !f.isRedis {
					st.dead = true
					return matched
				}
				continue
			}
			if a.emitRedisCommand(f, t.UTC(), tokens) {
				matched = true
			}
		}
	}
	return matched
}

func (a *analyzer) flushRedis(f *flow) {
	st := f.redis
	f.redis = nil
	if st == nil || st.dead {
		return
	}
	// If the capture ended right after the final command line without trailing newline
	// or with an incomplete array that already has its verb + primary args, emit best-effort.
	if st.inArray && len(st.args) > 0 {
		a.emitRedisCommand(f, st.cmdTime, st.args)
	}
}

func looksLikeRESP2Command(p []byte) bool {
	if len(p) < 10 || p[0] != '*' {
		return false
	}
	nl1 := bytes.Index(p, []byte("\r\n"))
	if nl1 < 2 || nl1 > 6 {
		return false
	}
	argc, err := strconv.Atoi(string(p[1:nl1]))
	if err != nil || argc < 1 || argc > maxRedisArrayArgs {
		return false
	}
	rest := p[nl1+2:]
	if len(rest) < 4 || rest[0] != '$' {
		return false
	}
	nl2 := bytes.Index(rest, []byte("\r\n"))
	if nl2 < 2 || nl2 > 6 {
		return false
	}
	vlen, err := strconv.Atoi(string(rest[1:nl2]))
	if err != nil || vlen < 2 || vlen > 32 || len(rest) < nl2+2+vlen {
		return false
	}
	verb := strings.ToUpper(string(rest[nl2+2 : nl2+2+vlen]))
	return redisKnownVerbs[verb] || isRedisModuleExecVerb(verb)
}

func isPlausibleRedisVerb(verb string, alreadyRedis bool) bool {
	if redisKnownVerbs[verb] {
		return true
	}
	if alreadyRedis && isRedisModuleExecVerb(verb) {
		return true
	}
	return false
}

func isRedisModuleExecVerb(verb string) bool {
	if len(verb) < 4 || len(verb) > 48 || !strings.Contains(verb, ".") {
		return false
	}
	for _, r := range verb {
		if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return strings.HasSuffix(verb, ".EXEC") ||
		strings.HasSuffix(verb, ".REV") ||
		strings.HasSuffix(verb, ".SHELL") ||
		strings.HasSuffix(verb, ".RUN") ||
		strings.HasPrefix(verb, "SYSTEM.")
}

func splitRedisInline(line string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				switch line[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				default:
					cur.WriteByte(line[i])
				}
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func (a *analyzer) emitRedisCommand(f *flow, t time.Time, args []string) bool {
	if len(args) == 0 {
		return false
	}
	verb := strings.ToUpper(strings.TrimSpace(args[0]))
	if !isPlausibleRedisVerb(verb, f.isRedis) {
		return false
	}

	f.isRedis = true
	if f.conv != nil && (f.conv.Application == "" || f.conv.Application == "tcp") {
		f.conv.Application = "redis"
	}

	indicators := classifyRedisIndicators(verb, args[1:])
	if !redisAdminRecordVerbs[verb] && !isRedisModuleExecVerb(verb) && len(indicators) == 0 {
		// Routine caching verb (GET/PING/SELECT/normal SET) without suspicious indicators.
		return true
	}

	maxR := a.lim.MaxRedis
	if maxR <= 0 {
		maxR = defaultMaxRedis
	}
	if len(a.an.Redis) >= maxR {
		a.note("Redis command limit reached: further Redis commands are not recorded")
		return true
	}

	sanitizedArgs := sanitizeRedisArgs(verb, args[1:], maxRedisArgsPreview)
	a.an.Redis = append(a.an.Redis, RedisRecord{
		Time:       t,
		Client:     f.client.ip,
		Server:     f.server.ip,
		ClientPort: f.client.port,
		ServerPort: f.server.port,
		Command:    verb,
		Args:       sanitizedArgs,
		Indicators: indicators,
	})
	return true
}

func classifyRedisIndicators(verb string, params []string) []string {
	var inds []string
	add := func(s string) {
		for _, existing := range inds {
			if existing == s {
				return
			}
		}
		inds = append(inds, s)
	}

	switch verb {
	case "SLAVEOF", "REPLICAOF":
		if len(params) >= 2 && strings.EqualFold(params[0], "NO") && strings.EqualFold(params[1], "ONE") {
			add("replication_reset")
		} else if len(params) >= 2 {
			add("rogue_replication")
		}
	case "MODULE":
		if len(params) >= 1 {
			sub := strings.ToUpper(strings.TrimSpace(params[0]))
			if sub == "LOAD" || sub == "LOADEX" {
				add("module_load")
			} else if sub == "UNLOAD" {
				add("module_unload")
			}
		}
	case "CONFIG":
		if len(params) >= 2 && strings.EqualFold(params[0], "SET") {
			key := strings.ToLower(strings.TrimSpace(params[1]))
			switch key {
			case "dir", "dbfilename":
				add("config_write_path")
			case "replica-read-only", "slave-read-only", "stop-writes-on-bgsave-error",
				"appendonly", "appendfilename", "enable-module-command", "enable-debug-command",
				"protected-mode", "requirepass", "masterauth":
				add("config_sensitive")
			}
		} else if len(params) >= 1 && strings.EqualFold(params[0], "GET") {
			add("recon_info")
		}
	case "EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "FCALL", "FCALL_RO":
		add("lua_eval")
	case "SCRIPT", "FUNCTION":
		if len(params) >= 1 && strings.EqualFold(params[0], "LOAD") {
			add("lua_eval")
		}
	case "SAVE", "BGSAVE", "BGREWRITEAOF":
		add("persistence_save")
	case "FLUSHALL", "FLUSHDB":
		add("destructive_flush")
	case "AUTH":
		add("auth_attempt")
	case "ACL":
		if len(params) >= 1 {
			sub := strings.ToUpper(strings.TrimSpace(params[0]))
			if sub == "SETUSER" || sub == "DELUSER" {
				add("acl_modify")
			} else {
				add("recon_info")
			}
		}
	case "INFO", "CLIENT", "ROLE":
		add("recon_info")
	case "SET", "MSET", "HSET", "HMSET", "APPEND", "SETEX", "PSETEX":
		joined := strings.Join(params, " ")
		if reRedisSSHKey.MatchString(joined) {
			add("ssh_key_write")
		}
		if reRedisCronLine.MatchString(joined) {
			add("cron_write")
		}
		if reRedisWebshell.MatchString(joined) {
			add("webshell_write")
		}
	}

	if isRedisModuleExecVerb(verb) {
		add("module_exec")
	}

	return inds
}

func sanitizeRedisArgs(verb string, params []string, maxLen int) string {
	if len(params) == 0 {
		return ""
	}
	redacted := make([]string, len(params))
	copy(redacted, params)

	switch verb {
	case "AUTH":
		if len(redacted) == 1 {
			redacted[0] = "[REDACTED]"
		} else if len(redacted) >= 2 {
			// Redis 6+ ACL AUTH <username> <password>
			redacted[1] = "[REDACTED]"
		}
	case "CONFIG":
		if len(redacted) >= 3 && strings.EqualFold(redacted[0], "SET") {
			key := strings.ToLower(strings.TrimSpace(redacted[1]))
			if key == "requirepass" || key == "masterauth" {
				redacted[2] = "[REDACTED]"
			}
		}
	case "ACL":
		if len(redacted) >= 2 && strings.EqualFold(redacted[0], "SETUSER") {
			for i := 2; i < len(redacted); i++ {
				if strings.HasPrefix(redacted[i], ">") || strings.HasPrefix(redacted[i], "#") {
					redacted[i] = "[REDACTED]"
				}
			}
		}
	}

	var b strings.Builder
	for i, p := range redacted {
		if i > 0 {
			b.WriteByte(' ')
		}
		for _, r := range p {
			if b.Len() >= maxLen {
				break
			}
			if r == '\r' || r == '\n' || r == '\t' {
				b.WriteByte(' ')
			} else if unicode.IsPrint(r) {
				b.WriteRune(r)
			}
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}
