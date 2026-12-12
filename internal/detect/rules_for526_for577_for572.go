package detect

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

func for526For577For572Rules() []Rule {
	return []Rule{
		memPoolTagSuspiciousSocketOrProcess{},
		linuxEBPFRootkitOrCovertHook{},
		linuxNetfilterBackdoorOrFirewallTamper{},
		linuxDeletedBinaryOrMemfdLSOF{},
		linuxFishOrSSHTunnelPostExploit{},
		netPCAPSocksOrWireGuardPivotTunnel{},
		netPCAPTransferredExecutableOrMasquerade{},
		netPCAPHTTP2SuspiciousC2OrExfil{},
		netPCAPHTTP2RangeMemoryDisclosure{},
	}
}

// ---------- 1. FOR526: Symbol-Free Kernel Pool-Tag Carved Socket / Process ----------

type memPoolTagSuspiciousSocketOrProcess struct{}

func (memPoolTagSuspiciousSocketOrProcess) ID() string {
	return "mem-pooltag-suspicious-socket-or-process"
}

func (memPoolTagSuspiciousSocketOrProcess) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMemoryPoolTagArtifact}}
}

var (
	poolSuspiciousProcRe = regexp.MustCompile(`(?i)^(?:beacon|mimikatz|rubeus|chisel|ligolo|sliver|demon|badger|nanodump|procdump|psexec|nc|ncat|socat|meterpreter|implant|cobalt|sharphound|adfind)`)
	poolSuspiciousPorts  = map[int]bool{
		4444: true, 4445: true, 5555: true, 6666: true, 7777: true, 8443: true,
		8888: true, 9001: true, 9050: true, 1080: true, 1337: true, 31337: true, 50050: true,
	}
)

func (r memPoolTagSuspiciousSocketOrProcess) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}
	critHost := map[string]bool{}

	for _, e := range byType(events, model.EventMemoryPoolTagArtifact) {
		kind := e.Extra["pool_kind"]
		var hitReason string
		isCrit := false
		switch kind {
		case "eprocess_stub":
			name := firstNonEmptyStr(e.ProcessName, e.Extra["image_name"])
			if poolSuspiciousProcRe.MatchString(name) {
				hitReason = fmt.Sprintf("carved EPROCESS pool stub for offensive/implant image %q", name)
				isCrit = true
			}
		case "tcp_endpoint":
			if poolSuspiciousPorts[e.NetworkDestPort] {
				hitReason = fmt.Sprintf("carved TcpE socket to suspicious C2/proxy port %s:%d", e.NetworkDest, e.NetworkDestPort)
			}
		case "tcp_listener":
			lport, _ := strconv.Atoi(e.Extra["local_port"])
			if poolSuspiciousPorts[lport] {
				hitReason = fmt.Sprintf("carved TcpL listener on suspicious backdoor/proxy port %d", lport)
			}
		}
		if hitReason == "" {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "MEMORY_IMAGE"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		reasonsByHost[h][hitReason] = true
		if isCrit {
			critHost[h] = true
		}
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Symbol-free kernel pool-tag carving recovered suspicious process or socket on %s", h)
		desc := fmt.Sprintf(
			"Carved %d suspicious kernel pool-tag structure(s) from physical memory on %s (%s): %s.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1071.001", "T1014"}, evs))
	}
	return out
}

// ---------- 2. FOR577: Linux eBPF Rootkit or Covert Kernel Hook ----------

type linuxEBPFRootkitOrCovertHook struct{}

func (linuxEBPFRootkitOrCovertHook) ID() string { return "linux-ebpf-rootkit-or-covert-hook" }

func (linuxEBPFRootkitOrCovertHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxBPFProgram}}
}

var (
	bpfCovertNameRe = regexp.MustCompile(`(?i)(?:getdents|filldir|tcp4_seq|tcp6_seq|hide|bpfdoor|rootkit|backdoor|evil|stealth|hook_kill|magic_pkt|hijack)`)
	bpfBenignNameRe = regexp.MustCompile(`(?i)^(?:sd_devices|systemd|cilium|calico|falco|tetragon|datadog|crowdstrike|ebpf_exporter|tracee)`)
	bpfHighRiskType = map[string]bool{
		"kprobe": true, "kretprobe": true, "fentry": true, "fexit": true,
		"lsm": true, "tracepoint": true, "raw_tracepoint": true,
		"xdp": true, "socket_filter": true, "sk_filter": true,
	}
)

func (r linuxEBPFRootkitOrCovertHook) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}
	critHost := map[string]bool{}

	for _, e := range byType(events, model.EventLinuxBPFProgram) {
		ptype := strings.ToLower(strings.TrimSpace(e.Extra["bpf_type"]))
		pname := strings.TrimSpace(e.Extra["bpf_name"])
		btfID := strings.TrimSpace(e.Extra["bpf_btf_id"])

		if pname != "" && bpfBenignNameRe.MatchString(pname) {
			continue
		}
		var reasons []string
		isCrit := false
		if bpfCovertNameRe.MatchString(pname) || bpfCovertNameRe.MatchString(e.ProcessName) {
			reasons = append(reasons, fmt.Sprintf("covert/rootkit eBPF hook name %q (type=%s)", pname, ptype))
			isCrit = true
		} else if bpfHighRiskType[ptype] && (pname == "" || btfID == "0") {
			reasons = append(reasons, fmt.Sprintf("unnamed or BTF-stripped high-risk eBPF %s program (name=%q btf_id=%s)", ptype, pname, btfID))
		}
		if len(reasons) == 0 {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "LINUX_HOST"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		for _, rs := range reasons {
			reasonsByHost[h][rs] = true
		}
		if isCrit {
			critHost[h] = true
		}
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Suspicious Linux eBPF rootkit or covert kernel/socket hook on %s", h)
		desc := fmt.Sprintf(
			"Detected %d suspicious loaded eBPF program(s) on %s (%s): %s. Unnamed, BTF-stripped, or syscall-hooking eBPF programs are hallmarks of modern Linux eBPF rootkits and BPFDoor implants.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1014", "T1205.002"}, evs))
	}
	return out
}

// ---------- 3. FOR577: Linux Netfilter (iptables/nftables) Backdoor or Tampering ----------

type linuxNetfilterBackdoorOrFirewallTamper struct{}

func (linuxNetfilterBackdoorOrFirewallTamper) ID() string {
	return "linux-netfilter-backdoor-or-firewall-tamper"
}

func (linuxNetfilterBackdoorOrFirewallTamper) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxNetfilterRule}}
}

var (
	nfCovertRedirectRe = regexp.MustCompile(`(?i)(?:-j\s+(?:REDIRECT|DNAT)\b[^\r\n]*(?:--to-ports?\s+\d{4,5}|--to-destination\s+)|redirect\s+to\s+:\d{4,5}|dnat\s+to\s+)`)
	nfCovertPortListRe = regexp.MustCompile(`(?i)(?:--dport\s+(?:22|80|443|53)\b[^\r\n]*-j\s+REDIRECT|--to-ports?\s+(?:4[0-9]{4}|3[0-9]{4}|5[0-9]{4}|6[0-9]{4}|4444|1337|31337))`)
)

func (r linuxNetfilterBackdoorOrFirewallTamper) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}
	critHost := map[string]bool{}

	for _, e := range byType(events, model.EventLinuxNetfilterRule) {
		if strings.EqualFold(e.Extra["is_policy"], "true") {
			continue
		}
		rule := strings.TrimSpace(e.CommandLine)
		table := strings.ToLower(e.Extra["rule_table"])
		chain := strings.ToUpper(e.Extra["rule_chain"])

		var hit string
		isCrit := false
		if nfCovertPortListRe.MatchString(rule) {
			hit = fmt.Sprintf("covert port-redirection backdoor rule in %s/%s (%s)", table, chain, rule)
			isCrit = true
		} else if (chain == "PREROUTING" || chain == "OUTPUT") && nfCovertRedirectRe.MatchString(rule) && !strings.Contains(rule, "127.0.0.1") && !strings.Contains(strings.ToLower(rule), "docker") && !strings.Contains(strings.ToLower(rule), "kube") {
			hit = fmt.Sprintf("suspicious NAT/REDIRECT rule in %s/%s", table, chain)
		}
		if hit == "" {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "LINUX_HOST"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		reasonsByHost[h][hit] = true
		if isCrit {
			critHost[h] = true
		}
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Covert Linux Netfilter (iptables/nftables) redirection or backdoor rule on %s", h)
		desc := fmt.Sprintf(
			"Detected %d suspicious Netfilter firewall rule(s) on %s (%s): %s. Covert PREROUTING REDIRECT rules are used by BPFDoor and Linux port-knocking backdoors to hijack legitimate service ports.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1562.004", "T1205"}, evs))
	}
	return out
}

// ---------- 4. FOR577: Linux Active Process Running from (deleted) Binary or /memfd ----------

type linuxDeletedBinaryOrMemfdLSOF struct{}

func (linuxDeletedBinaryOrMemfdLSOF) ID() string {
	return "linux-deleted-binary-or-memfd-lsof-execution"
}

func (linuxDeletedBinaryOrMemfdLSOF) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxLSOFEntry}}
}

func (r linuxDeletedBinaryOrMemfdLSOF) Evaluate(events []model.Event) []model.Finding {
	lsofEvs := byType(events, model.EventLinuxLSOFEntry)
	if len(lsofEvs) == 0 {
		return nil
	}
	// Track PIDs that hold active network sockets.
	sockByHostPID := map[string][]model.Event{}
	for _, e := range lsofEvs {
		if strings.EqualFold(e.Extra["is_socket"], "true") && e.PID > 0 && e.NetworkDest != "" {
			k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + strconv.FormatInt(e.PID, 10)
			sockByHostPID[k] = append(sockByHostPID[k], e)
		}
	}

	byHost := map[string][]model.Event{}
	critHost := map[string]bool{}
	reasonsByHost := map[string]map[string]bool{}

	for _, e := range lsofEvs {
		fd := strings.ToLower(strings.TrimSpace(e.Extra["fd"]))
		isDeleted := strings.EqualFold(e.Extra["deleted"], "true")
		isMemfd := strings.EqualFold(e.Extra["memfd"], "true")
		isTemp := strings.EqualFold(e.Extra["temp_exec"], "true")
		// Focus strictly on active process executables (fd=txt) or memfd/temp executions to avoid benign deleted cache files.
		if fd != "txt" && !isMemfd {
			continue
		}
		if !isDeleted && !isMemfd && !isTemp {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "LINUX_HOST"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		reason := fmt.Sprintf("PID %d (%s) running from %s", e.PID, e.ProcessName, e.FilePath)
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + strconv.FormatInt(e.PID, 10)
		if socks := sockByHostPID[k]; len(socks) > 0 {
			byHost[h] = append(byHost[h], socks...)
			critHost[h] = true
			reason += fmt.Sprintf(" with active outbound socket to %s:%d", socks[0].NetworkDest, socks[0].NetworkDestPort)
		} else if isMemfd {
			critHost[h] = true
		}
		reasonsByHost[h][reason] = true
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := dedupEventsByID(byHost[h])
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Linux process executing from deleted binary, /memfd, or /tmp in lsof on %s", h)
		desc := fmt.Sprintf(
			"Detected %d fileless or deleted-binary lsof indicator(s) on %s (%s): %s.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1620", "T1070.004"}, evs))
	}
	return out
}

// ---------- 5. FOR577: Fish History Post-Exploit or SSH Client Tunnel Pivoting ----------

type linuxFishOrSSHTunnelPostExploit struct{}

func (linuxFishOrSSHTunnelPostExploit) ID() string {
	return "linux-fish-or-ssh-tunnel-postexploit"
}

func (linuxFishOrSSHTunnelPostExploit) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxShellCommand}}
}

var (
	fishSuspCmdRe      = regexp.MustCompile(`(?i)(?:(?:curl|wget)\b[^\r\n]*\|\s*(?:ba)?sh\b|/dev/tcp/|nc(?:at)?\b[^\r\n]*\s-e\s|chmod\s+\+x\s+/(?:tmp|dev/shm)/|rm\s+-f[^\r\n]*(?:fish_history|bash_history|zsh_history)|base64\s+-d[^\r\n]*\|\s*(?:ba)?sh)`)
	sshProxySuspicious = regexp.MustCompile(`(?i)\b(?:nc|ncat|socat|curl|proxytunnel|chisel)\b`)
)

func (r linuxFishOrSSHTunnelPostExploit) Evaluate(events []model.Event) []model.Finding {
	byUser := map[string][]model.Event{}
	reasonsByKey := map[string]map[string]bool{}
	highSev := map[string]bool{}

	for _, e := range byType(events, model.EventLinuxShellCommand) {
		kind := e.Extra["shell_kind"]
		var hit string
		isHigh := false
		switch kind {
		case "fish":
			if fishSuspCmdRe.MatchString(e.CommandLine) {
				hit = "suspicious Fish shell download/reverse-shell/anti-forensics command"
				isHigh = true
			}
		case "ssh_client_config":
			dir := strings.ToLower(e.Extra["ssh_directive"])
			val := e.Extra["ssh_value"]
			if dir == "dynamicforward" || dir == "remoteforward" {
				hit = fmt.Sprintf("SSH client %s tunnel configured for host %q (%s)", dir, e.Extra["ssh_host"], val)
				isHigh = true
			} else if dir == "proxycommand" && sshProxySuspicious.MatchString(val) {
				hit = fmt.Sprintf("SSH client ProxyCommand pivot configured (%s)", val)
				isHigh = true
			}
		}
		if hit == "" {
			continue
		}
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + strings.ToLower(strings.TrimSpace(e.User))
		byUser[k] = append(byUser[k], e)
		if reasonsByKey[k] == nil {
			reasonsByKey[k] = map[string]bool{}
		}
		reasonsByKey[k][hit] = true
		if isHigh {
			highSev[k] = true
		}
	}

	keys := make([]string, 0, len(byUser))
	for k := range byUser {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byUser[k]
		sev := model.SeverityMedium
		if highSev[k] {
			sev = model.SeverityHigh
		}
		title := fmt.Sprintf("Linux Fish shell post-exploitation or SSH client tunnel pivoting (%s)", orDash(evs[0].User))
		desc := fmt.Sprintf(
			"Detected %d suspicious Linux shell/SSH client artifact(s) for user %s (%s): %s.",
			len(evs), orDash(evs[0].User), formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByKey[k]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1059.004", "T1021.004", "T1572"}, evs))
	}
	return out
}

// ---------- 6. FOR572: PCAP SOCKS4/5 Proxy, WireGuard VPN, or DoH Covert Tunnel ----------

type netPCAPSocksOrWireGuardPivotTunnel struct{}

func (netPCAPSocksOrWireGuardPivotTunnel) ID() string {
	return "net-pcap-socks-or-wireguard-pivot-tunnel"
}

func (netPCAPSocksOrWireGuardPivotTunnel) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkTunnel}}
}

func (r netPCAPSocksOrWireGuardPivotTunnel) Evaluate(events []model.Event) []model.Finding {
	byProto := map[string][]model.Event{}
	for _, e := range byType(events, model.EventNetworkTunnel) {
		proto := strings.ToLower(strings.TrimSpace(e.Extra["tunnel_protocol"]))
		if proto == "" {
			continue
		}
		k := proto + "|" + e.NetworkSource + "|" + e.NetworkDest
		byProto[k] = append(byProto[k], e)
	}

	keys := make([]string, 0, len(byProto))
	for k := range byProto {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byProto[k]
		proto := strings.ToLower(evs[0].Extra["tunnel_protocol"])
		sev := model.SeverityMedium
		if proto == "socks5" || proto == "socks4" || proto == "wireguard" {
			sev = model.SeverityHigh
		}
		title := fmt.Sprintf("Covert %s tunnel or pivot proxy observed in PCAP (%s -> %s)", strings.ToUpper(proto), orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest))
		desc := fmt.Sprintf(
			"Dissected %d %s tunnel handshake/request event(s) from %s to %s:%d (%s; target=%s). SOCKS proxies, unauthorized WireGuard VPNs, and DNS-over-HTTPS channels are widely used for lateral pivoting and C2 egress.",
			len(evs), strings.ToUpper(proto), orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), evs[0].NetworkDestPort, formatEventsSpan(evs), orDash(evs[0].Extra["tunnel_target"]),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1090.001", "T1572"}, evs))
	}
	return out
}

// ---------- 7. FOR572: PCAP Transferred Executable, Masqueraded Binary, or High-Entropy Object ----------

type netPCAPTransferredExecutableOrMasquerade struct{}

func (netPCAPTransferredExecutableOrMasquerade) ID() string {
	return "net-pcap-transferred-executable-or-masquerade"
}

func (netPCAPTransferredExecutableOrMasquerade) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkFileTransfer}}
}

func (r netPCAPTransferredExecutableOrMasquerade) Evaluate(events []model.Event) []model.Finding {
	byServer := map[string][]model.Event{}
	critKey := map[string]bool{}
	reasonsByKey := map[string]map[string]bool{}

	for _, e := range byType(events, model.EventNetworkFileTransfer) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		mismatch := strings.EqualFold(e.Extra["magic_mismatch"], "true")
		magic := strings.ToLower(strings.TrimSpace(e.Extra["magic_type"]))
		ent, _ := strconv.ParseFloat(e.Extra["entropy"], 64)
		sz, _ := strconv.ParseUint(e.Extra["byte_size"], 10, 64)
		httpHost := strings.ToLower(strings.TrimSpace(e.Extra["http_host"]))

		var reason string
		isCrit := false
		isExecMagic := magic == "pe" || magic == "elf" || magic == "macho" ||
			strings.Contains(magic, "windows executable") ||
			strings.Contains(magic, "elf binary") ||
			strings.Contains(magic, "mach-o")
		if mismatch {
			reason = fmt.Sprintf("payload (%s) masquerading as %q (%s)", magic, e.Extra["filename"], e.Extra["content_type"])
			isCrit = true
		} else if isExecMagic {
			if !isVerifiedOSUpdateHost(httpHost) {
				reason = fmt.Sprintf("binary executable (%s) transferred as %q (%d bytes)", magic, e.Extra["filename"], sz)
			}
		} else if sz >= 8192 && ent >= 7.5 && !isBenignHighEntropyMediaOrPackage(magic, httpHost, e.Extra["filename"], e.Extra["content_type"]) {
			reason = fmt.Sprintf("high-entropy (%0.2f) payload %q (%d bytes)", ent, e.Extra["filename"], sz)
		}
		if reason == "" {
			continue
		}
		k := e.NetworkSource + "|" + e.NetworkDest
		byServer[k] = append(byServer[k], e)
		if reasonsByKey[k] == nil {
			reasonsByKey[k] = map[string]bool{}
		}
		reasonsByKey[k][reason] = true
		if isCrit {
			critKey[k] = true
		}
	}

	keys := make([]string, 0, len(byServer))
	for k := range byServer {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byServer[k]
		sev := model.SeverityHigh
		if critKey[k] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Suspicious executable or masqueraded payload transferred in PCAP (%s <- %s)", orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest))
		desc := fmt.Sprintf(
			"Extracted %d suspicious transferred object(s) between %s and %s (%s): %s.",
			len(evs), orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByKey[k]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1105", "T1036", "T1041"}, evs))
	}
	return out
}

// ---------- 8. FOR572: PCAP HTTP/2 Suspicious C2 or Exfiltration Stream ----------

type netPCAPHTTP2SuspiciousC2OrExfil struct{}

func (netPCAPHTTP2SuspiciousC2OrExfil) ID() string {
	return "net-pcap-http2-suspicious-c2-or-exfil"
}

func (netPCAPHTTP2SuspiciousC2OrExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkHTTP2}}
}

var http2SuspPathRe = regexp.MustCompile(`(?i)(?:/beacon|/c2/|/stage|/shell|/exfil|/upload|/implant|/cmd\b)`)

func (r netPCAPHTTP2SuspiciousC2OrExfil) Evaluate(events []model.Event) []model.Finding {
	byFlow := map[string][]model.Event{}
	reasonsByKey := map[string]map[string]bool{}
	highSev := map[string]bool{}

	for _, e := range byType(events, model.EventNetworkHTTP2) {
		auth := strings.TrimSpace(e.Extra["authority"])
		p := strings.TrimSpace(e.Extra["path"])
		method := strings.ToUpper(strings.TrimSpace(e.Extra["method"]))
		dataBytes, _ := strconv.ParseUint(e.Extra["data_bytes"], 10, 64)

		var reasons []string
		isHigh := false
		if http2SuspPathRe.MatchString(p) {
			reasons = append(reasons, fmt.Sprintf("suspicious HTTP/2 C2/exfil path %q", p))
			isHigh = true
		}
		hostOnly := auth
		if idx := strings.IndexByte(hostOnly, ':'); idx >= 0 {
			hostOnly = hostOnly[:idx]
		}
		if _, err := netip.ParseAddr(hostOnly); err == nil {
			reasons = append(reasons, fmt.Sprintf("HTTP/2 request to bare IP authority %q", auth))
			isHigh = true
		}
		if e.NetworkDestPort != 0 && e.NetworkDestPort != 80 && e.NetworkDestPort != 443 && (method == "POST" || method == "PUT" || dataBytes >= 512) {
			reasons = append(reasons, fmt.Sprintf("HTTP/2 %s on non-standard port %d", method, e.NetworkDestPort))
		}
		if (method == "POST" || method == "PUT") && dataBytes >= 100*1024 {
			reasons = append(reasons, fmt.Sprintf("large HTTP/2 %s payload (%d bytes)", method, dataBytes))
			isHigh = true
		}
		if len(reasons) == 0 {
			continue
		}
		k := e.NetworkSource + "|" + e.NetworkDest + "|" + strconv.Itoa(e.NetworkDestPort)
		byFlow[k] = append(byFlow[k], e)
		if reasonsByKey[k] == nil {
			reasonsByKey[k] = map[string]bool{}
		}
		for _, rs := range reasons {
			reasonsByKey[k][rs] = true
		}
		if isHigh {
			highSev[k] = true
		}
	}

	keys := make([]string, 0, len(byFlow))
	for k := range byFlow {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byFlow[k]
		sev := model.SeverityMedium
		if highSev[k] {
			sev = model.SeverityHigh
		}
		title := fmt.Sprintf("Suspicious HTTP/2 C2 or exfiltration stream (%s -> %s:%d)", orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), evs[0].NetworkDestPort)
		desc := fmt.Sprintf(
			"Detected %d suspicious HTTP/2 stream(s) between %s and %s:%d (%s): %s.",
			len(evs), orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), evs[0].NetworkDestPort, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByKey[k]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1071.001", "T1041"}, evs))
	}
	return out
}

// ---------- 9. FOR572: PCAP HTTP/2 Partial-Content Range OOB-Read / Memory Disclosure ----------

type netPCAPHTTP2RangeMemoryDisclosure struct{}

func (netPCAPHTTP2RangeMemoryDisclosure) ID() string {
	return "net-pcap-http2-range-memory-disclosure"
}

func (netPCAPHTTP2RangeMemoryDisclosure) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkHTTP2}}
}

var http2MultiRangeOOBRe = regexp.MustCompile(`(?i)bytes\s*=\s*\d+-\s*,\s*\d+-`)

func (r netPCAPHTTP2RangeMemoryDisclosure) Evaluate(events []model.Event) []model.Finding {
	h2Events := byType(events, model.EventNetworkHTTP2)
	if len(h2Events) == 0 {
		return nil
	}

	// Track baseline 200 OK response size per (client, server, port, path) so
	// oversized 206 Partial Content responses for the same resource stand out.
	type pathKey struct {
		src, dst string
		port     int
		path     string
	}
	baseline200 := map[pathKey]uint64{}
	for _, e := range h2Events {
		if strings.TrimSpace(e.Extra["status"]) != "200" {
			continue
		}
		sz, _ := strconv.ParseUint(e.Extra["data_bytes"], 10, 64)
		if sz == 0 {
			continue
		}
		pk := pathKey{e.NetworkSource, e.NetworkDest, e.NetworkDestPort, strings.TrimSpace(e.Extra["path"])}
		if prev, ok := baseline200[pk]; !ok || sz < prev {
			baseline200[pk] = sz
		}
	}

	byFlow := map[string][]model.Event{}
	reasonsByKey := map[string]map[string]bool{}
	critByKey := map[string]bool{}
	sampleByKey := map[string]string{}

	for _, e := range h2Events {
		status := strings.TrimSpace(e.Extra["status"])
		p := strings.TrimSpace(e.Extra["path"])
		rangeHdr := strings.TrimSpace(e.Extra["range_header"])
		ctype := strings.ToLower(strings.TrimSpace(e.Extra["content_type"]))
		disclosure := strings.TrimSpace(e.Extra["disclosure_preview"])
		nullBytes, _ := strconv.Atoi(e.Extra["response_null_bytes"])
		dataBytes, _ := strconv.ParseUint(e.Extra["data_bytes"], 10, 64)

		var reasons []string
		isCrit := false

		if disclosure != "" && (status == "206" || nullBytes > 0 || !strings.HasSuffix(strings.ToLower(p), ".xml")) {
			reasons = append(reasons, fmt.Sprintf("sensitive configuration/memory content leaked in HTTP/2 %s response for %q", orDash(status), orDash(p)))
			isCrit = true
		}

		if status == "206" && http2MultiRangeOOBRe.MatchString(rangeHdr) {
			pk := pathKey{e.NetworkSource, e.NetworkDest, e.NetworkDestPort, p}
			baseSz := baseline200[pk]
			if nullBytes >= 16 {
				reasons = append(reasons, fmt.Sprintf("HTTP/2 206 multi-range request (%s) returned %d NUL bytes (OOB memory read indicator)", rangeHdr, nullBytes))
			} else if strings.Contains(ctype, "multipart/byteranges") && baseSz > 0 && dataBytes > baseSz {
				reasons = append(reasons, fmt.Sprintf("HTTP/2 206 multipart/byteranges response (%d bytes) exceeded 200 OK resource size (%d bytes) for %q", dataBytes, baseSz, p))
			}
		}

		if len(reasons) == 0 {
			continue
		}

		k := e.NetworkSource + "|" + e.NetworkDest + "|" + strconv.Itoa(e.NetworkDestPort)
		byFlow[k] = append(byFlow[k], e)
		if reasonsByKey[k] == nil {
			reasonsByKey[k] = map[string]bool{}
		}
		for _, rs := range reasons {
			reasonsByKey[k][rs] = true
		}
		if isCrit {
			critByKey[k] = true
		}
		if disclosure != "" && sampleByKey[k] == "" {
			sampleByKey[k] = truncate(cmdsem.Redact(disclosure), 240)
		}
	}

	keys := make([]string, 0, len(byFlow))
	for k := range byFlow {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byFlow[k]
		sev := model.SeverityHigh
		if critByKey[k] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("HTTP/2 range out-of-bounds read or memory disclosure (%s -> %s:%d)", orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), evs[0].NetworkDestPort)
		desc := fmt.Sprintf(
			"Detected %d HTTP/2 stream(s) between %s and %s:%d (%s) exhibiting partial-content range out-of-bounds read or server configuration/memory disclosure: %s.",
			len(evs), orDash(evs[0].NetworkSource), orDash(evs[0].NetworkDest), evs[0].NetworkDestPort, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByKey[k]), "; "),
		)
		if sampleByKey[k] != "" {
			desc += fmt.Sprintf(" Redacted disclosure excerpt: %q.", sampleByKey[k])
		}
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1190", "T1005"}, evs))
	}
	return out
}
