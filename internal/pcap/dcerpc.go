package pcap

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultMaxDCERPC = 25_000

	dcerpcTypeRequest      = 0
	dcerpcTypeBind         = 11
	dcerpcTypeAlterContext = 14
)

// DCERPCRecord captures a DCE/RPC v5 Bind/AlterContext or Request PDU observed
// either over an SMB2 named pipe (SMB2_WRITE / SMB2_IOCTL) or direct TCP RPC.
type DCERPCRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Transport  string // "smb_pipe" or "tcp_rpc"
	PDUType    string // "bind", "alter_context", "request"
	UUID       string
	Interface  string // e.g. "DRSUAPI", "SVCCTL", "EFSRPC", "ITaskSchedulerService"
	Opnum      int
	HasOpnum   bool
	Operation  string // resolved opnum name when known
}

var knownRPCInterfaces = map[string]string{
	"367abb81-9844-35f1-ad32-98f038001003": "SVCCTL",
	"1ff70682-0a51-30e8-076d-740be8cee98b": "ATSVC",
	"86d35949-83c9-4044-b424-db363231fd0c": "ITaskSchedulerService",
	"e3514235-4b06-11d1-ab04-00c04fc2dcd2": "DRSUAPI",
	"c681d488-d850-11d0-8c52-00c04fd90f7e": "EFSRPC",
	"df1941c5-fe89-4e79-bf10-463657acf44d": "EFSRPC",
	"12345678-1234-abcd-ef00-0123456789ab": "SPOOLSS",
	"12345778-1234-abcd-ef00-0123456789ac": "SAMR",
	"338cd001-2244-31f1-aaaa-900038001003": "WINREG",
	"12345778-1234-abcd-ef00-0123456789ab": "LSARPC",
	"4b324fc8-1670-01d3-1278-5a47bf6ee188": "SRVSVC",
	"6bffd098-a112-3610-9833-46c3f87e345a": "WKSSVC",
	"e1af8308-5d1f-11c9-91a4-08002b14a0fa": "EPM",
	"000001a0-0000-0000-c000-000000000046": "IActivation",
	"00000131-0000-0000-c000-000000000046": "IRemUnknown",
}

func resolveRPCOperation(iface string, opnum int) string {
	switch iface {
	case "DRSUAPI":
		switch opnum {
		case 0:
			return "IDL_DRSBind"
		case 3:
			return "IDL_DRSGetNCChanges"
		case 12:
			return "IDL_DRSCrackNames"
		}
	case "SVCCTL":
		switch opnum {
		case 12:
			return "RCreateServiceW"
		case 15:
			return "ROpenSCManagerW"
		case 16:
			return "ROpenServiceW"
		case 19:
			return "RStartServiceW"
		case 24:
			return "RCreateServiceA"
		}
	case "ITaskSchedulerService":
		switch opnum {
		case 1:
			return "SchRpcRegisterTask"
		case 12:
			return "SchRpcRun"
		}
	case "ATSVC":
		if opnum == 0 {
			return "NetrJobAdd"
		}
	case "EFSRPC":
		switch opnum {
		case 0:
			return "EfsRpcOpenFileRaw"
		case 4:
			return "EfsRpcEncryptFileSrv"
		case 5:
			return "EfsRpcDecryptFileSrv"
		}
	case "SPOOLSS":
		if opnum == 65 {
			return "RpcRemoteFindFirstPrinterChangeNotificationEx"
		}
	}
	return ""
}

// inspectDCERPC checks a payload (from SMB2 pipe write/ioctl or direct TCP RPC)
// for a DCE/RPC v5 Bind, AlterContext, or Request PDU.
func (a *analyzer) inspectDCERPC(f *flow, t time.Time, transport string, p []byte) bool {
	// Common DCE/RPC v5 header is 16 bytes:
	// [0] rpc_vers == 5, [1] rpc_vers_minor == 0, [2] ptype, [3] pfc_flags,
	// [4..8] packed_drep (bit 4 of [4] = 0x10 little-endian), [8..10] frag_length
	if len(p) < 24 || p[0] != 5 || p[1] != 0 {
		return false
	}
	ptype := p[2]
	if ptype != dcerpcTypeBind && ptype != dcerpcTypeAlterContext && ptype != dcerpcTypeRequest {
		return false
	}
	littleEndian := (p[4] & 0x10) != 0
	var fragLen uint16
	if littleEndian {
		fragLen = binary.LittleEndian.Uint16(p[8:10])
	} else {
		fragLen = binary.BigEndian.Uint16(p[8:10])
	}
	if fragLen < 24 || int(fragLen) > 65535 {
		return false
	}

	switch ptype {
	case dcerpcTypeBind, dcerpcTypeAlterContext:
		// Bind PDU: 16-byte header + max_xmit_frag(2) + max_recv_frag(2) + assoc_group_id(4)
		// + p_context_elem_list: n_context_elem(1) + reserved(3) + items...
		// Each context item: context_id(2) + n_transfer_syn(1) + reserved(1) + abstract_syntax(uuid 16 + ver 4) + transfer_syntaxes(n*20)
		if len(p) < 48 {
			return false
		}
		nCtx := int(p[24])
		if nCtx < 1 || nCtx > 16 {
			return false
		}
		pos := 28
		matched := false
		for i := 0; i < nCtx && pos+24 <= len(p); i++ {
			var ctxID uint16
			if littleEndian {
				ctxID = binary.LittleEndian.Uint16(p[pos : pos+2])
			} else {
				ctxID = binary.BigEndian.Uint16(p[pos : pos+2])
			}
			nTrans := int(p[pos+2])
			uuidStr := formatRPCUUID(p[pos+4:pos+20], littleEndian)
			iface := knownRPCInterfaces[uuidStr]
			if iface != "" {
				if f.rpcCtx == nil {
					f.rpcCtx = make(map[uint16]rpcBoundIface)
				}
				f.rpcCtx[ctxID] = rpcBoundIface{UUID: uuidStr, Name: iface}
				pduName := "bind"
				if ptype == dcerpcTypeAlterContext {
					pduName = "alter_context"
				}
				a.emitDCERPC(f, DCERPCRecord{
					Time:       t,
					Client:     f.client.ip,
					Server:     f.server.ip,
					ClientPort: f.client.port,
					ServerPort: f.server.port,
					Transport:  transport,
					PDUType:    pduName,
					UUID:       uuidStr,
					Interface:  iface,
				}, pduName+"\x00"+uuidStr)
				matched = true
			}
			pos += 24 + nTrans*20
		}
		if matched && f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "dcerpc"
		}
		return matched

	case dcerpcTypeRequest:
		// Only correlate Requests for flows where we previously observed a Bind to a known interface.
		if len(f.rpcCtx) == 0 || len(p) < 24 {
			return false
		}
		var ctxID, opnum uint16
		if littleEndian {
			ctxID = binary.LittleEndian.Uint16(p[20:22])
			opnum = binary.LittleEndian.Uint16(p[22:24])
		} else {
			ctxID = binary.BigEndian.Uint16(p[20:22])
			opnum = binary.BigEndian.Uint16(p[22:24])
		}
		bound, ok := f.rpcCtx[ctxID]
		if !ok {
			return false
		}
		opName := resolveRPCOperation(bound.Name, int(opnum))
		a.emitDCERPC(f, DCERPCRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			Transport:  transport,
			PDUType:    "request",
			UUID:       bound.UUID,
			Interface:  bound.Name,
			Opnum:      int(opnum),
			HasOpnum:   true,
			Operation:  opName,
		}, fmt.Sprintf("req\x00%s\x00%d", bound.UUID, opnum))
		return true
	}

	return false
}

type rpcBoundIface struct {
	UUID string
	Name string
}

func (a *analyzer) emitDCERPC(f *flow, rec DCERPCRecord, dedupKey string) {
	if f.rpcSeen == nil {
		f.rpcSeen = make(map[string]bool)
	}
	if f.rpcSeen[dedupKey] {
		return
	}
	f.rpcSeen[dedupKey] = true
	maxRPC := a.lim.MaxDCERPC
	if maxRPC <= 0 {
		maxRPC = defaultMaxDCERPC
	}
	if len(a.an.DCERPC) >= maxRPC {
		a.note("DCE/RPC record limit reached: further RPC operations are not recorded")
		return
	}
	a.an.DCERPC = append(a.an.DCERPC, rec)
}

func formatRPCUUID(b []byte, littleEndian bool) string {
	if len(b) < 16 {
		return ""
	}
	var d1 uint32
	var d2, d3 uint16
	if littleEndian {
		d1 = binary.LittleEndian.Uint32(b[0:4])
		d2 = binary.LittleEndian.Uint16(b[4:6])
		d3 = binary.LittleEndian.Uint16(b[6:8])
	} else {
		d1 = binary.BigEndian.Uint32(b[0:4])
		d2 = binary.BigEndian.Uint16(b[4:6])
		d3 = binary.BigEndian.Uint16(b[6:8])
	}
	return strings.ToLower(fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
}
