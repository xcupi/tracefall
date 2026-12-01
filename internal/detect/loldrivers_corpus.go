package detect

import "strings"

// loldriverEntry describes a curated vulnerable signed Windows kernel driver
// documented by the public LOLDrivers corpus (loldrivers.io) that adversaries
// abuse in Bring Your Own Vulnerable Driver (BYOVD) attacks to disable EDR
// sensors, tamper with kernel structures, or achieve arbitrary Ring-0 execution.
type loldriverEntry struct {
	Name       string
	Vendor     string
	CVE        string
	Capability string
	Category   string
}

// loldriversCorpus indexes high-impact BYOVD drivers by lowercased filename.
var loldriversCorpus = map[string]loldriverEntry{
	"rtcore64.sys": {
		Name:       "RTCore64.sys",
		Vendor:     "Micro-Star (MSI Afterburner)",
		CVE:        "CVE-2019-16098",
		Capability: "arbitrary kernel physical/virtual memory read/write and MSR access",
		Category:   "BYOVD/EDR killer",
	},
	"rtcore32.sys": {
		Name:       "RTCore32.sys",
		Vendor:     "Micro-Star (MSI Afterburner)",
		CVE:        "CVE-2019-16098",
		Capability: "arbitrary kernel physical/virtual memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"dbutil_2_3.sys": {
		Name:       "dbutil_2_3.sys",
		Vendor:     "Dell (BIOS Update Utility)",
		CVE:        "CVE-2021-21551",
		Capability: "arbitrary kernel memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"dbutildrv2.sys": {
		Name:       "DBUtilDrv2.sys",
		Vendor:     "Dell (BIOS Update Utility)",
		CVE:        "CVE-2021-36276",
		Capability: "arbitrary kernel memory read/write and I/O port access",
		Category:   "BYOVD/EDR killer",
	},
	"iqvw64e.sys": {
		Name:       "iqvw64e.sys",
		Vendor:     "Intel (Network Adapter Diagnostic Driver)",
		CVE:        "CVE-2015-2291",
		Capability: "arbitrary kernel memory read/write and unsigned driver mapping (kdmapper)",
		Category:   "BYOVD/driver mapper",
	},
	"procexp152.sys": {
		Name:       "procexp152.sys",
		Vendor:     "Microsoft Sysinternals (Process Explorer)",
		CVE:        "loldrivers.io (abused signed utility driver)",
		Capability: "arbitrary process termination and kernel handle duplication",
		Category:   "BYOVD/EDR killer",
	},
	"procexp.sys": {
		Name:       "procexp.sys",
		Vendor:     "Microsoft Sysinternals (Process Explorer)",
		CVE:        "loldrivers.io (abused signed utility driver)",
		Capability: "arbitrary process termination and kernel handle duplication",
		Category:   "BYOVD/EDR killer",
	},
	"gdrv.sys": {
		Name:       "gdrv.sys",
		Vendor:     "GIGABYTE Technology",
		CVE:        "CVE-2018-19320",
		Capability: "arbitrary physical memory read/write and DSE bypass",
		Category:   "BYOVD/EDR killer",
	},
	"asrdrv106.sys": {
		Name:       "AsrDrv106.sys",
		Vendor:     "ASRock",
		CVE:        "CVE-2020-15368",
		Capability: "arbitrary physical memory, CR, and MSR read/write",
		Category:   "BYOVD/EDR killer",
	},
	"asrdrv104.sys": {
		Name:       "AsrDrv104.sys",
		Vendor:     "ASRock",
		CVE:        "CVE-2020-15368",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"zam64.sys": {
		Name:       "zam64.sys",
		Vendor:     "Zemana AntiMalware",
		CVE:        "CVE-2021-31728",
		Capability: "arbitrary process termination and privilege escalation (Terminator EDR killer)",
		Category:   "BYOVD/EDR killer",
	},
	"zamguard64.sys": {
		Name:       "zamguard64.sys",
		Vendor:     "Zemana AntiMalware",
		CVE:        "CVE-2021-31728",
		Capability: "arbitrary process termination and privilege escalation (Terminator EDR killer)",
		Category:   "BYOVD/EDR killer",
	},
	"truesight.sys": {
		Name:       "truesight.sys",
		Vendor:     "Adlice (RogueKiller TrueSight)",
		CVE:        "CVE-2022-42045",
		Capability: "arbitrary process termination (abused by ransomware EDR killers)",
		Category:   "BYOVD/EDR killer",
	},
	"mhyprot2.sys": {
		Name:       "mhyprot2.sys",
		Vendor:     "miHoYo (Anti-Cheat)",
		CVE:        "CVE-2020-36603",
		Capability: "arbitrary kernel memory read/write and process termination",
		Category:   "BYOVD/EDR killer",
	},
	"ene.sys": {
		Name:       "ene.sys",
		Vendor:     "ENE Technology",
		CVE:        "CVE-2020-12446",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"eneio64.sys": {
		Name:       "eneio64.sys",
		Vendor:     "ENE Technology",
		CVE:        "CVE-2020-12446",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"cpuz141.sys": {
		Name:       "cpuz141.sys",
		Vendor:     "CPUID (CPU-Z)",
		CVE:        "CVE-2017-15302",
		Capability: "arbitrary physical memory and MSR read/write",
		Category:   "BYOVD/privilege escalation",
	},
	"bdapiutil.sys": {
		Name:       "BdApiUtil.sys",
		Vendor:     "Baidu Antivirus",
		CVE:        "CVE-2024-51324",
		Capability: "arbitrary process termination",
		Category:   "BYOVD/EDR killer",
	},
	"kprocesshacker.sys": {
		Name:       "kprocesshacker.sys",
		Vendor:     "Process Hacker",
		CVE:        "loldrivers.io (abused signed utility driver)",
		Capability: "arbitrary process termination and kernel memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"processhacker.sys": {
		Name:       "processhacker.sys",
		Vendor:     "Process Hacker",
		CVE:        "loldrivers.io (abused signed utility driver)",
		Capability: "arbitrary process termination and kernel memory access",
		Category:   "BYOVD/EDR killer",
	},
	"viragt64.sys": {
		Name:       "viragt64.sys",
		Vendor:     "TG Soft (Vir.IT eXplorer)",
		CVE:        "loldrivers.io",
		Capability: "arbitrary process termination and kernel memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"atillk64.sys": {
		Name:       "atillk64.sys",
		Vendor:     "AMD / ATI Technologies",
		CVE:        "loldrivers.io",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/privilege escalation",
	},
	"winring0x64.sys": {
		Name:       "WinRing0x64.sys",
		Vendor:     "OpenLibSys",
		CVE:        "CVE-2020-14979",
		Capability: "arbitrary physical memory, MSR, and I/O port read/write",
		Category:   "BYOVD/privilege escalation",
	},
	"speedfan.sys": {
		Name:       "speedfan.sys",
		Vendor:     "Almico (SpeedFan)",
		CVE:        "CVE-2020-15480",
		Capability: "arbitrary physical memory and MSR read/write",
		Category:   "BYOVD/privilege escalation",
	},
	"amifldrv64.sys": {
		Name:       "amifldrv64.sys",
		Vendor:     "American Megatrends (AMI Firmware Update)",
		CVE:        "loldrivers.io",
		Capability: "arbitrary physical memory allocation and kernel write",
		Category:   "BYOVD/privilege escalation",
	},
	"throttlestop.sys": {
		Name:       "ThrottleStop.sys",
		Vendor:     "TechPowerUp (ThrottleStop)",
		CVE:        "CVE-2025-7771",
		Capability: "arbitrary physical memory read/write (abused by AV/EDR killers)",
		Category:   "BYOVD/EDR killer",
	},
	"echo_driver.sys": {
		Name:       "echo_driver.sys",
		Vendor:     "Echo.ac",
		CVE:        "CVE-2023-41444",
		Capability: "arbitrary kernel memory read/write and process handle elevation",
		Category:   "BYOVD/EDR killer",
	},
	"aswarpot.sys": {
		Name:       "aswArPot.sys",
		Vendor:     "Avast (Anti-Rootkit)",
		CVE:        "CVE-2022-26522",
		Capability: "arbitrary process termination (abused by ransomware EDR killers)",
		Category:   "BYOVD/EDR killer",
	},
	"elrawdsk.sys": {
		Name:       "elrawdsk.sys",
		Vendor:     "EldoS (RawDisk)",
		CVE:        "loldrivers.io",
		Capability: "raw disk sector read/write bypassing OS filesystem controls",
		Category:   "BYOVD/wiper",
	},
	"physmem.sys": {
		Name:       "physmem.sys",
		Vendor:     "PhysMem Utility Driver",
		CVE:        "loldrivers.io",
		Capability: "arbitrary physical memory mapping",
		Category:   "BYOVD/privilege escalation",
	},
	"capcom.sys": {
		Name:       "Capcom.sys",
		Vendor:     "Capcom",
		CVE:        "loldrivers.io",
		Capability: "arbitrary Ring-0 shellcode execution with SMEP disabled",
		Category:   "BYOVD/rootkit loader",
	},
	"ksapi64.sys": {
		Name:       "ksapi64.sys",
		Vendor:     "Kingsoft AntiVirus",
		CVE:        "loldrivers.io",
		Capability: "arbitrary process termination",
		Category:   "BYOVD/EDR killer",
	},
	"rwdrv.sys": {
		Name:       "RwDrv.sys",
		Vendor:     "RWEverything",
		CVE:        "CVE-2020-12138",
		Capability: "arbitrary physical memory, PCI, and MSR read/write",
		Category:   "BYOVD/privilege escalation",
	},
	"msio64.sys": {
		Name:       "MsIo64.sys",
		Vendor:     "MICSYS / Patriot",
		CVE:        "CVE-2019-18845",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"glckio2.sys": {
		Name:       "GLCKIo2.sys",
		Vendor:     "ASUSTeK (Aura Sync)",
		CVE:        "CVE-2019-17603",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"pcidump.sys": {
		Name:       "pcidump.sys",
		Vendor:     "PCIDump Utility Driver",
		CVE:        "loldrivers.io",
		Capability: "arbitrary physical memory and PCI configuration access",
		Category:   "BYOVD/privilege escalation",
	},
	"bs_def64.sys": {
		Name:       "BS_Def64.sys",
		Vendor:     "BIOSTAR",
		CVE:        "loldrivers.io",
		Capability: "arbitrary physical memory read/write",
		Category:   "BYOVD/EDR killer",
	},
	"dsefix.sys": {
		Name:       "dsefix.sys",
		Vendor:     "DSEFix",
		CVE:        "loldrivers.io",
		Capability: "Driver Signature Enforcement (DSE) bypass",
		Category:   "BYOVD/DSE bypass",
	},
}

// lookupLOLDriver extracts the normalized basename from a driver name or full
// path (handling both Windows '\' and POSIX '/' separators) and looks it up in
// the curated BYOVD corpus. When the basename has no file extension (for
// example "\Driver\RTCore64"), it also checks basename + ".sys".
func lookupLOLDriver(nameOrPath string) (loldriverEntry, bool) {
	s := strings.TrimSpace(strings.Trim(nameOrPath, `"`))
	if s == "" {
		return loldriverEntry{}, false
	}
	s = strings.ReplaceAll(s, `\`, "/")
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	base := strings.ToLower(strings.TrimSpace(s))
	if base == "" {
		return loldriverEntry{}, false
	}
	if entry, ok := loldriversCorpus[base]; ok {
		return entry, true
	}
	if !strings.Contains(base, ".") {
		if entry, ok := loldriversCorpus[base+".sys"]; ok {
			return entry, true
		}
	}
	return loldriverEntry{}, false
}
