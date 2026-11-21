import { Scan } from "../types"

export const MOCK_SCANS: Record<string, Scan> = {
  // 1. Critical Ransomware-like PE
  "scan-crit-001": {
    id: "scan-crit-001",
    filename: "invoice_dec2024_payment_doc.exe",
    size: 3481600,
    sha256: "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa",
    md5: "84c82835a5d21bbcf75a61706d8ab549",
    sha1: "5ff465c4046d3e7d5812e9b2877ef94e104e138c",
    created_at: new Date(Date.now() - 1000 * 60 * 35).toISOString(),
    status: "done",
    progress_stage: "done",
    filetype: {
      detected: "PE32 executable (GUI) Intel 80386, for MS Windows",
      extension_mismatch: false,
    },
    score: {
      value: 94,
      severity: "critical",
      factors: [
        {
          name: "Ransomware YARA Signature",
          points: 30,
          max_points: 30,
          reason: "Matches known WannaCrypt/Locker encryption routine rules",
        },
        {
          name: "High Section Entropy",
          points: 20,
          max_points: 20,
          reason: "Section .rdata exhibits entropy 7.89 indicating encryption or packing",
        },
        {
          name: "Suspicious API Imports",
          points: 20,
          max_points: 20,
          reason: "Imports CryptEncrypt, VirtualProtect, CreateRemoteThread, and RegSetValueExW",
        },
        {
          name: "VirusTotal Detection Ratio",
          points: 15,
          max_points: 15,
          reason: "64 of 72 security engines flagged this binary as malicious",
        },
        {
          name: "Shadow Copy Deletion String",
          points: 9,
          max_points: 15,
          reason: "Extracted command line invoking vssadmin.exe delete shadows /all /quiet",
        },
      ],
    },
    entropy: {
      overall: 7.74,
      sections: [
        { name: ".text", entropy: 6.42, size: 1048576 },
        { name: ".rdata", entropy: 7.89, size: 1258291 },
        { name: ".data", entropy: 7.62, size: 838860 },
        { name: ".rsrc", entropy: 5.12, size: 335873 },
      ],
    },
    pe: {
      is_pe: true,
      compile_time: "2024-03-14T02:18:44Z",
      sections: [
        { name: ".text", virtual_size: 1045000, raw_size: 1048576, entropy: 6.42 },
        { name: ".rdata", virtual_size: 1250000, raw_size: 1258291, entropy: 7.89 },
        { name: ".data", virtual_size: 830000, raw_size: 838860, entropy: 7.62 },
        { name: ".rsrc", virtual_size: 335000, raw_size: 335873, entropy: 5.12 },
      ],
      imports_by_dll: [
        {
          dll: "KERNEL32.dll",
          functions: [
            { name: "CreateRemoteThread", suspicious: true },
            { name: "VirtualAllocEx", suspicious: true },
            { name: "VirtualProtect", suspicious: true },
            { name: "WriteProcessMemory", suspicious: true },
            { name: "IsDebuggerPresent", suspicious: true },
            { name: "GetProcAddress", suspicious: false },
            { name: "LoadLibraryA", suspicious: false },
          ],
        },
        {
          dll: "ADVAPI32.dll",
          functions: [
            { name: "CryptAcquireContextW", suspicious: true },
            { name: "CryptGenRandom", suspicious: false },
            { name: "CryptEncrypt", suspicious: true },
            { name: "RegSetValueExW", suspicious: true },
            { name: "OpenProcessToken", suspicious: false },
          ],
        },
        {
          dll: "WS2_32.dll",
          functions: [
            { name: "WSAStartup", suspicious: false },
            { name: "connect", suspicious: true },
            { name: "send", suspicious: false },
            { name: "recv", suspicious: false },
          ],
        },
      ],
      anomalies: [
        "Unusually high entropy in non-resource section .rdata",
        "Resource directory points to unmapped memory range",
        "Missing digital signature or invalid Authenticode header",
      ],
      packer_hints: ["Custom Crypter / Polymorphic Wrapper", "Inverted Section Offsets"],
    },
    strings: [
      { value: "vssadmin.exe Delete Shadows /All /Quiet", encoding: "ASCII", tags: ["command", "ransomware"] },
      { value: "bcdedit /set {default} recoveryenabled No", encoding: "ASCII", tags: ["command", "evasion"] },
      { value: "wbadmin DELETE SYSTEMSTATEBACKUP", encoding: "ASCII", tags: ["command"] },
      { value: "YOUR FILES HAVE BEEN ENCRYPTED! Send 0.5 BTC to:", encoding: "Unicode", tags: ["ransom_note"] },
      { value: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", encoding: "ASCII", tags: ["bitcoin", "wallet"] },
      { value: "http://darkoniongateway7x6k.onion/pay", encoding: "ASCII", tags: ["url", "tor"] },
      { value: "Software\\Microsoft\\Windows\\CurrentVersion\\Run", encoding: "Unicode", tags: ["persistence", "registry"] },
      { value: "C:\\ProgramData\\lockfile.tmp", encoding: "ASCII", tags: ["path"] },
      { value: "cmd.exe /c start /wait taskkill /f /im sqlservr.exe", encoding: "ASCII", tags: ["command"] },
      { value: "194.26.29.112:8443", encoding: "ASCII", tags: ["c2", "network"] },
    ],
    yara: [
      {
        rule: "win_ransomware_wanna_variant",
        severity: "critical",
        tags: ["ransomware", "crypto", "evasion"],
        description: "Detects WannaCrypt derivative based on encryption loop and shadow copy wipe command strings",
        matched_strings: ["vssadmin.exe Delete Shadows", "recoveryenabled No", "CryptEncrypt"],
      },
      {
        rule: "suspicious_tor_c2_onion",
        severity: "high",
        tags: ["tor", "c2"],
        description: "Matches onion hidden service gateways inside binary payload",
        matched_strings: ["darkoniongateway7x6k.onion"],
      },
      {
        rule: "pe_high_entropy_packer",
        severity: "medium",
        tags: ["entropy", "packer"],
        description: "Section entropy exceeds 7.8 threshold typical of compressed or encrypted payloads",
        matched_strings: [".rdata (entropy 7.89)"],
      },
    ],
    iocs: {
      ips: ["194.26.29.112", "185.220.101.5", "45.142.214.22"],
      domains: ["darkoniongateway7x6k.onion", "payment-recovery-sync.com", "api-vault-decrypt.net"],
      urls: [
        "http://darkoniongateway7x6k.onion/pay?id=84C82835",
        "https://payment-recovery-sync.com/gate.php",
        "http://194.26.29.112:8443/status",
      ],
      emails: ["decrypt-support@onionmail.org", "recover_team_2024@protonmail.com"],
      registry_keys: [
        "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsRecoveryService",
        "HKCU\\Software\\WannaDecryptor\\Key",
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application",
      ],
      file_paths: [
        "C:\\ProgramData\\lockfile.tmp",
        "C:\\Windows\\System32\\vssadmin.exe",
        "C:\\Users\\Public\\README_DECRYPT.txt",
      ],
    },
    intel: {
      virustotal: {
        status: "ok",
        malicious: 64,
        suspicious: 3,
        harmless: 0,
        undetected: 5,
        threat_label: "trojan.ransom.wannacrypt/gen",
        top_engines: [
          { engine: "Microsoft", result: "Ransom:Win32/WannaCrypt!MSR" },
          { engine: "Kaspersky", result: "Trojan-Ransom.Win32.Wanna.m" },
          { engine: "CrowdStrike", result: "win/malicious_confidence_100% (D)" },
          { engine: "Sophos", result: "Troj/Wanna-G" },
          { engine: "SentinelOne", result: "Static AI - Malicious Ransomware" },
        ],
        first_seen: "2024-03-14T05:22:11Z",
        last_analysis: "2024-11-20T18:40:02Z",
      },
      malwarebazaar: {
        status: "ok",
        signature: "Win32.Ransomware.WannaCrypt",
        tags: ["exe", "ransomware", "wannacry", "cryptor"],
        file_type: "exe",
        first_seen: "2024-03-14 06:12:00 UTC",
        delivery_method: "Phishing email attachment (ZIP)",
        reporter: "abuse_ch_threat_feed",
      },
    },
    ai: {
      status: "ok",
      summary:
        "The uploaded executable demonstrates confirmed high-impact ransomware behavior. It contains routines to disable system recovery by deleting Volume Shadow Copies via vssadmin and modifies startup registry keys for persistence. The binary leverages WinCrypt APIs for payload encryption and reaches out to known malicious C2 addresses.",
      behaviors: [
        "Attempts to delete Volume Shadow Copies to thwart forensic file recovery",
        "Configures persistence via HKLM Run registry key as a faux recovery daemon",
        "Dynamically resolves and invokes CryptEncrypt API on local document directories",
        "Executes process termination commands targeting database and backup services",
        "Establishes outbound TCP socket connections to offshore bulletproof IP infrastructure",
      ],
      why_suspicious: [
        "Extreme entropy (7.89) indicating a packed or encrypted secondary payload",
        "Presence of unencrypted ransom demands specifying cryptocurrency addresses",
        "Direct API calls matching injection and evasion techniques (VirtualProtect + CreateRemoteThread)",
        "Overwhelming consensus across 64 commercial antivirus engines on VirusTotal",
      ],
      likely_family: "WannaCrypt / WanaDecryptor Variant",
      recommended_actions: [
        "Immediately isolate any endpoint where this hash or binary was observed",
        "Block outbound firewall connections to destination IP 194.26.29.112 and domain payment-recovery-sync.com",
        "Audit VSS (Volume Shadow Service) status and verify offline backup integrity",
        "Search active directory logs for execution of vssadmin delete shadows commands",
      ],
    },
  },

  // 2. Medium Packed Executable
  "scan-med-002": {
    id: "scan-med-002",
    filename: "utility_updater_installer.exe",
    size: 917504,
    sha256: "b2d29505c87a552553b6999a093a02a904d96a788bbd6d31bb53d8e9078ab9e2",
    md5: "3b08e2e283b9e4a8ef72856f6c253db9",
    sha1: "9b3433df2f6d0f9899e30a59f518e3ec893081e7",
    created_at: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    status: "done",
    progress_stage: "done",
    filetype: {
      detected: "PE32 executable (console) Intel 80386 (stripped to external PDB), for MS Windows",
      extension_mismatch: false,
    },
    score: {
      value: 52,
      severity: "medium",
      factors: [
        {
          name: "Packed Binary (UPX)",
          points: 20,
          max_points: 20,
          reason: "UPX section headers (UPX0, UPX1) detected with collapsed import table",
        },
        {
          name: "Elevated Section Entropy",
          points: 15,
          max_points: 20,
          reason: "UPX1 section shows 7.61 entropy, typical of compressed executable code",
        },
        {
          name: "Low AV Consensus",
          points: 10,
          max_points: 20,
          reason: "Flagged as generic suspicious/packer by 5 engines, clean by majority",
        },
        {
          name: "Anomalous Virtual Size",
          points: 7,
          max_points: 10,
          reason: "Section UPX0 has 0 raw size but large virtual reservation (unpack target)",
        },
      ],
    },
    entropy: {
      overall: 7.22,
      sections: [
        { name: "UPX0", entropy: 0.0, size: 0 },
        { name: "UPX1", entropy: 7.61, size: 688128 },
        { name: ".rsrc", entropy: 4.88, size: 229376 },
      ],
    },
    pe: {
      is_pe: true,
      compile_time: "2023-11-09T14:22:01Z",
      sections: [
        { name: "UPX0", virtual_size: 1474560, raw_size: 0, entropy: 0.0 },
        { name: "UPX1", virtual_size: 690000, raw_size: 688128, entropy: 7.61 },
        { name: ".rsrc", virtual_size: 230000, raw_size: 229376, entropy: 4.88 },
      ],
      imports_by_dll: [
        {
          dll: "KERNEL32.DLL",
          functions: [
            { name: "LoadLibraryA", suspicious: false },
            { name: "GetProcAddress", suspicious: false },
            { name: "VirtualProtect", suspicious: true },
            { name: "ExitProcess", suspicious: false },
          ],
        },
      ],
      anomalies: [
        "First section has SizeOfRawData equal to zero but large VirtualSize",
        "Extremely sparse import table (characteristic of runtime unpacker stub)",
      ],
      packer_hints: ["UPX 3.96 or derivative", "Known compression utility"],
    },
    strings: [
      { value: "UPX0", encoding: "ASCII", tags: ["packer", "upx"] },
      { value: "UPX1", encoding: "ASCII", tags: ["packer", "upx"] },
      { value: "3.96", encoding: "ASCII", tags: ["version"] },
      { value: "This program cannot be run in DOS mode.", encoding: "ASCII", tags: ["header"] },
      { value: "http://updates.utilitypack-download.net/check.json", encoding: "ASCII", tags: ["url"] },
      { value: "Software\\UtilityApp\\Settings", encoding: "Unicode", tags: ["registry"] },
    ],
    yara: [
      {
        rule: "packer_upx_generic",
        severity: "medium",
        tags: ["packer", "upx"],
        description: "Standard UPX executable compression signature",
        matched_strings: ["UPX0", "UPX1", "LoadLibraryA", "VirtualProtect"],
      },
    ],
    iocs: {
      ips: ["104.21.72.198"],
      domains: ["updates.utilitypack-download.net"],
      urls: ["http://updates.utilitypack-download.net/check.json"],
      emails: [],
      registry_keys: ["HKCU\\Software\\UtilityApp\\Settings"],
      file_paths: ["C:\\Program Files (x86)\\UtilityPack\\updater.exe"],
    },
    intel: {
      virustotal: {
        status: "ok",
        malicious: 5,
        suspicious: 4,
        harmless: 22,
        undetected: 41,
        threat_label: "suspicious.packer.upx/gen",
        top_engines: [
          { engine: "Avast", result: "Win32:Evo-gen [Susp]" },
          { engine: "AVG", result: "Win32:Evo-gen [Susp]" },
          { engine: "ClamAV", result: "Win.Packer.Upx-39" },
        ],
        first_seen: "2023-11-12T10:00:15Z",
        last_analysis: "2024-11-18T12:05:00Z",
      },
      malwarebazaar: {
        status: "not_found",
      },
    },
    ai: {
      status: "ok",
      summary:
        "This binary is compressed using the standard UPX packing utility. While packing is frequently used by legitimate installers to save space, it also obfuscates code and conceals functional imports from static inspection. Only minimal indicators were found; further dynamic sandboxing is recommended to inspect unpacked behavior.",
      behaviors: [
        "Unpacks code into virtual memory address space during initialization",
        "Attempts HTTP check to a software update domain upon startup",
        "Minimal API footprint before decompression routine unpacks main code",
      ],
      why_suspicious: [
        "Use of runtime packer concealing underlying functionality",
        "Heuristic detection by 5 AV engines flagging general suspicion",
      ],
      likely_family: "Generic UPX Compressed Utility",
      recommended_actions: [
        "Unpack the sample using 'upx -d' and resubmit the unpacked executable for static analysis",
        "Verify publisher certificate or origin of utility_updater_installer.exe",
      ],
    },
  },

  // 3. Clean Text File
  "scan-clean-003": {
    id: "scan-clean-003",
    filename: "system_architecture_spec_v2.txt",
    size: 24576,
    sha256: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb",
    md5: "5d41402abc4b2a76b9719d911017c592",
    sha1: "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed",
    created_at: new Date(Date.now() - 1000 * 60 * 180).toISOString(),
    status: "done",
    progress_stage: "done",
    filetype: {
      detected: "Unicode text, UTF-8 text, with CRLF line terminators",
      extension_mismatch: false,
    },
    score: {
      value: 0,
      severity: "clean",
      factors: [
        {
          name: "Plain Text Document",
          points: 0,
          max_points: 0,
          reason: "No executable code, PE headers, or binary structures present",
        },
        {
          name: "Normal Entropy",
          points: 0,
          max_points: 20,
          reason: "Natural English prose entropy (4.38)",
        },
        {
          name: "No Threat Signatures",
          points: 0,
          max_points: 30,
          reason: "Zero matching YARA rules or malicious patterns",
        },
      ],
    },
    entropy: {
      overall: 4.38,
      sections: [],
    },
    pe: {
      is_pe: false,
    },
    strings: [
      { value: "Hind Imperium Architecture Overview", encoding: "UTF-8", tags: ["text"] },
      { value: "Microservices communicating via asynchronous Redis queues", encoding: "UTF-8", tags: ["text"] },
      { value: "https://github.com/hind-imperium/platform", encoding: "ASCII", tags: ["url"] },
      { value: "Contact dev@hindimperium.internal for questions", encoding: "ASCII", tags: ["email"] },
    ],
    yara: [],
    iocs: {
      ips: [],
      domains: ["github.com", "hindimperium.internal"],
      urls: ["https://github.com/hind-imperium/platform"],
      emails: ["dev@hindimperium.internal"],
      registry_keys: [],
      file_paths: [],
    },
    intel: {
      virustotal: {
        status: "ok",
        malicious: 0,
        suspicious: 0,
        harmless: 65,
        undetected: 7,
        threat_label: "clean",
        top_engines: [
          { engine: "Microsoft", result: "Clean" },
          { engine: "Kaspersky", result: "Clean" },
          { engine: "Google", result: "Clean" },
        ],
        first_seen: "2024-01-05T08:15:30Z",
        last_analysis: "2024-11-21T02:00:00Z",
      },
      malwarebazaar: {
        status: "not_found",
      },
    },
    ai: {
      status: "ok",
      summary:
        "The submitted file is a standard UTF-8 text document detailing software architecture. No malicious code, macros, shellcode sequences, or exploitation artifacts were discovered. The file is considered completely safe.",
      behaviors: ["No executable capabilities present (non-executable plain text file)"],
      why_suspicious: ["File exhibits no suspicious characteristics whatsoever"],
      recommended_actions: ["No security action required. File is benign."],
    },
  },

  // 4. Scan in Progress
  "scan-prog-004": {
    id: "scan-prog-004",
    filename: "suspicious_invoice_attachment.pdf",
    size: 1542000,
    sha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
    md5: "098f6bcd4621d373cade4e832627b4f6",
    sha1: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
    created_at: new Date(Date.now() - 1000 * 12).toISOString(),
    status: "running",
    progress_stage: "entropy",
    filetype: {
      detected: "PDF document, version 1.7",
      extension_mismatch: false,
    },
    score: {
      value: 0,
      severity: "clean",
      factors: [],
    },
    entropy: {
      overall: 0,
      sections: [],
    },
    strings: [],
    yara: [],
    iocs: { ips: [], domains: [], urls: [], emails: [], registry_keys: [], file_paths: [] },
    intel: {
      virustotal: { status: "disabled" },
      malwarebazaar: { status: "disabled" },
    },
    ai: {
      status: "unavailable",
      summary: "Analysis in progress...",
      behaviors: [],
      why_suspicious: [],
      recommended_actions: [],
    },
  },

  // 5. Failed Scan
  "scan-fail-005": {
    id: "scan-fail-005",
    filename: "corrupted_firmware_dump.bin",
    size: 33554432,
    sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    md5: "d41d8cd98f00b204e9800998ecf8427e",
    sha1: "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    created_at: new Date(Date.now() - 1000 * 60 * 45).toISOString(),
    status: "failed",
    progress_stage: "failed",
    error: "File analysis aborted: Memory limit exceeded while decompressing corrupt nested TAR stream.",
    filetype: {
      detected: "data (binary stream)",
      extension_mismatch: false,
    },
    score: {
      value: 0,
      severity: "clean",
      factors: [],
    },
    entropy: { overall: 0, sections: [] },
    strings: [],
    yara: [],
    iocs: { ips: [], domains: [], urls: [], emails: [], registry_keys: [], file_paths: [] },
    intel: {
      virustotal: { status: "error" },
      malwarebazaar: { status: "error" },
    },
    ai: {
      status: "unavailable",
      summary: "Analysis could not complete due to worker process error.",
      behaviors: [],
      why_suspicious: [],
      recommended_actions: ["Re-upload after validating file archive integrity."],
    },
  },

  // 6. Unknown to both intel sources
  "scan-unk-006": {
    id: "scan-unk-006",
    filename: "internal_compiled_build_tool.exe",
    size: 2097152,
    sha256: "7d793037a0760186574b0282f2f435e7b1e50774690f697c41c8f7372464a329",
    md5: "c4ca4238a0b923820dcc509a6f75849b",
    sha1: "356a192b7913b04c54574d18c28d46e6395428ab",
    created_at: new Date(Date.now() - 1000 * 60 * 240).toISOString(),
    status: "done",
    progress_stage: "done",
    filetype: {
      detected: "PE32+ executable (console) x86-64, for MS Windows",
      extension_mismatch: false,
    },
    score: {
      value: 12,
      severity: "low",
      factors: [
        {
          name: "Unsigned Executable",
          points: 10,
          max_points: 20,
          reason: "Binary does not possess a valid Microsoft Authenticode signature",
        },
        {
          name: "Standard Section Entropy",
          points: 2,
          max_points: 20,
          reason: "Section .text entropy 6.12 within normal compiler output parameters",
        },
      ],
    },
    entropy: {
      overall: 5.92,
      sections: [
        { name: ".text", entropy: 6.12, size: 1048576 },
        { name: ".rdata", entropy: 4.88, size: 524288 },
        { name: ".data", entropy: 3.22, size: 262144 },
      ],
    },
    pe: {
      is_pe: true,
      compile_time: "2024-11-21T18:02:11Z",
      sections: [
        { name: ".text", virtual_size: 1040000, raw_size: 1048576, entropy: 6.12 },
        { name: ".rdata", virtual_size: 520000, raw_size: 524288, entropy: 4.88 },
        { name: ".data", virtual_size: 260000, raw_size: 262144, entropy: 3.22 },
      ],
      imports_by_dll: [
        {
          dll: "KERNEL32.dll",
          functions: [
            { name: "CreateFileW", suspicious: false },
            { name: "ReadFile", suspicious: false },
            { name: "WriteFile", suspicious: false },
            { name: "CloseHandle", suspicious: false },
          ],
        },
      ],
      anomalies: [],
      packer_hints: [],
    },
    strings: [
      { value: "Hind Tooling Internal CLI v1.0", encoding: "ASCII", tags: ["text"] },
      { value: "Usage: build-tool [options] <target>", encoding: "ASCII", tags: ["text"] },
    ],
    yara: [],
    iocs: {
      ips: [],
      domains: [],
      urls: [],
      emails: [],
      registry_keys: [],
      file_paths: ["C:\\Dev\\Build\\main.go"],
    },
    intel: {
      virustotal: {
        status: "not_found",
      },
      malwarebazaar: {
        status: "not_found",
      },
    },
    ai: {
      status: "ok",
      summary:
        "This sample is a newly compiled 64-bit Windows binary that is entirely unknown to public threat repositories (VirusTotal and MalwareBazaar). Note that a lookup miss is NOT proof of safety, as novel malware or custom internal utilities frequently have zero historical telemetry. Static analysis reveals benign file-handling imports and normal code entropy.",
      behaviors: [
        "Normal standard I/O and file access API calls",
        "Clean structure generated by Go/Rust compiler toolchain",
      ],
      why_suspicious: [
        "Zero prior sightings in global threat intelligence databases",
        "Absence of code-signing Authenticode certificate",
      ],
      recommended_actions: [
        "Verify internal provenance with development teams before executing",
        "Sign production binaries with corporate code-signing certificates",
      ],
    },
  },
}
