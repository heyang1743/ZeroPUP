#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace zeropup {

enum class TargetKind {
    File,
    Process,
    RegistryRun,
    ScheduledTask,
    WindowsService,
    IfeoHijack,
    ShortcutHijack,
    KernelDriver,
    MinifilterDriver,
    ServiceDllHijack,
    ClassFilterHijack,
    RegistryHijack,
    ComHijack,
    UserChoiceHijack,
    AmsiTamper,
    DesktopShellHijack,
};

inline std::string targetKindToString(TargetKind k)
{
    switch (k) {
    case TargetKind::File:              return "file";
    case TargetKind::Process:           return "process";
    case TargetKind::RegistryRun:       return "registry_run";
    case TargetKind::ScheduledTask:     return "scheduled_task";
    case TargetKind::WindowsService:    return "windows_service";
    case TargetKind::IfeoHijack:        return "ifeo_hijack";
    case TargetKind::ShortcutHijack:    return "shortcut_hijack";
    case TargetKind::KernelDriver:      return "kernel_driver";
    case TargetKind::MinifilterDriver:  return "minifilter_driver";
    case TargetKind::ServiceDllHijack:  return "service_dll_hijack";
    case TargetKind::ClassFilterHijack: return "class_filter_hijack";
    case TargetKind::RegistryHijack:    return "registry_hijack";
    case TargetKind::ComHijack:         return "com_hijack";
    case TargetKind::UserChoiceHijack:  return "user_choice_hijack";
    case TargetKind::AmsiTamper:        return "amsi_tamper";
    case TargetKind::DesktopShellHijack:return "desktop_shell_hijack";
    }
    return "file";
}

enum class Severity { Low = 1, Medium = 2, High = 3 };

inline std::string severityToString(Severity s)
{
    switch (s) {
    case Severity::Low:    return "low";
    case Severity::Medium: return "medium";
    case Severity::High:   return "high";
    }
    return "medium";
}

inline Severity severityFromString(const std::string &s)
{
    if (s == "high") return Severity::High;
    if (s == "low")  return Severity::Low;
    return Severity::Medium;
}

struct SignatureInfo {
    bool isSigned = false;
    bool isValid = false;
    bool isCatalogSigned = false;
    bool isWhqlThirdParty = false;         // True if signed/nested-signed by MS WHQL Third-Party Hardware Publisher
    bool hasBadDigest = false;             // True if WinVerifyTrust returned TRUST_E_BAD_DIGEST (copied/tampered sig)
    std::string signerName;                // Primary Subject CN / Organization
    std::vector<std::string> allSignerNames; // Primary + all nested (szOID_NESTED_SIGNATURE) signers
    std::string thumbprint;                // SHA-1 cert thumbprint (lowercase hex)
    std::string statusText;                // e.g. "Valid", "Unsigned", "Untrusted"
};

struct PeMetadata {
    bool hasVersionInfo = false;
    bool hasUpxSection = false;                // UPX0 / UPX1 / UPX2 packer section present
    bool hasRwxSection = false;                // Any PE section with READ|WRITE|EXECUTE (non-HVCI compliant)
    bool hasBlankDisguisedVersionInfo = false; // Whitespace-padded OriginalFilename (e.g. "   .dll") or FileDescription
    bool isSynapticsInfected = false;          // Triple PE RCDATA fingerprint (DESCRIPTION + valid PE EXERESX + EXEVSNX)
    std::string synapticsVersion;              // Parsed EXEVSNX version string (e.g. "106")
    std::vector<std::string> exportNamesLower; // Up to 256 lowercase PE export function names (for white-signed SDK inspection)
    std::string companyName;
    std::string productName;
    std::string fileDescription;
    std::string originalFilename;
    std::string fileVersion;
};

struct LnkInfo {
    bool valid = false;
    std::wstring targetPath;
    std::wstring arguments;
    std::wstring workingDir;
};

struct ScanTarget {
    TargetKind kind = TargetKind::File;
    std::string displayName;        // Human-readable name (task/service/reg value/exe name)
    std::wstring filePath;          // Associated executable, driver (.sys), DLL, or .lnk file path
    std::wstring commandLine;       // Full raw command line / raw registry value
    std::wstring extraLocation;     // Registry key path, Task path, Service name, or LNK path
    std::wstring extraValueName;    // Registry value name, IFEO image name, or filter driver name
    std::wstring extraMeta;         // Optional: Minifilter altitude, COM CLSID, or service name for filter
    std::wstring baselineValue;     // Optional: Pre-hijack snapshot value for 1-click rollback
    uint32_t serviceType = 0;       // Optional: Win32 service/driver type (1=kernel, 2=FS, etc.)
    uint32_t pid = 0;
};

struct DetectionHit {
    std::string id;                 // Unique finding ID for UI selection & remediation
    TargetKind targetKind = TargetKind::File;
    std::string ruleId;
    std::string ruleName;
    std::string engineName;
    std::string category;           // adware / downloader / persistence / hijack / driver / byovd / test
    Severity severity = Severity::Medium;
    std::string displayName;
    std::wstring filePath;
    std::wstring location;          // Registry key / task path / service name / .lnk path
    std::wstring valueName;         // Registry value name, IFEO exe name, or filter entry name
    std::wstring originalArgs;      // For shortcut hijack restoration
    std::wstring baselineValue;     // For registry/driver hijack rollback restoration
    std::wstring relatedService;    // Optional: backing service/driver name (e.g. for ClassFilter/Minifilter)
    std::string signerName;
    bool signatureValid = false;
    std::string sha256;
    std::string evidence;           // Clear human-readable explanation why it matched
    uint32_t pid = 0;
    bool selected = true;
};

struct QuarantineEntry {
    std::string id;
    std::string timestamp;
    std::string displayName;
    std::string ruleId;
    std::string reason;
    std::string sha256;
    std::string originalPathUtf8;
    std::string quarantineFileUtf8;
    std::string targetKind;
    std::string locationUtf8;       // Optional: shortcut/reg key location
    std::string originalArgsUtf8;   // Optional: original shortcut args
    std::string regValueNameUtf8;   // Optional: backed-up registry value name
    uint32_t regValueType = 0;      // Optional: REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ / REG_DWORD
    std::string regDataUtf8;        // Optional: backed-up registry value data (multi-sz encoded with '\n')
};

struct AllowlistEntry {
    std::string id;
    std::string type;               // "sha256" | "path" | "signer"
    std::string value;
    std::string note;
    std::string createdAt;
};

struct GuardEvent {
    std::string id;
    std::string timestamp;
    std::string source;             // "fs_monitor" | "proc_monitor"
    std::string actionTaken;        // "pending" | "quarantined" | "allowed_once" | "allowlisted" | "logged"
    DetectionHit hit;
};

struct EngineInfo {
    std::string id;
    std::string name;
    std::string description;
    bool enabled = true;
    bool futureSlot = false;        // True for planned AV extension slots (YARA / CloudHash / Behavior)
};

} // namespace zeropup
