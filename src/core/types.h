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
};

inline std::string targetKindToString(TargetKind k)
{
    switch (k) {
    case TargetKind::File:            return "file";
    case TargetKind::Process:         return "process";
    case TargetKind::RegistryRun:     return "registry_run";
    case TargetKind::ScheduledTask:   return "scheduled_task";
    case TargetKind::WindowsService:  return "windows_service";
    case TargetKind::IfeoHijack:      return "ifeo_hijack";
    case TargetKind::ShortcutHijack:  return "shortcut_hijack";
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
    std::string signerName;    // Subject CN / Organization
    std::string thumbprint;    // SHA-1 cert thumbprint (lowercase hex)
    std::string statusText;    // e.g. "Valid", "Unsigned", "Untrusted"
};

struct PeMetadata {
    bool hasVersionInfo = false;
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
    std::wstring filePath;          // Associated executable or .lnk file path
    std::wstring commandLine;       // Full raw command line (for Run/Task/Service/Process)
    std::wstring extraLocation;     // Registry key path, Task path, Service name, or LNK target
    std::wstring extraValueName;    // Registry value name or IFEO image name
    uint32_t pid = 0;
};

struct DetectionHit {
    std::string id;                 // Unique finding ID for UI selection & remediation
    TargetKind targetKind = TargetKind::File;
    std::string ruleId;
    std::string ruleName;
    std::string engineName;
    std::string category;           // adware / downloader / persistence / hijack / test
    Severity severity = Severity::Medium;
    std::string displayName;
    std::wstring filePath;
    std::wstring location;          // Registry key / task path / service name / .lnk path
    std::wstring valueName;         // Registry value name or IFEO exe name
    std::wstring originalArgs;      // For shortcut hijack restoration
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
    std::string locationUtf8;       // Optional: shortcut/reg location
    std::string originalArgsUtf8;   // Optional: original shortcut args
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
