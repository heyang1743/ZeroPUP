#pragma once

#include <string>
#include <vector>

namespace zeropup {

struct ProgIdResolution {
    bool resolved = false;
    bool isUwpApp = false;
    std::wstring resolvedProgId;
    std::wstring openCommand;
    std::wstring executablePath;
};

struct UrlShortcutInfo {
    bool valid = false;
    std::wstring url;
    std::wstring iconFile;
};

struct WatchedAssocEntry {
    const wchar_t *label;
    const wchar_t *category; // "browser" | "image" | "media" | "document" | "archive"
    bool isUrlProtocol;
};

// Returns all 27 guarded default-app associations across 5 file/protocol categories.
const std::vector<WatchedAssocEntry> &watchedDefaultAppAssociations();

// Maps an association label (e.g. "http", ".jpg", ".mp4", ".pdf", ".zip") to its category.
std::string assocCategoryFromLabel(const std::wstring &label);

// Human-readable category label for display/evidence.
std::string assocCategoryDisplayName(const std::string &category);

// Pure read-only Session-0-safe ProgId -> real executable resolver.
// Searches HKU\<sid>_Classes\<progId> (or HKCU\Software\Classes when sid is empty) then HKLM\SOFTWARE\Classes.
// Supports CurVer indirection (max 2 hops) and recognizes UWP/MSIX AppX* handlers to prevent false positives.
ProgIdResolution resolveProgIdForSid(const std::wstring &sid, const std::wstring &progId);

// Pure read-only .url (Internet Shortcut) parser (max 64 KB; supports UTF-8/ANSI and UTF-16LE BOM).
UrlShortcutInfo inspectUrlShortcut(const std::wstring &urlFilePath);

// Pure text parser exposed for deterministic unit testing.
UrlShortcutInfo parseUrlShortcutContent(const std::string &utf8Content);

// Returns true when the local Windows machine is joined to an Active Directory domain
// (used to avoid false positives on enterprise GPO wallpaper locks).
bool isDomainJoinedMachine();

// Helper to resolve a CLSID's backing binary (InprocServer32 / LocalServer32 / shell\open\command)
// in HKU\<sid>_Classes\CLSID or HKLM\SOFTWARE\Classes\CLSID.
std::wstring resolveClsidBackingPath(const std::wstring &sid, const std::wstring &clsid,
        std::wstring *outRawCommand = nullptr);

} // namespace zeropup
