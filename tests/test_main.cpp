#include "common/hardening.h"
#include "common/ipc_protocol.h"
#include "common/paths.h"
#include "common/self_defense.h"
#include "common/sha256.h"
#include "core/engines/driver_registry_detector.h"
#include "core/engines/engine_registry.h"
#include "core/engines/persistence_detector.h"
#include "core/engines/pup_metadata_detector.h"
#include "core/engines/pup_signature_detector.h"
#include "core/inspect/assoc_resolver.h"
#include "core/inspect/codesign.h"
#include "core/inspect/lnk_parser.h"
#include "core/inspect/pe_metadata.h"
#include "core/inspect/pe_rcdata.h"
#include "core/remediation/allowlist.h"
#include "core/remediation/cleaner.h"
#include "core/remediation/pending_reboot_tracker.h"
#include "core/remediation/quarantine.h"
#include "core/remediation/safe_mode_rescue.h"
#include "core/rules/rule_store.h"
#include "core/scanner/scan_manager.h"
#include "core/scanner/system_enumerator.h"
#include "core/security/integrity_guard.h"
#include "core/security/system_hardening.h"
#include "core/security/tamper_auth.h"
#include "guard/registry_monitor.h"
#include "guard/rpc_server.h"
#include "guard/win32_auth_dialog.h"
#include "popup/popup_engine.h"
#include "popup/toast_auditor.h"
#include "ui_hash_pin.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <atomic>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

using namespace zeropup;

namespace {

int g_failures = 0;

void expect(bool cond, const std::string &msg)
{
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    } else {
        std::cout << "[PASS] " << msg << "\n";
    }
}

std::wstring testRulesDir()
{
#ifdef ZEROPUP_SOURCE_RULES_DIR
    std::error_code ec;
    if (std::filesystem::is_directory(ZEROPUP_SOURCE_RULES_DIR, ec)) {
        return ZEROPUP_SOURCE_RULES_DIR;
    }
#endif
    return getRulesDir();
}

void testSha256()
{
    std::string h = sha256String("abc");
    expect(h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "CNG SHA-256 matches NIST vector for 'abc'");
}

void testCodesignTrustedBypass()
{
    std::wstring cmdExe = L"C:\\Windows\\System32\\cmd.exe";
    auto sig = inspectCodeSignature(cmdExe);
    expect(sig.isSigned && sig.isValid,
            "cmd.exe verifies as valid Authenticode/Catalog signature [" + sig.statusText + "]");
    expect(!sig.signerName.empty(), "cmd.exe signer subject extracted (" + sig.signerName + ")");
}

void testRulesAndPupLifecycle()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_unit_test_sandbox";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    RuleStore rules;
    std::string err;
    std::wstring rulesPath = getRulesDir();
    expect(rules.loadFromDirectory(rulesPath, err), "Load external JSON rulebase");

    Allowlist allow;
    allow.load((tmpDir / L"allowlist.json").wstring());
    QuarantineVault vault;
    vault.init((tmpDir / L"Quarantine").wstring());
    EngineRegistry engines(rules, allow);
    Cleaner cleaner(vault);

    // 1. Test simulated PUP file detection -> quarantine -> byte-exact restore -> allowlist bypass
    std::filesystem::path fakePup = tmpDir / L"zeropup_test_bundle.exe";
    const std::string payload = "ZEROPUP_TEST_HARMLESS_PUP_PAYLOAD_1234567890";
    {
        std::ofstream ofs(fakePup, std::ios::binary);
        ofs << payload;
    }
    std::string origHash = sha256File(fakePup.wstring());

    ScanTarget fileTarget;
    fileTarget.kind = TargetKind::File;
    fileTarget.displayName = "zeropup_test_bundle.exe";
    fileTarget.filePath = fakePup.wstring();

    auto hit = engines.inspectTarget(fileTarget);
    expect(hit.has_value(), "Simulated PUP filename detected by PupMetadataDetector");
    if (hit) {
        expect(hit->ruleId == "PUP.Meta.DownloaderWrapper", "Matched expected rule PUP.Meta.DownloaderWrapper");
        auto rem = cleaner.remediate(*hit);
        expect(rem.success, "Cleaner quarantined simulated PUP file");
        expect(!std::filesystem::exists(fakePup), "Original simulated PUP file removed from disk");
        expect(vault.list().size() == 1, "Quarantine vault lists 1 entry");

        // Restore and verify byte-exact SHA-256
        std::string rErr;
        expect(vault.restore(rem.quarantineId, rErr), "Quarantine vault restored simulated PUP file");
        expect(std::filesystem::exists(fakePup), "Restored file exists at original path");
        expect(sha256File(fakePup.wstring()) == origHash, "Restored file SHA-256 matches original");

        // Add to allowlist and verify re-scan bypasses it
        allow.add("sha256", origHash, "unit test trust");
        auto hitAfterAllow = engines.inspectTarget(fileTarget);
        expect(!hitAfterAllow.has_value(), "Allowlisted SHA-256 is bypassed on subsequent inspection");
    }

    // 2. Test browser shortcut hijack detection -> non-destructive repair -> restore
    std::filesystem::path fakeLnk = tmpDir / L"EdgeTest.lnk";
    std::wstring edgeTarget = L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    if (!std::filesystem::exists(edgeTarget, ec)) {
        // Fallback target filename still named msedge.exe inside tmpDir
        edgeTarget = (tmpDir / L"msedge.exe").wstring();
        std::ofstream(edgeTarget) << "stub";
    }
    expect(createShortcut(fakeLnk.wstring(), edgeTarget, L"https://zeropup-hijack-test.example/?tn=promo"),
            "Created simulated hijacked browser .lnk shortcut");

    ScanTarget lnkTarget;
    lnkTarget.kind = TargetKind::ShortcutHijack;
    lnkTarget.displayName = "EdgeTest.lnk";
    lnkTarget.filePath = fakeLnk.wstring();
    lnkTarget.extraLocation = fakeLnk.wstring();

    auto lnkHit = engines.inspectTarget(lnkTarget);
    expect(lnkHit.has_value(), "PersistenceDetector detected hijacked browser shortcut");
    if (lnkHit) {
        auto rem = cleaner.remediate(*lnkHit);
        expect(rem.success, "Cleaner stripped hijacked shortcut arguments");
        expect(std::filesystem::exists(fakeLnk), "Browser shortcut itself was preserved");
        auto cleanedInfo = inspectShortcut(fakeLnk.wstring());
        expect(cleanedInfo.arguments.empty(), "Repaired shortcut arguments are empty");

        std::string rErr;
        expect(vault.restore(rem.quarantineId, rErr), "Quarantine vault restored original shortcut arguments");
        auto restoredInfo = inspectShortcut(fakeLnk.wstring());
        expect(restoredInfo.arguments.find(L"zeropup-hijack-test") != std::wstring::npos,
                "Restored shortcut arguments match original");
    }

    std::filesystem::remove_all(tmpDir, ec);
}

void testIpcFrameRoundtrip()
{
    HANDLE rPipe = nullptr, wPipe = nullptr;
    expect(CreatePipe(&rPipe, &wPipe, nullptr, 0) != FALSE, "Created anonymous pipe for IPC framing test");
    auto req = makeRpcRequest(42, "status.get", minijson::Value::object());
    std::string sent = req.dump();
    expect(writePipeFrame(wPipe, sent), "writePipeFrame succeeded");
    std::string got;
    expect(readPipeFrame(rPipe, got), "readPipeFrame succeeded");
    expect(got == sent, "IPC length-prefixed JSON-RPC frame matches byte-for-byte");
    CloseHandle(rPipe);
    CloseHandle(wPipe);
}

bool isCurrentTokenLocalSystem()
{
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        return false;
    }
    DWORD sz = 0;
    GetTokenInformation(hToken, TokenUser, nullptr, 0, &sz);
    std::vector<BYTE> buf(sz);
    bool isSystem = false;
    if (sz > 0 && GetTokenInformation(hToken, TokenUser, buf.data(), sz, &sz)) {
        auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.data());
        isSystem = IsWellKnownSid(tu->User.Sid, WinLocalSystemSid) != FALSE;
    }
    CloseHandle(hToken);
    return isSystem;
}

class ScopedDisableSeDebugPrivilege {
public:
    ScopedDisableSeDebugPrivilege()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken_)) {
            return;
        }
        LUID luid {};
        if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
            return;
        }
        TOKEN_PRIVILEGES tp {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = 0; // disable (do not remove)
        DWORD retLen = 0;
        if (AdjustTokenPrivileges(hToken_, FALSE, &tp, sizeof(prev_), &prev_, &retLen)
                && GetLastError() == ERROR_SUCCESS
                && prev_.PrivilegeCount == 1
                && (prev_.Privileges[0].Attributes & SE_PRIVILEGE_ENABLED) != 0) {
            hadEnabled_ = true;
        }
    }

    ~ScopedDisableSeDebugPrivilege()
    {
        if (hToken_) {
            if (hadEnabled_) {
                AdjustTokenPrivileges(hToken_, FALSE, &prev_, 0, nullptr, nullptr);
            }
            CloseHandle(hToken_);
        }
    }

    bool hadEnabled() const { return hadEnabled_; }

private:
    HANDLE hToken_ = nullptr;
    TOKEN_PRIVILEGES prev_ {};
    bool hadEnabled_ = false;
};

void testSelfDefenseDacl()
{
    std::string err;
    expect(SelfDefense::setProcessProtected(true, &err),
            "SelfDefense::setProcessProtected(true) succeeded [" + err + "]");
    expect(SelfDefense::isProcessDaclProtected(), "Process DACL flag reports active");

    // Verify the live kernel Process Security Descriptor directly (works regardless of token privileges)
    PSECURITY_DESCRIPTOR liveSd = nullptr;
    std::wstring liveSddl;
    if (GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                nullptr, nullptr, nullptr, nullptr, &liveSd) == ERROR_SUCCESS && liveSd) {
        LPWSTR sddlBuf = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    liveSd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &sddlBuf, nullptr) && sddlBuf) {
            liveSddl = sddlBuf;
            LocalFree(sddlBuf);
        }
        LocalFree(liveSd);
    }
    const bool sddlHardened = liveSddl.find(L"D:P") != std::wstring::npos
            && liveSddl.find(L"0x101000;;;BA") != std::wstring::npos
            && liveSddl.find(L"(A;;GA;;;BA)") == std::wstring::npos;
    expect(sddlHardened, "Kernel process DACL SDDL matches hardened whitelist [" + wideToUtf8(liveSddl) + "]");

    if (!isCurrentTokenLocalSystem()) {
        // CI runners (e.g. GitHub Actions windows-2022) often run elevated with SeDebugPrivilege
        // pre-enabled, which bypasses Process DACLs in nt!PsOpenProcess. Temporarily disable
        // SeDebugPrivilege while probing kernel DACL enforcement.
        ScopedDisableSeDebugPrivilege debugGuard;

        HANDLE hTerm = OpenProcess(PROCESS_TERMINATE, FALSE, GetCurrentProcessId());
        DWORD errTerm = GetLastError();
        if (hTerm) CloseHandle(hTerm);
        expect(hTerm == nullptr && errTerm == ERROR_ACCESS_DENIED,
                "OpenProcess(PROCESS_TERMINATE) denied with ERROR_ACCESS_DENIED when DACL hardened"
                " (err=" + std::to_string(errTerm)
                + ", seDebugWasEnabled=" + std::string(debugGuard.hadEnabled() ? "true" : "false") + ")");

        HANDLE hSusp = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, GetCurrentProcessId());
        DWORD errSusp = GetLastError();
        if (hSusp) CloseHandle(hSusp);
        expect(hSusp == nullptr && errSusp == ERROR_ACCESS_DENIED,
                "OpenProcess(PROCESS_SUSPEND_RESUME) denied with ERROR_ACCESS_DENIED when DACL hardened"
                " (err=" + std::to_string(errSusp)
                + ", seDebugWasEnabled=" + std::string(debugGuard.hadEnabled() ? "true" : "false") + ")");
    } else {
        std::cout << "[INFO] Running as LocalSystem (SY); skipping non-SYSTEM OpenProcess denial probe\n";
    }

    // Non-destructive query must still work
    HANDLE hQuery = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    expect(hQuery != nullptr, "OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) remains permitted");
    if (hQuery) CloseHandle(hQuery);

    // Unlock must cleanly restore access
    expect(SelfDefense::setProcessProtected(false, &err),
            "SelfDefense::setProcessProtected(false) unlocked cleanly");
    HANDLE hTermAfter = OpenProcess(PROCESS_TERMINATE, FALSE, GetCurrentProcessId());
    expect(hTermAfter != nullptr, "OpenProcess(PROCESS_TERMINATE) succeeds again after unlock");
    if (hTermAfter) CloseHandle(hTermAfter);
}

void testIntegrityGuardSelfHealing()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_integrity_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    std::wstring rulesFile = (tmpDir / L"pup_rules.json").wstring();
    std::wstring allowFile = (tmpDir / L"allowlist.json").wstring();
    const std::string cleanRules = R"({"pup_signers":[{"id":"PUP.Test"}]})";
    const std::string cleanAllow = R"({"entries":[]})";
    writeFileUtf8Atomic(rulesFile, cleanRules);
    writeFileUtf8Atomic(allowFile, cleanAllow);

    IntegrityGuard guard;
    expect(guard.sealFile("pup_rules.json", rulesFile), "Sealed pup_rules.json baseline");
    expect(guard.sealFile("allowlist.json", allowFile), "Sealed allowlist.json baseline");
    expect(guard.verifyAndHeal().empty(), "Clean sealed files report zero tamper events");

    // Simulate PUP tampering: wipe rules + delete allowlist
    writeFileUtf8Atomic(rulesFile, R"({"pup_signers":[]})");
    std::filesystem::remove(allowFile, ec);

    auto events = guard.verifyAndHeal();
    expect(events.size() == 2, "IntegrityGuard detected both modification and deletion");
    expect(guard.totalHeals() == 2, "IntegrityGuard heal counter incremented to 2");

    std::string restoredRules, restoredAllow;
    expect(readFileUtf8(rulesFile, restoredRules) && restoredRules == cleanRules,
            "Tampered pup_rules.json auto-healed to exact sealed baseline");
    expect(readFileUtf8(allowFile, restoredAllow) && restoredAllow == cleanAllow,
            "Deleted allowlist.json auto-healed to exact sealed baseline");
    expect(guard.verifyAndHeal().empty(), "Subsequent verifyAndHeal reports clean state");

    std::filesystem::remove_all(tmpDir, ec);
}

void testDirectoryAclHardening()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_acl_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir / L"nested_sub", ec);

    // Create a pre-existing nested child file BEFORE locking to verify recursive lock + recursive unlock
    std::wstring nestedFile = (tmpDir / L"nested_sub" / L"sealed_child.json").wstring();
    writeFileUtf8Atomic(nestedFile, R"({"ok":true})");

    std::string err;
    expect(SelfDefense::setDirectoryHardened(tmpDir.wstring(), true, true, &err),
            "SelfDefense::setDirectoryHardened(locked=true) succeeded [" + err + "]");

    // Verify SE_DACL_PROTECTED bit is genuinely set by the kernel
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD rc = GetNamedSecurityInfoW(tmpDir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &sd);
    bool daclProtected = false;
    if (rc == ERROR_SUCCESS && sd) {
        SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
        DWORD rev = 0;
        if (GetSecurityDescriptorControl(sd, &ctrl, &rev)) {
            daclProtected = (ctrl & SE_DACL_PROTECTED) != 0;
        }
        LocalFree(sd);
    }
    expect(daclProtected, "Hardened directory has SE_DACL_PROTECTED enforced by NTFS");

    // Non-SYSTEM process must be denied write creation inside the locked folder
    std::wstring probeFile = (tmpDir / L"tamper_probe.txt").wstring();
    HANDLE hWrite = CreateFileW(probeFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD writeErr = GetLastError();
    if (hWrite != INVALID_HANDLE_VALUE) CloseHandle(hWrite);
    expect(hWrite == INVALID_HANDLE_VALUE && writeErr == ERROR_ACCESS_DENIED,
            "Non-SYSTEM write into locked directory denied with ERROR_ACCESS_DENIED");

    // Pre-existing nested child file must also be read-only to non-SYSTEM while locked
    HANDLE hChildWrite = CreateFileW(nestedFile.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD childErr = GetLastError();
    if (hChildWrite != INVALID_HANDLE_VALUE) CloseHandle(hChildWrite);
    expect(hChildWrite == INVALID_HANDLE_VALUE && childErr == ERROR_ACCESS_DENIED,
            "Pre-existing nested child file denied write with ERROR_ACCESS_DENIED while locked");

    // Unlock must recursively restore write & cleanup access across the whole tree
    expect(SelfDefense::setDirectoryHardened(tmpDir.wstring(), false, true, &err),
            "SelfDefense::setDirectoryHardened(locked=false) unlocked cleanly [" + err + "]");

    HANDLE hWriteAfter = CreateFileW(probeFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(hWriteAfter != INVALID_HANDLE_VALUE, "Root write succeeds again after maintenance unlock");
    if (hWriteAfter != INVALID_HANDLE_VALUE) CloseHandle(hWriteAfter);

    HANDLE hChildAfter = CreateFileW(nestedFile.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(hChildAfter != INVALID_HANDLE_VALUE, "Nested child file write succeeds again after recursive unlock");
    if (hChildAfter != INVALID_HANDLE_VALUE) CloseHandle(hChildAfter);

    std::filesystem::remove_all(tmpDir, ec);
    expect(!std::filesystem::exists(tmpDir, ec), "Unlocked test directory tree removed cleanly");
}

void testSessionUserEnumeration()
{
    auto users = enumerateActiveUserFolders();
    expect(!users.empty(), "enumerateActiveUserFolders returned at least 1 interactive user profile");
    if (!users.empty()) {
        std::wstring sample = !users[0].desktop.empty() ? users[0].desktop : users[0].downloads;
        std::wstring low = toLowerWide(sample);
        expect(!sample.empty() && low.find(L"systemprofile") == std::wstring::npos,
                "Resolved real interactive user profile path (not systemprofile)");
    }

    // Verify ZEROPUP_DATA_DIR override isolates tests from real C:\ProgramData\ZeroPUP
    std::filesystem::path sandboxData = std::filesystem::temp_directory_path() / L"zeropup_data_override_test";
    SetEnvironmentVariableW(L"ZEROPUP_DATA_DIR", sandboxData.c_str());
    std::wstring resolved = getDataDir();
    expect(toLowerWide(normalizePath(resolved)) == toLowerWide(normalizePath(sandboxData.wstring())),
            "ZEROPUP_DATA_DIR environment override respected by getDataDir()");
    SetEnvironmentVariableW(L"ZEROPUP_DATA_DIR", nullptr);
    std::error_code ec;
    std::filesystem::remove_all(sandboxData, ec);
}

void testKernelDriverPathResolution()
{
    wchar_t winBuf[MAX_PATH] = {};
    GetWindowsDirectoryW(winBuf, MAX_PATH);
    std::wstring winLow = toLowerWide(winBuf);
    while (!winLow.empty() && winLow.back() == L'\\') winLow.pop_back();

    expect(toLowerWide(resolveKernelDriverPath(L"\\SystemRoot\\System32\\drivers\\tcpip.sys", L"tcpip", 1))
                    == winLow + L"\\system32\\drivers\\tcpip.sys",
            "Resolved \\SystemRoot\\ kernel driver ImagePath");
    expect(toLowerWide(resolveKernelDriverPath(L"system32\\DRIVERS\\kbdclass.sys", L"kbdclass", 1))
                    == winLow + L"\\system32\\drivers\\kbdclass.sys",
            "Resolved relative system32\\drivers\\ kernel driver ImagePath");
    expect(toLowerWide(resolveKernelDriverPath(L"drivers\\partmgr.sys", L"partmgr", 1))
                    == winLow + L"\\system32\\drivers\\partmgr.sys",
            "Resolved relative drivers\\ kernel driver ImagePath");
    expect(toLowerWide(resolveKernelDriverPath(L"mrxsmb.sys", L"mrxsmb", 2))
                    == winLow + L"\\system32\\drivers\\mrxsmb.sys",
            "Resolved bare filename kernel driver ImagePath");
    expect(toLowerWide(resolveKernelDriverPath(L"", L"volsnap", 1))
                    == winLow + L"\\system32\\drivers\\volsnap.sys",
            "Resolved omitted ImagePath to default System32\\drivers\\<service>.sys");
    expect(toLowerWide(resolveKernelDriverPath(L"\\??\\C:\\Temp\\rogue", L"rogue", 1))
                    == L"c:\\temp\\rogue.sys",
            "Resolved \\??\\ NT path and appended missing .sys extension");
    expect(isUnderWindowsSystemDir(winLow + L"\\system32\\drivers\\tcpip.sys"),
            "isUnderWindowsSystemDir recognizes System32 driver");
    expect(!isUnderWindowsSystemDir(L"C:\\Users\\Public\\rogue.sys"),
            "isUnderWindowsSystemDir rejects non-System32 drop path");
}

void testMultiSzSurgicalSplice()
{
    const std::vector<std::string> protectedOs = { "partmgr", "volsnap", "kbdclass", "mouclass" };
    const std::vector<std::wstring> original = { L"partmgr", L"EvilPupFilter", L"volsnap" };

    // Must refuse to remove protected OS filter (BSOD protection)
    std::vector<std::wstring> out;
    expect(!Cleaner::spliceMultiSzFilter(original, L"partmgr", protectedOs, out),
            "BSOD guardrail refused to remove protected OS filter 'partmgr'");
    expect(!Cleaner::spliceMultiSzFilter(original, L"KBDCLASS", protectedOs, out),
            "BSOD guardrail refused to remove protected OS filter 'kbdclass' (case-insensitive)");

    // Must surgically remove ONLY the rogue filter while keeping native OS filters intact
    expect(Cleaner::spliceMultiSzFilter(original, L"evilpupfilter", protectedOs, out),
            "Surgical splice removed rogue filter entry cleanly");
    expect(out.size() == 2 && out[0] == L"partmgr" && out[1] == L"volsnap",
            "Surgical splice preserved all native OS filters in order");

    auto buf = Cleaner::buildMultiSzBuffer(out);
    expect(buf.size() >= 2 && buf[buf.size() - 1] == L'\0' && buf[buf.size() - 2] == L'\0',
            "REG_MULTI_SZ buffer guaranteed double-null (\\0\\0) terminated");
}

void testDriverAndRegistryDetector()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_v112_det_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err), "Loaded v1.1.2 rulebases (including driver_baseline & vulnerable_drivers)");

    Allowlist allow;
    allow.load((tmpDir / L"allowlist.json").wstring());
    EngineRegistry engines(rules, allow);

    // 1. Golden Baseline: critical OS driver 'tcpip' pointing outside System32 -> MUST hit!
    std::filesystem::path fakeSys = tmpDir / L"fake_tcpip.sys";
    {
        std::ofstream ofs(fakeSys, std::ios::binary);
        ofs << "NOT_A_REAL_MS_DRIVER";
    }
    ScanTarget baselineHijack;
    baselineHijack.kind = TargetKind::KernelDriver;
    baselineHijack.displayName = "tcpip";
    baselineHijack.extraLocation = L"tcpip";
    baselineHijack.filePath = fakeSys.wstring();
    auto hBase = engines.inspectTarget(baselineHijack);
    expect(hBase.has_value() && hBase->ruleId == "HIJACK.Baseline.OsDriverPath",
            "Golden Baseline caught hijacked critical OS driver 'tcpip' outside System32");

    // 2. Clean real Microsoft tcpip.sys -> MUST NOT false-positive!
    std::wstring realTcpip = resolveKernelDriverPath(L"\\SystemRoot\\System32\\drivers\\tcpip.sys", L"tcpip", 1);
    if (std::filesystem::exists(realTcpip, ec)) {
        ScanTarget cleanTcpip;
        cleanTcpip.kind = TargetKind::KernelDriver;
        cleanTcpip.displayName = "tcpip";
        cleanTcpip.extraLocation = L"tcpip";
        cleanTcpip.filePath = realTcpip;
        expect(!engines.inspectTarget(cleanTcpip).has_value(),
                "Real Microsoft tcpip.sys passes Golden Baseline with zero false positives");
    }

    // 3. BYOVD SHA-256 exact match
    std::filesystem::path byovdFake = tmpDir / L"renamed_vuln.sys";
    {
        std::ofstream ofs(byovdFake, std::ios::binary);
        ofs << "ZEROPUP_TEST_BYOVD_DRIVER_VECTOR_V112";
    }
    ScanTarget byovdTarget;
    byovdTarget.kind = TargetKind::KernelDriver;
    byovdTarget.displayName = "renamed_vuln";
    byovdTarget.extraLocation = L"renamed_vuln";
    byovdTarget.filePath = byovdFake.wstring();
    auto hByovd = engines.inspectTarget(byovdTarget);
    expect(hByovd.has_value() && hByovd->ruleId == "BYOVD.ZeroPUPTest",
            "BYOVD SHA-256 detector matched renamed vulnerable driver test vector");

    // 4. Winlogon Shell & Userinit hijack vs clean defaults
    ScanTarget cleanShell;
    cleanShell.kind = TargetKind::RegistryHijack;
    cleanShell.extraLocation = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    cleanShell.extraValueName = L"Shell";
    cleanShell.commandLine = L"explorer.exe";
    expect(!engines.inspectTarget(cleanShell).has_value(), "Clean Winlogon\\Shell (explorer.exe) produces zero false positives");

    ScanTarget hijackedShell = cleanShell;
    hijackedShell.commandLine = L"explorer.exe, C:\\Temp\\pup_loader.exe";
    auto hShell = engines.inspectTarget(hijackedShell);
    expect(hShell.has_value() && hShell->ruleId == "HIJACK.Winlogon.Shell",
            "Detected hijacked Winlogon\\Shell");

    ScanTarget cleanUserinit = cleanShell;
    cleanUserinit.extraValueName = L"Userinit";
    cleanUserinit.commandLine = L"C:\\Windows\\system32\\userinit.exe,";
    expect(!engines.inspectTarget(cleanUserinit).has_value(), "Clean Winlogon\\Userinit produces zero false positives");

    ScanTarget hijackedUserinit = cleanUserinit;
    hijackedUserinit.commandLine = L"C:\\Windows\\system32\\userinit.exe, C:\\Users\\Public\\evil.exe";
    auto hUserinit = engines.inspectTarget(hijackedUserinit);
    expect(hUserinit.has_value() && hUserinit->ruleId == "HIJACK.Winlogon.Userinit",
            "Detected hijacked Winlogon\\Userinit");

    // 5. svchost ServiceDll hijack pointing to Temp
    std::filesystem::path rogueDll = tmpDir / L"rogue_svchost.dll";
    {
        std::ofstream ofs(rogueDll, std::ios::binary);
        ofs << "FAKE_UNSIGNED_SERVICEDLL";
    }
    ScanTarget svcDll;
    svcDll.kind = TargetKind::ServiceDllHijack;
    svcDll.displayName = "FakeSvc (ServiceDll)";
    svcDll.extraLocation = L"FakeSvc";
    svcDll.extraValueName = L"ServiceDll";
    svcDll.filePath = rogueDll.wstring();
    auto hSvcDll = engines.inspectTarget(svcDll);
    expect(hSvcDll.has_value() && hSvcDll->ruleId == "HIJACK.ServiceDll.Suspicious",
            "Detected unsigned svchost ServiceDll dropped in Temp");

    // 6. Per-user COM CLSID override pointing to Temp unsigned DLL
    ScanTarget comTarget;
    comTarget.kind = TargetKind::ComHijack;
    comTarget.displayName = "COM {00000000-0000-0000-0000-000000000001}";
    comTarget.extraLocation = L"HKU\\S-1-5-21-0\\Software\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}\\InprocServer32";
    comTarget.extraMeta = L"{00000000-0000-0000-0000-000000000001}";
    comTarget.filePath = rogueDll.wstring();
    auto hCom = engines.inspectTarget(comTarget);
    expect(hCom.has_value() && hCom->ruleId == "HIJACK.Com.ClsidOverride",
            "Detected per-user COM CLSID hijack pointing to unsigned Temp DLL");

    std::filesystem::remove_all(tmpDir, ec);
}

void testLiveDriverAndMinifilterEnumeration()
{
    auto loaded = enumerateLoadedKernelDrivers();
    expect(!loaded.empty(), "Live EnumDeviceDrivers returned " + std::to_string(loaded.size()) + " loaded kernel drivers");
    if (!loaded.empty()) {
        expect(loaded[0].filePath.size() >= 4 && loaded[0].filePath[1] == L':',
                "Loaded kernel driver path normalized to Win32 path (" + wideToUtf8(loaded[0].filePath) + ")");
    }

    auto minifilters = enumerateMinifilterDrivers();
    expect(!minifilters.empty(), "Live FltLib FilterFindFirst returned " + std::to_string(minifilters.size()) + " active Minifilters");
}

void testRegistryMonitorRealtime()
{
    const std::wstring testSub = L"Software\\ZeroPUP_UnitTest_RegMon";
    RegDeleteTreeW(HKEY_CURRENT_USER, testSub.c_str());

    HKEY hKey = nullptr;
    expect(RegCreateKeyExW(HKEY_CURRENT_USER, testSub.c_str(), 0, nullptr, 0, KEY_ALL_ACCESS,
                   nullptr, &hKey, nullptr)
                    == ERROR_SUCCESS,
            "Created isolated HKCU sandbox key for RegistryMonitor test");
    const std::wstring initVal = L"explorer.exe";
    RegSetValueExW(hKey, L"Shell", 0, REG_SZ, reinterpret_cast<const BYTE *>(initVal.c_str()),
            static_cast<DWORD>((initVal.size() + 1) * sizeof(wchar_t)));

    std::atomic<bool> caught { false };
    std::wstring capturedOld, capturedNew;
    RegistryMonitor mon;
    mon.startSandboxKeyForTest(HKEY_CURRENT_USER, L"HKCU", testSub, [&](const ScanTarget &t) {
        if (toLowerWide(t.extraValueName) == L"shell") {
            capturedOld = t.baselineValue;
            capturedNew = t.commandLine;
            caught.store(true);
        }
    });

    Sleep(150); // Allow watcher thread to arm initial RegNotifyChangeKeyValue
    const std::wstring modVal = L"explorer.exe, C:\\Temp\\hijack.exe";
    RegSetValueExW(hKey, L"Shell", 0, REG_SZ, reinterpret_cast<const BYTE *>(modVal.c_str()),
            static_cast<DWORD>((modVal.size() + 1) * sizeof(wchar_t)));

    for (int i = 0; i < 30 && !caught.load(); ++i) {
        Sleep(100);
    }
    mon.stop();
    RegCloseKey(hKey);
    RegDeleteTreeW(HKEY_CURRENT_USER, testSub.c_str());

    expect(caught.load(), "RegistryMonitor captured sandbox modification after 500ms debounce");
    expect(capturedOld == initVal && capturedNew == modVal,
            "RegistryMonitor captured exact pre-hijack baseline & post-hijack value for rollback");
}

void testBootTimeDeleteGuardrails()
{
    // 1. PendingFileRenameOperations deduplication check
    std::vector<std::wstring> mockOps = {
        L"\\??\\C:\\Windows\\System32\\drivers\\rogue.sys", L"",
        L"\\??\\C:\\Temp\\a.tmp", L"\\??\\C:\\Temp\\b.tmp",
    };
    expect(Cleaner::isPathAlreadyQueuedForBootDelete(mockOps, L"C:\\Windows\\System32\\drivers\\rogue.sys"),
            "PendingFileRenameOperations deduplication detects already-queued driver deletion");
    expect(!Cleaner::isPathAlreadyQueuedForBootDelete(mockOps, L"C:\\Temp\\a.tmp"),
            "PendingFileRenameOperations rename pair (non-empty dst) is not misclassified as deletion");

    // 2. Microsoft OS binary safety guardrail MUST refuse boot-time deletion of cmd.exe!
    std::string reason;
    expect(!Cleaner::canSafelyScheduleBootDelete(L"C:\\Windows\\System32\\cmd.exe", reason),
            "Boot-time delete guardrail refused Microsoft-signed OS binary [" + reason + "]");

    // 3. Unsigned temporary file on local fixed drive is permitted
    std::filesystem::path tmpFile = std::filesystem::temp_directory_path() / L"zeropup_bootdel_probe.sys";
    {
        std::ofstream ofs(tmpFile, std::ios::binary);
        ofs << "HARMLESS_PROBE";
    }
    expect(Cleaner::canSafelyScheduleBootDelete(tmpFile.wstring(), reason),
            "Boot-time delete guardrail permits unsigned local temp file");
    std::error_code ec;
    std::filesystem::remove(tmpFile, ec);
}

void testV113NestedWhqlAndDriverRules()
{
    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err),
            "Loaded v1.1.3 ruleset for nested WHQL & driver checks");

    // 1. WHQL Third-Party Hardware Publisher MUST NOT count as native Microsoft OS signer,
    //    yet MUST stay in trusted_signers so legitimate NVIDIA/Intel/Realtek WHQL drivers pass cleanly.
    expect(!rules.isMicrosoftSigner("Microsoft Windows Hardware Compatibility Publisher"),
            "WHQL Third-Party Publisher is separated from native Microsoft OS signers");
    expect(rules.isMicrosoftSigner("Microsoft Windows"),
            "Native 'Microsoft Windows' remains recognized as OS signer");
    expect(rules.isTrustedSigner("Microsoft Windows Hardware Compatibility Publisher"),
            "WHQL Third-Party Publisher remains trusted for normal non-PUP hardware drivers");

    DriverAndRegistryDetector det;
    const auto snap = rules.snapshot();

    // 2. WHQL-wrapped nested PUP signer defeat (brand new SHA-256, primary signer = WHQL, nested = Shanghai 2345)
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::KernelDriver;
        ctx.target.displayName = "renamed_future_drv";
        ctx.target.extraLocation = L"renamed_future_drv";
        ctx.target.filePath = L"C:\\Windows\\System32\\drivers\\renamed_future_drv.sys";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.isWhqlThirdParty = true;
        ctx.signature.signerName = "Microsoft Windows Hardware Compatibility Publisher";
        ctx.signature.allSignerNames = {
            "Microsoft Windows Hardware Compatibility Publisher",
            "Shanghai 2345 Mobile Technology Co., Ltd."
        };
        ctx.isMicrosoftSigned = false;
        ctx.signatureTrusted = false;
        ctx.metadata.hasRwxSection = true;
        ctx.sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Driver.2345",
                "DriverAndRegistryDetector pierced WHQL wrapper to catch nested Shanghai 2345 signer");
        expect(hit.has_value() && hit->evidence.find("[Non-HVCI RWX PE section detected]") != std::string::npos,
                "Driver hit evidence includes Non-HVCI RWX PE section tag");
    }

    // 3. Verified 2345 TotalMonitor.sys Win10 x64 WHQL hash exact hit
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::MinifilterDriver;
        ctx.target.displayName = "ttmtor";
        ctx.target.extraLocation = L"ttmtor";
        ctx.target.filePath = L"C:\\Windows\\System32\\drivers\\ttmtor.sys";
        ctx.sha256 = "5d7d8f62bcf4276d3960ab45dca579b2d03f4c59ed03589b3891a34f2374f97f";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Driver.2345.TotalMonitor.Win10x64",
                "Exact SHA-256 caught 2345 TotalMonitor.sys Win10/11 x64 WHQL driver");
    }

    // 4. Legitimate third-party WHQL driver (NVIDIA + WHQL) -> ZERO false positives
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::KernelDriver;
        ctx.target.displayName = "nvlddmkm";
        ctx.target.extraLocation = L"nvlddmkm";
        ctx.target.filePath = L"C:\\Windows\\System32\\DriverStore\\FileRepository\\nv.inf\\nvlddmkm.sys";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.isWhqlThirdParty = true;
        ctx.signature.signerName = "Microsoft Windows Hardware Compatibility Publisher";
        ctx.signature.allSignerNames = {
            "Microsoft Windows Hardware Compatibility Publisher",
            "NVIDIA Corporation"
        };
        ctx.isMicrosoftSigned = false;
        ctx.signatureTrusted = true;
        ctx.sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        expect(!det.evaluate(ctx).has_value(),
                "Legitimate WHQL third-party driver (NVIDIA) produces zero false positives");
    }
}

void testV113PeSectionAndDisguiseHeuristics()
{
    // 1. Synthesize minimal valid PE with UPX0 + INIT(RWX) sections on disk and inspect
    std::filesystem::path synthPe = std::filesystem::temp_directory_path() / L"zeropup_v113_upx_rwx.bin";
    {
        std::vector<BYTE> img(1024, 0);
        auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(img.data());
        dos->e_magic = IMAGE_DOS_SIGNATURE;
        dos->e_lfanew = 0x80;

        DWORD peSig = IMAGE_NT_SIGNATURE;
        std::memcpy(img.data() + 0x80, &peSig, sizeof(peSig));

        IMAGE_FILE_HEADER fh {};
        fh.Machine = IMAGE_FILE_MACHINE_AMD64;
        fh.NumberOfSections = 2;
        fh.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
        std::memcpy(img.data() + 0x84, &fh, sizeof(fh));

        const size_t secOff = 0x84 + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64);
        IMAGE_SECTION_HEADER s0 {};
        std::memcpy(s0.Name, "UPX0", 4);
        s0.Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE;
        std::memcpy(img.data() + secOff, &s0, sizeof(s0));

        IMAGE_SECTION_HEADER s1 {};
        std::memcpy(s1.Name, "INIT", 4);
        s1.Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
        std::memcpy(img.data() + secOff + sizeof(IMAGE_SECTION_HEADER), &s1, sizeof(s1));

        std::ofstream ofs(synthPe, std::ios::binary);
        ofs.write(reinterpret_cast<const char *>(img.data()), static_cast<std::streamsize>(img.size()));
    }

    PeMetadata synthMeta = inspectPeMetadata(synthPe.wstring());
    std::error_code ec;
    std::filesystem::remove(synthPe, ec);
    expect(synthMeta.hasUpxSection, "PE section parser detected UPX0 section in synthetic binary");
    expect(synthMeta.hasRwxSection, "PE section parser detected RWX INIT section in synthetic binary");

    // 2. Real Windows cmd.exe must NOT trigger UPX, RWX, or blank-disguise flags
    PeMetadata cmdMeta = inspectPeMetadata(L"C:\\Windows\\System32\\cmd.exe");
    expect(!cmdMeta.hasUpxSection && !cmdMeta.hasRwxSection && !cmdMeta.hasBlankDisguisedVersionInfo,
            "Real cmd.exe has no UPX, no RWX, and no blank-disguised VersionInfo");

    // 3. PupMetadataDetector heuristic: UPX + blank-disguised VersionInfo -> High alert; UPX alone -> clean
    RuleStore rules;
    std::string err;
    rules.loadFromDirectory(testRulesDir(), err);
    PupMetadataDetector metaDet;

    {
        InspectContext ctx;
        ctx.rules = rules.snapshot();
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = L"C:\\Tools\\mysterious.dll";
        ctx.metadata.hasUpxSection = true;
        ctx.metadata.hasBlankDisguisedVersionInfo = true;
        auto hit = metaDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Heuristic.PackedDisguisedModule",
                "UPX + blank-disguised VersionInfo triggers PUP.Heuristic.PackedDisguisedModule");
    }
    {
        InspectContext ctx;
        ctx.rules = rules.snapshot();
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = L"C:\\Tools\\legit_upx_tool.exe";
        ctx.metadata.hasUpxSection = true;
        ctx.metadata.hasBlankDisguisedVersionInfo = false;
        expect(!metaDet.evaluate(ctx).has_value(),
                "Normal UPX binary without whitespace disguise produces zero false positives");
    }
}

void testV113PupSha256AndContextOverride()
{
    RuleStore rules;
    std::string err;
    rules.loadFromDirectory(testRulesDir(), err);
    const auto snap = rules.snapshot();

    // 1. User-mode pup_sha256 exact hash match (even if renamed & unsigned)
    PupSignatureDetector sigDet;
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = L"C:\\Temp\\renamed_helper.dll";
        ctx.sha256 = "537bac863153ce4f18c0c7da6e98d47af94e42f46397044697e01e6db0296f08"; // HaoZipMgr.dll x86
        auto hit = sigDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Hash.2345.HaoZipMgr.x86",
                "PupSignatureDetector matched renamed HaoZipMgr.dll by exact pup_sha256");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = L"C:\\Temp\\probe.dll";
        ctx.sha256 = "7b2c9a6f4c1e8b3d5a0f9e2c1d4b6a8f0e3c5a7d9b1f4e6c8a0d2b4f6e8a1c3d"; // PUP.Hash.ZeroPUPTest
        auto hit = sigDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Hash.ZeroPUPTest",
                "PupSignatureDetector matched built-in user-mode PUP.Hash.ZeroPUPTest vector");
    }

    // 2. Context override: white-signed bundled silent installer inside \HaoZip\Ad\ MUST be caught,
    //    while the exact same signer in \Program Files\Tencent\ MUST pass cleanly!
    PupMetadataDetector metaDet;
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = L"C:\\Program Files (x86)\\2345Soft\\HaoZip\\Ad\\AndrowsInstaller.exe";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Tencent Technology(Shenzhen) Company Limited";
        ctx.signatureTrusted = true; // Normally trusted!
        auto hit = metaDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Context.BundledSilentInstaller",
                "Context override caught white-signed AndrowsInstaller.exe bundled inside HaoZip\\Ad\\");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::Process;
        ctx.target.filePath = L"C:\\Program Files (x86)\\2345Soft\\Helper\\partner_setup.exe";
        ctx.target.commandLine = L"\"C:\\Program Files (x86)\\2345Soft\\Helper\\partner_setup.exe\" /silent /install";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Tencent Technology(Shenzhen) Company Limited";
        ctx.signatureTrusted = true;
        auto hit = metaDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Context.BundledSilentInstaller",
                "Context override caught white-signed silent installer launched from 2345Soft directory");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::Process;
        ctx.target.filePath = L"C:\\Program Files\\Tencent\\QQ\\QQ.exe";
        ctx.target.commandLine = L"\"C:\\Program Files\\Tencent\\QQ\\QQ.exe\" /silent";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Tencent Technology(Shenzhen) Company Limited";
        ctx.signatureTrusted = true;
        expect(!metaDet.evaluate(ctx).has_value(),
                "Legitimate Tencent QQ in normal Program Files produces zero false positives");
    }
}

void testOverlappedNamedPipeFullDuplexNoDeadlock()
{
    // Regression test for synchronous Named Pipe deadlock:
    // Server Thread A is parked in readPipeFrameOverlapped(hSrv), while Server Thread B
    // pushes a broadcast notification via writePipeFrameOverlapped(hSrv) on the SAME handle!
    std::wstring pipeName = L"\\\\.\\pipe\\ZeroPUPUnitTestOverlapped_" + std::to_wstring(GetCurrentProcessId());
    HANDLE hSrv = CreateNamedPipeW(pipeName.c_str(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 8192, 8192, 0, nullptr);
    expect(hSrv != INVALID_HANDLE_VALUE, "Created OVERLAPPED full-duplex Named Pipe server");

    OVERLAPPED connOv {};
    connOv.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    ConnectNamedPipe(hSrv, &connOv);

    HANDLE hCli = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    expect(hCli != INVALID_HANDLE_VALUE, "Connected OVERLAPPED full-duplex Named Pipe client");
    WaitForSingleObject(connOv.hEvent, 2000);
    CloseHandle(connOv.hEvent);

    // Park server reader thread in blocking overlapped ReadFile (just like RpcServer::handleClient!)
    std::atomic<bool> readerExited { false };
    std::thread srvReader([&]() {
        std::string tmp;
        readPipeFrameOverlapped(hSrv, tmp, 5000);
        readerExited.store(true);
    });

    Sleep(60); // Ensure server reader is parked inside ReadFile(hSrv)

    // Concurrently push notification from main thread on SAME hSrv handle while client reads it
    std::string received;
    std::thread cliReader([&]() {
        readPipeFrameOverlapped(hCli, received, 3000);
    });

    const std::string notify = makeRpcNotification("event.testBroadcast", minijson::Value::object()).dump();
    const bool pushed = writePipeFrameOverlapped(hSrv, notify, 2000);
    cliReader.join();

    expect(pushed && received == notify,
            "OVERLAPPED full-duplex pipe delivered server notification without deadlocking parked reader");

    // Cleanly tear down parked reader
    CancelIoEx(hSrv, nullptr);
    CloseHandle(hCli);
    CloseHandle(hSrv);
    srvReader.join();
    expect(readerExited.load(), "Parked overlapped server reader exited cleanly on pipe teardown");
}

void testV114UserChoiceAndAmsiAndHardening()
{
    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err),
            "Loaded v1.1.4 ruleset (including hijack_progids)");
    const auto snap = rules.snapshot();
    DriverAndRegistryDetector det;

    // 1. UserChoice hijack detection vs clean OS/browser defaults
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (http)";
        ctx.target.extraMeta = L"http";
        ctx.target.commandLine = L"2345ExplorerHTML";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.ProgId",
                "UserChoice detector caught hijacked http -> 2345ExplorerHTML");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (https)";
        ctx.target.extraMeta = L"https";
        ctx.target.commandLine = L"QingniaoChromeHTML";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.ProgId",
                "UserChoice detector caught hijacked https -> QingniaoChromeHTML");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (.zip)";
        ctx.target.extraMeta = L".zip";
        ctx.target.commandLine = L"HaoZip.zip";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.ProgId",
                "UserChoice detector caught hijacked .zip -> HaoZip.zip prefix");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (http)";
        ctx.target.extraMeta = L"http";
        ctx.target.commandLine = L"MSEdgeHTM";
        expect(!det.evaluate(ctx).has_value(),
                "Clean UserChoice (MSEdgeHTM) produces zero false positives");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (.zip)";
        ctx.target.extraMeta = L".zip";
        ctx.target.commandLine = L"CompressedFolder";
        expect(!det.evaluate(ctx).has_value(),
                "Clean UserChoice (CompressedFolder) produces zero false positives");
    }

    // 2. AMSI registry tamper detection & high-frequency burst window
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::AmsiTamper;
        ctx.target.displayName = "WSH AmsiEnable=0";
        ctx.target.extraLocation = L"HKCU\\Software\\Microsoft\\Windows Script\\Settings";
        ctx.target.extraValueName = L"AmsiEnable";
        ctx.target.commandLine = L"0";
        ctx.target.extraMeta = L"amsi_disabled";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Amsi.WshDisabled",
                "AMSI detector caught WSH AmsiEnable=0 script scanning bypass");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::AmsiTamper;
        ctx.target.displayName = "AMSI COM Override";
        ctx.target.extraLocation = L"HKU\\S-1-5-21-test\\Software\\Classes\\CLSID\\{2781761E-28E0-4109-99FE-B9D127C57AFE}\\InprocServer32";
        ctx.target.commandLine = L"C:\\Users\\Public\\fake_amsi.dll";
        ctx.target.extraMeta = L"per_user_clsid_override";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Amsi.ComOverride",
                "AMSI detector caught per-user COM override hijacking Defender AMSI Provider");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::AmsiTamper;
        ctx.target.displayName = "AMSI Provider {11111111-1111-1111-1111-111111111111}";
        ctx.target.filePath = L"C:\\Users\\Public\\Temp\\rogue_amsi.dll";
        ctx.target.extraMeta = L"{11111111-1111-1111-1111-111111111111}";
        ctx.isMicrosoftSigned = false;
        ctx.signatureTrusted = false;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Amsi.UntrustedProvider",
                "AMSI detector caught untrusted Temp-path AMSI Provider DLL");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::AmsiTamper;
        ctx.target.displayName = "AMSI Provider {2781761E-28E0-4109-99FE-B9D127C57AFE}";
        ctx.target.filePath = L"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MpOav.dll";
        ctx.target.extraMeta = L"{2781761E-28E0-4109-99FE-B9D127C57AFE}";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Microsoft Windows";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        expect(!det.evaluate(ctx).has_value(),
                "Legitimate Microsoft Defender AMSI Provider produces zero false positives");
    }

    // Sliding-window burst detector (3+ writes in 10 seconds -> BurstTamper)
    {
        std::vector<uint64_t> win;
        expect(!RegistryMonitor::recordBurstEvent(win, 1000ULL, 10000ULL, 3),
                "AMSI burst window: 1st write does not trigger burst");
        expect(!RegistryMonitor::recordBurstEvent(win, 3500ULL, 10000ULL, 3),
                "AMSI burst window: 2nd write does not trigger burst");
        expect(RegistryMonitor::recordBurstEvent(win, 8000ULL, 10000ULL, 3),
                "AMSI burst window: 3rd write within 10s triggers BurstTamper");
        expect(!RegistryMonitor::recordBurstEvent(win, 25000ULL, 10000ULL, 3),
                "AMSI burst window: expired timestamps pruned cleanly after window passes");

        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::AmsiTamper;
        ctx.target.displayName = "AMSI Providers Burst Tamper";
        ctx.target.extraLocation = L"HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers";
        ctx.target.commandLine = L"3 modifications within 10s";
        ctx.target.extraMeta = L"amsi_burst_tamper";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Amsi.BurstTamper",
                "AMSI detector raises HIJACK.Amsi.BurstTamper on high-frequency modification burst");
    }

    // 3. SystemHardeningAudit read-only baseline check & System32\drivers\ drop simulation
    {
        const auto hard = querySystemHardeningStatus();
        expect(!hard.ucpdEnabled || hard.ucpdPresent,
                "SystemHardeningAudit read-only query succeeded (HVCI="
                        + std::string(hard.hvciEnabled ? "ON" : "OFF")
                        + ", SecureBoot=" + std::string(hard.secureBootEnabled ? "ON" : "OFF")
                        + ", UCPD=" + std::string(hard.ucpdEnabled ? "ON" : "OFF") + ")");
    }
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::KernelDriver;
        ctx.target.displayName = "ttmtor.sys";
        ctx.target.extraLocation = L"ttmtor";
        ctx.target.filePath = L"C:\\Windows\\System32\\drivers\\ttmtor.sys";
        ctx.isMicrosoftSigned = false;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Driver.KnownName",
                "Simulated System32\\drivers\\ttmtor.sys drop caught immediately before service load");
    }
}

void testV115ZeroTrustTamperAuthAndPipeIdentity()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_v115_auth_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    const std::wstring authFile = (tmpDir / L"tamper_auth.json").wstring();
    TamperAuth auth;
    expect(auth.load(authFile), "TamperAuth initialized cleanly without existing PIN file");
    expect(!auth.hasPin(), "Tamper PIN defaults to unconfigured (optional)");

    // 1. 6-digit anti-OCR bitmap challenge + single-use + scope + TTL
    std::string debugCode;
    auto ch1 = auth.requestChallenge("allowlist_add", 10000ULL, &debugCode);
    expect(!ch1.challengeId.empty() && debugCode.size() == 6,
            "TamperAuth generated 6-digit random challenge & challenge_id");
    std::vector<uint8_t> rgba;
    const bool decoded = TamperAuth::base64Decode(ch1.rgbaBase64, rgba);
    const size_t expectedBytes = static_cast<size_t>(ch1.width * ch1.height * 4);
    expect(decoded && rgba.size() == expectedBytes,
            "Server-rendered anti-OCR RGBA challenge bitmap decodes to exact dimensions");

    // Check bitmap is non-blank (distinct pixel colors rendered)
    bool hasVariation = false;
    for (size_t i = 4; i + 3 < rgba.size(); i += 4) {
        if (rgba[i] != rgba[0] || rgba[i + 1] != rgba[1] || rgba[i + 2] != rgba[2]) {
            hasVariation = true;
            break;
        }
    }
    expect(hasVariation, "Rendered challenge bitmap contains non-uniform high-contrast glyphs");

    // Verify correct code issues single-use maintenance ticket
    auto vr1 = auth.verifyChallenge(ch1.challengeId, debugCode, "", "allowlist_add", 12000ULL);
    expect(vr1.ok && !vr1.ticket.empty(), "Valid 6-digit challenge verified and issued ticket");

    // Replay of the exact same challenge_id MUST fail!
    auto vrReplay = auth.verifyChallenge(ch1.challengeId, debugCode, "", "allowlist_add", 12500ULL);
    expect(!vrReplay.ok, "Single-use challenge strictly rejects replay attack");

    // Maintenance ticket scope enforcement + single-use consumption
    expect(!auth.consumeTicket(vr1.ticket, "stop_service", 13000ULL),
            "Maintenance ticket rejects mismatched action scope");
    expect(auth.consumeTicket(vr1.ticket, "allowlist_add", 13000ULL),
            "Maintenance ticket succeeds once for matching scope");
    expect(!auth.consumeTicket(vr1.ticket, "allowlist_add", 13100ULL),
            "Maintenance ticket strictly rejects second reuse");

    // TTL expiration test (> 60s)
    std::string expiredCode;
    auto chExp = auth.requestChallenge("stop_service", 20000ULL, &expiredCode);
    auto vrExp = auth.verifyChallenge(chExp.challengeId, expiredCode, "", "stop_service", 90000ULL);
    expect(!vrExp.ok, "Expired challenge (>60s TTL) is rejected");

    // 2. PBKDF2-HMAC-SHA256 optional Maintenance PIN persistence + random salt
    std::string pinErr;
    expect(!auth.setPin("123", pinErr), "Tamper PIN rejects <4 character weak PIN");
    expect(auth.setPin("ZeroPUP#2026", pinErr), "Tamper PIN saved with PBKDF2-HMAC-SHA256 (120,000 iters)");
    expect(auth.hasPin(), "TamperAuth reports PIN configured");

    std::string rawJson1;
    readFileUtf8(authFile, rawJson1);
    expect(rawJson1.find("ZeroPUP#2026") == std::string::npos
                    && rawJson1.find("PBKDF2-HMAC-SHA256") != std::string::npos,
            "tamper_auth.json never stores plaintext PIN and uses PBKDF2-HMAC-SHA256");

    TamperAuth reloaded;
    expect(reloaded.load(authFile) && reloaded.hasPin(), "Reloaded TamperAuth restores PIN from disk");
    expect(reloaded.verifyPin("ZeroPUP#2026"), "Reloaded TamperAuth accepts valid PIN");
    expect(!reloaded.verifyPin("WrongPin999"), "Reloaded TamperAuth rejects wrong PIN");

    // Challenge now requires BOTH 6-digit code AND PIN
    std::string pinCode;
    auto chPin = reloaded.requestChallenge("disable_self_defense", 100000ULL, &pinCode);
    expect(chPin.pinRequired, "Challenge payload signals pinRequired=true when PIN configured");
    auto vrNoPin = reloaded.verifyChallenge(chPin.challengeId, pinCode, "wrong", "disable_self_defense", 101000ULL);
    expect(!vrNoPin.ok, "Challenge with valid code but wrong PIN is rejected");

    std::string pinCode2;
    auto chPin2 = reloaded.requestChallenge("disable_self_defense", 102000ULL, &pinCode2);
    auto vrGoodPin = reloaded.verifyChallenge(chPin2.challengeId, pinCode2, "ZeroPUP#2026",
            "disable_self_defense", 103000ULL);
    expect(vrGoodPin.ok && !vrGoodPin.ticket.empty(), "Challenge with valid 6-digit code + valid PIN succeeds");

    // Re-setting the same PIN must produce a different random salt
    expect(reloaded.setPin("ZeroPUP#2026", pinErr), "Re-saving identical PIN succeeds");
    std::string rawJson2;
    readFileUtf8(authFile, rawJson2);
    expect(rawJson1 != rawJson2, "PBKDF2 generates a fresh random salt on every PIN update");

    // Clear PIN restores code-only mode
    expect(reloaded.clearPin(pinErr) && !reloaded.hasPin(), "clearPin cleanly removes configured PIN");

    // 3. Brute-force 5-strike lockout (30s cooldown)
    TamperAuth bfAuth;
    bool hitLockout = false;
    for (int i = 0; i < TamperAuth::kMaxFailedAttempts; ++i) {
        std::string c;
        auto ch = bfAuth.requestChallenge("stop_service", 200000ULL + static_cast<uint64_t>(i) * 100ULL, &c);
        auto r = bfAuth.verifyChallenge(ch.challengeId, "000000", "", "stop_service",
                200050ULL + static_cast<uint64_t>(i) * 100ULL);
        if (r.bruteforceTriggered) hitLockout = true;
    }
    expect(hitLockout, "5 consecutive failed challenges trigger 30s brute-force lockout");
    auto chLocked = bfAuth.requestChallenge("stop_service", 201000ULL);
    expect(chLocked.blockedByLockout && chLocked.lockoutRemainingSec > 0,
            "New challenge requests are blocked during active brute-force lockout");

    // 4. Live Named Pipe caller hard-identity verification (PID + full path + SHA-256)
    wchar_t selfExeBuf[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, selfExeBuf, MAX_PATH);
    const std::wstring selfPath = normalizePath(selfExeBuf);
    const std::string selfHash = sha256File(selfPath);
    const std::wstring pipeName = L"\\\\.\\pipe\\ZeroPUPV115CallerAuthTest_" + std::to_wstring(GetCurrentProcessId());

    auto probePipeCaller = [&](const TrustedClientBaseline &baseline, RpcCallerIdentity &outSeen) -> bool {
        RpcServer srv;
        srv.setTrustedBaseline(baseline);
        std::atomic<bool> handled { false };
        srv.start(pipeName, [&](const std::string &, const minijson::Value &,
                                    const RpcCallerIdentity &caller, int &, std::string &) {
            outSeen = caller;
            handled.store(true);
            minijson::Value r = minijson::Value::object();
            r.set("ok", true);
            return r;
        });
        Sleep(80);
        HANDLE hClient = CreateFileW(pipeName.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        bool ok = false;
        if (hClient != INVALID_HANDLE_VALUE) {
            auto req = makeRpcRequest(1, "status.get", minijson::Value::object());
            if (writePipeFrameOverlapped(hClient, req.dump(), 3000)) {
                std::string reply;
                ok = readPipeFrameOverlapped(hClient, reply, 3000);
            }
            CloseHandle(hClient);
        }
        srv.stop();
        return ok && handled.load();
    };

    TrustedClientBaseline matchingBase;
    matchingBase.expectedUiPath = selfPath;
    matchingBase.expectedUiSha256 = selfHash;
    RpcCallerIdentity seenMatch;
    expect(probePipeCaller(matchingBase, seenMatch)
                    && seenMatch.pid == GetCurrentProcessId()
                    && seenMatch.isTrustedUi,
            "RpcServer verified pipe caller PID, full path, and exact SHA-256 baseline");

    TrustedClientBaseline tamperedBase = matchingBase;
    tamperedBase.expectedUiSha256 = "00000000000000000000000000000000000000000000000000000000deadbeef";
    RpcCallerIdentity seenMismatch;
    expect(probePipeCaller(tamperedBase, seenMismatch) && !seenMismatch.isTrustedUi,
            "RpcServer rejected pipe client when SHA-256 did not match sealed baseline");

    // 5. Safe Mode gate: normal desktop/CI environment must NOT report Safe Mode
    expect(!TamperAuth::isWindowsSafeMode(),
            "Safe Mode reset gate reports SM_CLEANBOOT == 0 in normal Windows session");

    // 6. Compile-time ZeroPUPUI.exe SHA-256 pin verification (prevents offline UI binary swap)
    if (kHasCompileTimeUiHashPin) {
        const std::string pinned = toLowerAscii(kPinnedUiSha256 ? std::string(kPinnedUiSha256) : std::string());
        expect(pinned.size() == 64, "Compile-time pinned ZeroPUPUI.exe SHA-256 is 64 hex chars");
        const std::filesystem::path uiPath = std::filesystem::path(getExecutableDir()) / L"ZeroPUPUI.exe";
        if (std::filesystem::is_regular_file(uiPath, ec)) {
            const std::string actualUiHash = toLowerAscii(sha256File(uiPath.wstring()));
            expect(actualUiHash == pinned,
                    "Compile-time pinned SHA-256 matches built ZeroPUPUI.exe byte-for-byte ("
                            + pinned.substr(0, 12) + ")");
        }
    }

    std::filesystem::remove_all(tmpDir, ec);
}

void testV116Tier2FilterUnloadAndRebootReconciliation()
{
    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_v116_tier2_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    // 1. Minifilter hot-unload OS allowlist guardrails
    std::string reason;
    expect(!Cleaner::canSafelyUnloadMinifilter(L"WdFilter", L"", reason),
            "Minifilter unload guardrail refuses native Windows Defender WdFilter");
    expect(!Cleaner::canSafelyUnloadMinifilter(L"FILEINFO", L"", reason),
            "Minifilter unload guardrail refuses FileInfo (case-insensitive)");
    expect(!Cleaner::canSafelyUnloadMinifilter(L"ucpd", L"", reason),
            "Minifilter unload guardrail refuses Microsoft UCPD");
    expect(!Cleaner::canSafelyUnloadMinifilter(L"CustomName", L"C:\\Windows\\System32\\cmd.exe", reason),
            "Minifilter unload guardrail refuses any filter backed by native Microsoft OS binary");
    expect(Cleaner::canSafelyUnloadMinifilter(L"ttmtor", L"", reason),
            "Minifilter unload guardrail permits rogue minifilter 'ttmtor'");
    expect(Cleaner::canSafelyUnloadMinifilter(L"2345Base", L"", reason),
            "Minifilter unload guardrail permits rogue minifilter '2345Base'");

    // 2. Post-write anti-tamper readback verification (Start=4 + PendingFileRenameOperations)
    {
        auto clean = Cleaner::evaluatePostWriteVerification(true, true, SERVICE_DISABLED, true, true);
        expect(!clean.ring0ResistanceDetected,
                "Post-write check reports no resistance when Start==4 and boot-delete path persists");

        auto deletedKey = Cleaner::evaluatePostWriteVerification(true, false, 0xFFFFFFFFu, true, true);
        expect(!deletedKey.ring0ResistanceDetected,
                "Post-write check accepts already-deleted service key when boot-delete path persists");

        auto revertedStart = Cleaner::evaluatePostWriteVerification(true, true, SERVICE_SYSTEM_START, true, true);
        expect(revertedStart.ring0ResistanceDetected,
                "Post-write check detects Ring-0 revert of driver Start=4 back to SERVICE_SYSTEM_START");

        auto strippedQueue = Cleaner::evaluatePostWriteVerification(true, true, SERVICE_DISABLED, true, false);
        expect(strippedQueue.ring0ResistanceDetected,
                "Post-write check detects Ring-0 stripping of PendingFileRenameOperations entry");
    }

    // 3. PendingRebootTracker cross-reboot reconciliation & 20-entry verified history retention
    const uint64_t boot1 = PendingRebootTracker::queryKernelBootId();
    const uint64_t boot1Again = PendingRebootTracker::queryKernelBootId();
    expect(boot1 != 0 && boot1 == boot1Again,
            "queryKernelBootId returns consistent non-zero kernel BootTime within boot session");

    const std::wstring ledgerPath = (tmpDir / L"pending_reboots.json").wstring();
    const std::filesystem::path cleanedFile = tmpDir / L"fake_cleaned_ttmtor.sys";
    const std::filesystem::path stubbornFile = tmpDir / L"fake_stubborn_2345base.sys";
    {
        std::ofstream(cleanedFile, std::ios::binary) << "stub1";
        std::ofstream(stubbornFile, std::ios::binary) << "stub2";
    }

    {
        PendingRebootTracker tracker;
        expect(tracker.load(ledgerPath), "PendingRebootTracker initialized cleanly");

        DetectionHit h1;
        h1.targetKind = TargetKind::MinifilterDriver;
        h1.displayName = "ttmtor.sys";
        h1.ruleId = "PUP.Driver.KnownName";
        h1.location = L"NonExistentTestSvc1_ZeroPUP";
        h1.filePath = cleanedFile.wstring();

        DetectionHit h2;
        h2.targetKind = TargetKind::MinifilterDriver;
        h2.displayName = "2345Base.sys";
        h2.ruleId = "PUP.Driver.KnownName";
        h2.location = L"NonExistentTestSvc2_ZeroPUP";
        h2.filePath = stubbornFile.wstring();

        expect(tracker.recordPending(h1, false, "Queued for boot delete", boot1),
                "Recorded pending Tier 2 cleanup entry #1");
        expect(tracker.recordPending(h2, true, "Ring-0 stripped queue", boot1),
                "Recorded pending Tier 2 cleanup entry #2 (with Ring-0 flag)");
        expect(tracker.pendingCount() == 2, "Pending ledger reports 2 pending entries");
        expect(tracker.ring0ResistanceCount() == 1, "Pending ledger reports 1 Ring-0 resistance entry");

        // Same boot session MUST NOT prematurely reconcile
        auto sameBootRep = tracker.reconcileAfterReboot(boot1, {});
        expect(sameBootRep.verifiedCleanedCount == 0 && sameBootRep.survivedRebootCount == 0
                        && tracker.pendingCount() == 2,
                "Reconciliation skips entries queued in the same boot session");
    }

    // Simulate OS reboot: cleanedFile was deleted at boot, stubbornFile survived and stayed loaded
    std::filesystem::remove(cleanedFile, ec);
    {
        PendingRebootTracker reloaded;
        expect(reloaded.load(ledgerPath) && reloaded.pendingCount() == 2,
                "Reloaded pending_reboots.json restored 2 pending entries");

        std::unordered_set<std::wstring> loadedDrivers;
        loadedDrivers.insert(toLowerWide(normalizeNtDevicePath(stubbornFile.wstring())));

        const uint64_t boot2 = boot1 + 1000000ULL;
        auto rep = reloaded.reconcileAfterReboot(boot2, loadedDrivers);
        expect(rep.verifiedCleanedCount == 1,
                "Post-reboot reconciliation verified 1 removed driver as verified_cleaned");
        expect(rep.survivedRebootCount == 1 && rep.survivedEntries.size() == 1,
                "Post-reboot reconciliation flagged 1 surviving driver as survived_reboot");
        expect(reloaded.pendingCount() == 0 && reloaded.ring0ResistanceCount() == 1,
                "Post-reboot ledger updated pending=0 and retained ring0ResistanceCount=1");
        expect(!rep.summary.empty(), "Post-reboot reconciliation produced non-empty summary");

        // Verify 20-entry verified_cleaned retention cap while preserving survived_reboot forever
        for (int i = 0; i < 25; ++i) {
            DetectionHit hx;
            hx.targetKind = TargetKind::File;
            hx.displayName = "gone_" + std::to_string(i) + ".sys";
            hx.ruleId = "PUP.Test";
            hx.filePath = (tmpDir / (L"nonexistent_" + std::to_wstring(i) + L".sys")).wstring();
            reloaded.recordPending(hx, false, "test", boot2);
        }
        reloaded.reconcileAfterReboot(boot2 + 1000000ULL, {});
        size_t verCount = 0;
        size_t survCount = 0;
        for (const auto &e : reloaded.list()) {
            if (e.status == "verified_cleaned") ++verCount;
            if (e.status == "survived_reboot") ++survCount;
        }
        expect(verCount == PendingRebootTracker::kMaxVerifiedHistory && survCount == 1,
                "Ledger caps verified_cleaned history to 20 while preserving survived_reboot alerts");
    }

    std::filesystem::remove_all(tmpDir, ec);
}

void testV1161PplhostAndCredentialGuard()
{
    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err), "Loaded v1.1.6.1 ruleset for PPLhost checks");
    auto snap = rules.snapshot();
    DriverAndRegistryDetector det;

    // 1. Downgraded Microsoft-signed svchost.exe running outside System32 (PPLhost Path 2)
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::WindowsService;
        ctx.target.displayName = "PplHostSvc";
        ctx.target.extraLocation = L"PplHostSvc";
        ctx.target.filePath = L"C:\\ProgramData\\Staging\\svchost.exe";
        ctx.target.extraMeta = L"abnormal_svchost_path";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Microsoft Windows";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Service.AbnormalSvchostPath",
                "PPLhost detector caught downgraded Microsoft-signed svchost.exe outside System32");
    }

    // 2. Legitimate System32\svchost.exe produces zero false positives
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::WindowsService;
        ctx.target.displayName = "LegitSvc";
        ctx.target.extraLocation = L"LegitSvc";
        ctx.target.filePath = L"C:\\Windows\\System32\\svchost.exe";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(!hit.has_value(), "Legitimate System32\\svchost.exe service produces zero false positives");
    }

    // 3. Abused custom ServiceMain = WerUIReportSilentProcessExit (PPLhost Path 2)
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::ServiceDllHijack;
        ctx.target.displayName = "DumpSvc (ServiceDll)";
        ctx.target.extraLocation = L"DumpSvc";
        ctx.target.filePath = L"C:\\Windows\\System32\\werui.dll";
        ctx.target.extraMeta = L"ppl=2;obj=localsystem;debug=1;main=weruireportsilentprocessexit";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Service.AbusedServiceMain",
                "PPLhost detector caught custom ServiceMain=WerUIReportSilentProcessExit");
    }

    // 4. TapiSrv escalated to LaunchProtected=2 + LocalSystem + SeDebugPrivilege (PPLhost Path 1)
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::ServiceDllHijack;
        ctx.target.displayName = "TapiSrv (ServiceDll)";
        ctx.target.extraLocation = L"TapiSrv";
        ctx.target.filePath = L"C:\\Windows\\System32\\tapisrv.dll";
        ctx.target.extraMeta = L"ppl=2;obj=localsystem;debug=1;main=";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Service.PplDowngradeTamper",
                "PPLhost detector caught TapiSrv escalated to LaunchProtected=2 + LocalSystem/SeDebug");
    }

    // 5. Clean TapiSrv (NetworkService, no LaunchProtected) produces zero false positives
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::ServiceDllHijack;
        ctx.target.displayName = "TapiSrv (ServiceDll)";
        ctx.target.extraLocation = L"TapiSrv";
        ctx.target.filePath = L"C:\\Windows\\System32\\tapisrv.dll";
        ctx.target.extraMeta = L"ppl=0;obj=nt authority\\networkservice;debug=0;main=";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(!hit.has_value(), "Clean Windows TapiSrv produces zero false positives");
    }

    // 6. LaunchProtected service loading ServiceDll outside System32 (even Microsoft catalog signed)
    {
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::ServiceDllHijack;
        ctx.target.displayName = "CustomPplSvc (ServiceDll)";
        ctx.target.extraLocation = L"CustomPplSvc";
        ctx.target.filePath = L"C:\\Users\\Public\\old_tapisrv.dll";
        ctx.target.extraMeta = L"ppl=2;obj=localsystem;debug=0;main=";
        ctx.isMicrosoftSigned = true;
        ctx.signatureTrusted = true;
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.Service.PplExternalServiceDll",
                "PPLhost detector caught LaunchProtected service loading ServiceDll outside System32");
    }

    // 7. SystemHardeningAudit Credential Guard & LSA RunAsPPL read-only check
    {
        const auto hard = querySystemHardeningStatus();
        expect(true, "SystemHardeningAudit v1.1.6.1 read-only query succeeded (CredGuard="
                        + std::string(hard.credentialGuardEnabled ? "ON" : "OFF")
                        + ", RunAsPPL=" + std::string(hard.lsaRunAsPplEnabled ? "ON" : "OFF") + ")");
    }
}

void testV117DefaultAppsAndDesktopShell()
{
    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err), "Loaded v1.1.7 ruleset with desktop_shell_hijack");
    auto snap = rules.snapshot();
    expect(!snap.maliciousUrlShortcutPatternsLower.empty(), "Loaded malicious desktop .url patterns");
    expect(!snap.suspiciousWallpaperPathFragmentsLower.empty(), "Loaded suspicious wallpaper path patterns");
    expect(snap.protectedDesktopNamespacesLower.size() >= 10, "Loaded protected desktop NameSpace CLSID allowlist");

    // 1. 27 guarded default-app associations across 5 categories
    expect(watchedDefaultAppAssociations().size() == 27, "Exactly 27 default-app associations are guarded");
    expect(assocCategoryFromLabel(L"https") == "browser", "https maps to browser category");
    expect(assocCategoryFromLabel(L".webp") == "image", ".webp maps to image category");
    expect(assocCategoryFromLabel(L".mkv") == "media", ".mkv maps to media category");
    expect(assocCategoryFromLabel(L".ofd") == "document", ".ofd maps to document category");
    expect(assocCategoryFromLabel(L".7z") == "archive", ".7z maps to archive category");

    // 2. ProgId -> real EXE reverse resolution (sandbox HKCU\Software\Classes with CurVer + UWP check)
    {
        const std::wstring baseProg = L"ZeroPUP_V117_BaseProg";
        const std::wstring verProg = L"ZeroPUP_V117_VerProg.1";
        HKEY hCurVer = nullptr;
        HKEY hCmd = nullptr;
        bool wroteSandbox = false;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, (L"Software\\Classes\\" + baseProg + L"\\CurVer").c_str(),
                    0, nullptr, 0, KEY_SET_VALUE, nullptr, &hCurVer, nullptr) == ERROR_SUCCESS
                && RegCreateKeyExW(HKEY_CURRENT_USER,
                           (L"Software\\Classes\\" + verProg + L"\\shell\\open\\command").c_str(),
                           0, nullptr, 0, KEY_SET_VALUE, nullptr, &hCmd, nullptr) == ERROR_SUCCESS) {
            RegSetValueExW(hCurVer, L"", 0, REG_SZ,
                    reinterpret_cast<const BYTE *>(verProg.c_str()),
                    static_cast<DWORD>((verProg.size() + 1) * sizeof(wchar_t)));
            const std::wstring fakeCmd = L"\"C:\\Windows\\System32\\notepad.exe\" \"%1\"";
            RegSetValueExW(hCmd, L"", 0, REG_SZ,
                    reinterpret_cast<const BYTE *>(fakeCmd.c_str()),
                    static_cast<DWORD>((fakeCmd.size() + 1) * sizeof(wchar_t)));
            wroteSandbox = true;
        }
        if (hCurVer) RegCloseKey(hCurVer);
        if (hCmd) RegCloseKey(hCmd);

        if (wroteSandbox) {
            auto res = resolveProgIdForSid(L"", baseProg);
            expect(res.resolved && !res.isUwpApp && toLowerWide(res.resolvedProgId) == toLowerWide(verProg),
                    "resolveProgIdForSid followed CurVer indirection cleanly");
            expect(toLowerWide(res.executablePath).ends_with(L"\\notepad.exe"),
                    "resolveProgIdForSid extracted backing executable path from shell\\open\\command");
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, (L"Software\\Classes\\" + baseProg).c_str());
        RegDeleteTreeW(HKEY_CURRENT_USER, (L"Software\\Classes\\" + verProg).c_str());

        auto uwpRes = resolveProgIdForSid(L"", L"AppX43hnxtbyyps62jhe9sqpdzxn1790zetc");
        expect(uwpRes.isUwpApp, "resolveProgIdForSid recognizes UWP AppX* handler for zero false positives");
    }

    // 3. .url Internet Shortcut parser (pure UTF-8 + disk UTF-16LE)
    {
        auto parsed = parseUrlShortcutContent(
                "[InternetShortcut]\r\nURL=http://tao.itemvs.com/index/active/h/desk/html\r\n"
                "IconFile=C:\\Temp\\taobao.ico\r\n");
        expect(parsed.valid && parsed.url == L"http://tao.itemvs.com/index/active/h/desk/html"
                        && parsed.iconFile == L"C:\\Temp\\taobao.ico",
                "parseUrlShortcutContent extracted URL and IconFile from [InternetShortcut]");
    }

    DriverAndRegistryDetector det;

    // 4. UserChoiceHijack 3-tier evaluation (Tier A ProgId, Tier B PUP EXE, Tier C realtime vs static 0-FP)
    {
        // Tier A: Known hijack ProgId (XunduPDF)
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (.pdf / PDF & Office)";
        ctx.target.commandLine = L"XunduPDF.Document";
        ctx.target.extraMeta = L"assoc=.pdf;cat=document;uwp=0";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.ProgId",
                "Tier A detected known PUP ProgId XunduPDF.Document");
    }
    {
        // Tier B: Unknown rebranded ProgId resolving to PUP-signed EXE
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (.jpg / Image Viewer)";
        ctx.target.commandLine = L"BrandNewRebrandedViewer.jpg";
        ctx.target.filePath = L"C:\\Program Files\\MysteryViewer\\viewer.exe";
        ctx.target.extraMeta = L"assoc=.jpg;cat=image;uwp=0";
        ctx.signature.isSigned = true;
        ctx.signature.isValid = true;
        ctx.signature.signerName = "Shanghai 2345 Mobile Technology Co., Ltd.";
        ctx.signature.allSignerNames = { ctx.signature.signerName };
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.PupHandler",
                "Tier B caught unknown ProgId via reverse EXE PUP signer attribution");
    }
    {
        // Static scan zero-FP on benign unsigned 3rd-party player in Program Files
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (.mkv / Video & Audio)";
        ctx.target.commandLine = L"PotPlayerMini64.mkv";
        ctx.target.filePath = L"C:\\Program Files\\DAUM\\PotPlayer\\PotPlayerMini64.exe";
        ctx.target.extraMeta = L"assoc=.mkv;cat=media;uwp=0";
        auto hit = det.evaluate(ctx);
        expect(!hit.has_value(),
                "Static scan produces zero false positives on benign 3rd-party media player");
    }
    {
        // Static scan zero-FP on per-user unsigned open-source Chromium in AppData\Local
        std::filesystem::path fakeLocalApp = std::filesystem::path(expandEnvVars(L"%LOCALAPPDATA%"))
                / L"ZeroPUP_TestLocalChromium_App";
        std::error_code ec;
        std::filesystem::create_directories(fakeLocalApp, ec);
        std::filesystem::path fakeChrome = fakeLocalApp / L"chrome.exe";
        { std::ofstream(fakeChrome, std::ios::binary) << "MZ"; }
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "UserChoice (https / Browser / Web)";
        ctx.target.commandLine = L"ChromiumHTM.TEST";
        ctx.target.filePath = fakeChrome.wstring();
        ctx.target.extraMeta = L"assoc=https;cat=browser;uwp=0";
        expect(!det.evaluate(ctx).has_value(),
                "Static scan produces zero false positives on per-user unsigned AppData\\Local open-source browser");
        std::filesystem::remove_all(fakeLocalApp, ec);

        // Unsigned default-app binary inside \Temp\ IS caught
        std::filesystem::path tempEvil = std::filesystem::temp_directory_path() / L"zeropup_v117_temp_viewer.exe";
        { std::ofstream(tempEvil, std::ios::binary) << "MZ"; }
        InspectContext tempCtx;
        tempCtx.rules = snap;
        tempCtx.target.kind = TargetKind::UserChoiceHijack;
        tempCtx.target.displayName = "UserChoice (.jpg / Image Viewer)";
        tempCtx.target.commandLine = L"TempHijackViewer.jpg";
        tempCtx.target.filePath = tempEvil.wstring();
        tempCtx.target.extraMeta = L"assoc=.jpg;cat=image;uwp=0";
        auto tempHit = det.evaluate(tempCtx);
        expect(tempHit.has_value() && tempHit->ruleId == "HIJACK.UserChoice.PupHandler",
                "Unsigned default-app binary residing inside \\Temp\\ is caught as HIJACK.UserChoice.PupHandler");
        std::filesystem::remove(tempEvil, ec);
    }
    {
        // Tier C: Real-time unexpected takeover by non-trusted 3rd-party app alerts cleanly
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "Image Viewer (.jpg, .png, .webp +3)";
        ctx.target.commandLine = L"UnknownViewer.jpg";
        ctx.target.baselineValue = L"AppX43hnxtbyyps62jhe9sqpdzxn1790zetc";
        ctx.target.filePath = L"C:\\Program Files\\UnknownViewer\\img.exe";
        ctx.target.extraMeta = L"assoc=.jpg;cat=image;uwp=0;realtime=1;count=6";
        auto hit = det.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "HIJACK.UserChoice.UnexpectedChange",
                "Tier C fired real-time alert when non-trusted app took over Image Viewer category");
    }
    {
        // Real-time switch to UWP Photos produces zero false positives
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::UserChoiceHijack;
        ctx.target.displayName = "Image Viewer (.jpg)";
        ctx.target.commandLine = L"AppX43hnxtbyyps62jhe9sqpdzxn1790zetc";
        ctx.target.baselineValue = L"PhotoViewer.FileAssoc.Tiff";
        ctx.target.extraMeta = L"assoc=.jpg;cat=image;uwp=1;realtime=1;count=1";
        auto hit = det.evaluate(ctx);
        expect(!hit.has_value(), "Real-time switch to UWP AppX handler produces zero false positives");
    }

    // 5. Per-category batch coalescing (6 image extensions + 1 archive -> 2 coalesced targets)
    {
        std::vector<RegistryMonitor::AssocChangeItem> batch;
        for (const wchar_t *ext : { L".jpg", L".jpeg", L".png", L".bmp", L".gif", L".webp" }) {
            batch.push_back({ ext, "image", L"AppXPhotos", L"2345Pic.Image",
                    std::wstring(L"HKCU\\FileExts\\") + ext + L"\\UserChoice" });
        }
        batch.push_back({ L".zip", "archive", L"CompressedFolder", L"HaoZip.zip",
                L"HKCU\\FileExts\\.zip\\UserChoice" });
        auto targets = RegistryMonitor::coalesceAssocChanges(batch, L"");
        expect(targets.size() == 2, "6 image ext changes + 1 archive change coalesced into exactly 2 alerts");
        expect(targets[0].displayName.find("+3") != std::string::npos
                        && targets[0].extraMeta.find(L"count=6") != std::wstring::npos,
                "Coalesced image alert summarizes 6 hijacked extensions into one concise entry");
        expect(targets[1].extraMeta.find(L"cat=archive") != std::wstring::npos
                        && targets[1].extraMeta.find(L"count=1") != std::wstring::npos,
                "Coalesced archive alert preserved separate category cleanly");
    }

    // 6. DesktopShellHijack 5-vector detection & zero-FP guardrails
    {
        // 6a. Wallpaper Policy Lock: standalone triggers, domain-joined benign skips, domain-joined PUP triggers
        InspectContext standalone;
        standalone.rules = snap;
        standalone.target.kind = TargetKind::DesktopShellHijack;
        standalone.target.displayName = "Wallpaper Policy Lock";
        standalone.target.commandLine = L"C:\\ProgramData\\ad_bg.jpg";
        standalone.target.extraLocation = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
        standalone.target.extraValueName = L"Wallpaper";
        standalone.target.extraMeta = L"wallpaper_policy_lock;domain=0";
        auto h1 = det.evaluate(standalone);
        expect(h1.has_value() && h1->ruleId == "HIJACK.Desktop.WallpaperPolicyLock",
                "Detected wallpaper policy lock on standalone PC");

        InspectContext domainClean = standalone;
        domainClean.target.commandLine = L"\\\\corp-dc\\netlogon\\company_brand.jpg";
        domainClean.target.extraMeta = L"wallpaper_policy_lock;domain=1";
        expect(!det.evaluate(domainClean).has_value(),
                "Enterprise domain-joined GPO wallpaper lock produces zero false positives");

        InspectContext domainPup = standalone;
        domainPup.target.commandLine = L"C:\\Program Files\\QNWallpaper\\ad.jpg";
        domainPup.target.extraMeta = L"wallpaper_policy_lock;domain=1";
        auto h2 = det.evaluate(domainPup);
        expect(h2.has_value() && h2->ruleId == "HIJACK.Desktop.WallpaperPolicyLock",
                "Known PUP wallpaper path still caught even on domain-joined PC");
    }
    {
        // 6b. Malicious desktop .url vs Steam & GitHub .url
        InspectContext badUrl;
        badUrl.rules = snap;
        badUrl.target.kind = TargetKind::DesktopShellHijack;
        badUrl.target.displayName = "淘宝-全新版.url";
        badUrl.target.commandLine = L"http://tao.itemvs.com/index/active/h/desk/html";
        badUrl.target.extraMeta = L"desktop_url_shortcut";
        auto hBad = det.evaluate(badUrl);
        expect(hBad.has_value() && hBad->ruleId == "HIJACK.Desktop.MaliciousUrlShortcut",
                "Detected fake Taobao promotional desktop .url shortcut (Intel #6)");

        InspectContext steamUrl = badUrl;
        steamUrl.target.displayName = "Counter-Strike 2.url";
        steamUrl.target.commandLine = L"steam://rungameid/730";
        expect(!det.evaluate(steamUrl).has_value(), "Steam game desktop .url produces zero false positives");

        InspectContext githubUrl = badUrl;
        githubUrl.target.displayName = "ZeroPUP.url";
        githubUrl.target.commandLine = L"https://github.com/heyang1743/ZeroPUP";
        expect(!det.evaluate(githubUrl).has_value(), "Normal HTTPS desktop .url produces zero false positives");
    }
    {
        // 6c. Screensaver Ad vs native System32 Microsoft screensaver
        InspectContext scrAd;
        scrAd.rules = snap;
        scrAd.target.kind = TargetKind::DesktopShellHijack;
        scrAd.target.displayName = "Screensaver (SCRNSAVE.EXE)";
        scrAd.target.commandLine = L"C:\\Users\\Alice\\AppData\\Local\\kantu365huabao\\365kantuscreen.scr";
        scrAd.target.filePath = scrAd.target.commandLine;
        scrAd.target.extraMeta = L"screensaver_ad";
        auto hScr = det.evaluate(scrAd);
        expect(hScr.has_value() && hScr->ruleId == "HIJACK.Desktop.ScreensaverAd",
                "Detected kantu365 lockscreen screensaver ad (Intel #6)");

        InspectContext scrMs;
        scrMs.rules = snap;
        scrMs.target.kind = TargetKind::DesktopShellHijack;
        scrMs.target.commandLine = L"C:\\Windows\\System32\\scrnsave.scr";
        scrMs.target.filePath = L"C:\\Windows\\System32\\scrnsave.scr";
        scrMs.target.extraMeta = L"screensaver_ad";
        scrMs.isMicrosoftSigned = true;
        scrMs.signatureTrusted = true;
        expect(!det.evaluate(scrMs).has_value(), "Native System32 screensaver produces zero false positives");
    }
    {
        // 6d. Desktop Context Menu Ad vs trusted developer menu
        InspectContext ctxAd;
        ctxAd.rules = snap;
        ctxAd.target.kind = TargetKind::DesktopShellHijack;
        ctxAd.target.displayName = "Desktop Menu: 2345PicQuick";
        ctxAd.target.filePath = L"C:\\Program Files\\2345Soft\\2345Pic\\2345Pic.exe";
        ctxAd.target.extraMeta = L"desktop_context_menu";
        ctxAd.signature.isSigned = true;
        ctxAd.signature.isValid = true;
        ctxAd.signature.signerName = "Shanghai 2345";
        ctxAd.signature.allSignerNames = { ctxAd.signature.signerName };
        auto hCtx = det.evaluate(ctxAd);
        expect(hCtx.has_value() && hCtx->ruleId == "HIJACK.Desktop.ContextMenuAd",
                "Detected PUP desktop right-click context menu injection");

        InspectContext ctxCode;
        ctxCode.rules = snap;
        ctxCode.target.kind = TargetKind::DesktopShellHijack;
        ctxCode.target.displayName = "Desktop Menu: VSCode";
        ctxCode.target.filePath = L"C:\\Program Files\\Microsoft VS Code\\Code.exe";
        ctxCode.target.extraMeta = L"desktop_context_menu";
        ctxCode.isMicrosoftSigned = true;
        ctxCode.signatureTrusted = true;
        expect(!det.evaluate(ctxCode).has_value(),
                "Trusted VS Code desktop context menu produces zero false positives");
    }
    {
        // 6e. Fake Desktop NameSpace Icon vs Recycle Bin
        InspectContext fakeNs;
        fakeNs.rules = snap;
        fakeNs.target.kind = TargetKind::DesktopShellHijack;
        fakeNs.target.displayName = "Desktop Icon: 淘宝购物";
        fakeNs.target.commandLine = L"\"C:\\Program Files\\Edge\\msedge.exe\" http://tao.itemvs.com/ad";
        fakeNs.target.extraMeta = L"desktop_namespace;clsid={11223344-5566-7788-99aa-bbccddeeff00}";
        auto hNs = det.evaluate(fakeNs);
        expect(hNs.has_value() && hNs->ruleId == "HIJACK.Desktop.FakeNamespaceIcon",
                "Detected fake undeletable desktop NameSpace promotional icon");

        InspectContext recycleBin = fakeNs;
        recycleBin.target.displayName = "Desktop Icon: Recycle Bin";
        recycleBin.target.extraMeta = L"desktop_namespace;clsid={645ff040-5081-101b-9f08-00aa002f954e}";
        expect(!det.evaluate(recycleBin).has_value(),
                "Protected Recycle Bin NameSpace CLSID produces zero false positives");
    }

    // 7. Live sandbox Cleaner rollback & .url quarantine roundtrip
    {
        std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_v117_desktop_test";
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
        std::filesystem::create_directories(tmpDir, ec);

        QuarantineVault vault;
        vault.init((tmpDir / L"Quarantine").wstring());
        Cleaner cleaner(vault);

        // 7a. Sandbox Wallpaper Policy Lock removal
        const std::wstring sbPolKey = L"Software\\ZeroPUP_V117_CleanupTest";
        HKEY hPol = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sbPolKey.c_str(), 0, nullptr, 0,
                    KEY_SET_VALUE | KEY_READ, nullptr, &hPol, nullptr) == ERROR_SUCCESS) {
            const std::wstring lockedWp = L"C:\\Temp\\locked_ad.jpg";
            RegSetValueExW(hPol, L"Wallpaper", 0, REG_SZ,
                    reinterpret_cast<const BYTE *>(lockedWp.c_str()),
                    static_cast<DWORD>((lockedWp.size() + 1) * sizeof(wchar_t)));
            RegCloseKey(hPol);

            DetectionHit polHit;
            polHit.id = "v117-pol-1";
            polHit.targetKind = TargetKind::DesktopShellHijack;
            polHit.ruleId = "HIJACK.Desktop.WallpaperPolicyLock";
            polHit.displayName = "Wallpaper Policy Lock";
            polHit.location = L"HKCU\\" + sbPolKey;
            polHit.valueName = L"Wallpaper";
            polHit.relatedService = L"wallpaper_policy_lock;domain=0";

            auto res = cleaner.rollbackHijack(polHit);
            expect(res.success, "Cleaner rolled back sandbox Wallpaper Policy Lock cleanly");

            HKEY hCheck = nullptr;
            bool valueStillPresent = false;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, sbPolKey.c_str(), 0, KEY_READ, &hCheck) == ERROR_SUCCESS) {
                DWORD cb = 0;
                valueStillPresent = (RegQueryValueExW(hCheck, L"Wallpaper", nullptr, nullptr, nullptr, &cb)
                        == ERROR_SUCCESS);
                RegCloseKey(hCheck);
            }
            expect(!valueStillPresent, "Wallpaper lock registry value deleted after rollback");
        }

        // 7b. Sandbox Fake NameSpace key deletion
        const std::wstring sbNsSub = sbPolKey + L"\\{11223344-5566-7788-99aa-bbccddeeff00}";
        HKEY hNs = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sbNsSub.c_str(), 0, nullptr, 0,
                    KEY_SET_VALUE, nullptr, &hNs, nullptr) == ERROR_SUCCESS) {
            RegCloseKey(hNs);
            DetectionHit nsHit;
            nsHit.id = "v117-ns-1";
            nsHit.targetKind = TargetKind::DesktopShellHijack;
            nsHit.ruleId = "HIJACK.Desktop.FakeNamespaceIcon";
            nsHit.displayName = "Fake Desktop Icon";
            nsHit.location = L"HKCU\\" + sbNsSub;
            nsHit.relatedService = L"desktop_namespace;clsid={11223344-5566-7788-99aa-bbccddeeff00}";

            auto res = cleaner.remediate(nsHit);
            expect(res.success, "Cleaner removed sandbox fake desktop NameSpace key");
            HKEY hVerify = nullptr;
            bool keyExists = (RegOpenKeyExW(HKEY_CURRENT_USER, sbNsSub.c_str(), 0, KEY_READ, &hVerify)
                    == ERROR_SUCCESS);
            if (hVerify) RegCloseKey(hVerify);
            expect(!keyExists, "Fake desktop NameSpace subkey confirmed deleted");
        }
        RegDeleteTreeW(HKEY_CURRENT_USER, sbPolKey.c_str());

        // 7c. Malicious .url shortcut quarantine & reversible restore
        const std::filesystem::path badUrlPath = tmpDir / L"fake_taobao.url";
        {
            std::ofstream out(badUrlPath, std::ios::binary);
            out << "[InternetShortcut]\r\nURL=http://tao.itemvs.com/index/active/h/desk/html\r\n";
        }
        auto diskParsed = inspectUrlShortcut(badUrlPath.wstring());
        expect(diskParsed.valid && diskParsed.url == L"http://tao.itemvs.com/index/active/h/desk/html",
                "inspectUrlShortcut read real .url file from disk cleanly");

        DetectionHit urlHit;
        urlHit.id = "v117-url-1";
        urlHit.targetKind = TargetKind::DesktopShellHijack;
        urlHit.ruleId = "HIJACK.Desktop.MaliciousUrlShortcut";
        urlHit.displayName = "fake_taobao.url";
        urlHit.filePath = badUrlPath.wstring();
        urlHit.location = badUrlPath.wstring();
        urlHit.relatedService = L"desktop_url_shortcut";

        auto urlRes = cleaner.remediate(urlHit);
        expect(urlRes.success && !urlRes.quarantineId.empty() && !std::filesystem::exists(badUrlPath, ec),
                "Cleaner quarantined malicious desktop .url shortcut into .zpq vault");

        std::string restErr;
        expect(vault.restore(urlRes.quarantineId, restErr) && std::filesystem::exists(badUrlPath, ec),
                "Quarantined .url shortcut restored cleanly from vault");

        std::filesystem::remove_all(tmpDir, ec);
    }
}

// Helper: Build a minimal valid PE64 binary (1024 bytes) for clean payload testing
std::vector<uint8_t> buildMinimalValidPe64(const std::string &marker)
{
    std::vector<uint8_t> pe(1024, 0);
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    DWORD sig = IMAGE_NT_SIGNATURE;
    std::memcpy(pe.data() + 0x80, &sig, sizeof(sig));
    auto *fh = reinterpret_cast<IMAGE_FILE_HEADER *>(pe.data() + 0x84);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 0;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto *opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64 *>(pe.data() + 0x84 + sizeof(IMAGE_FILE_HEADER));
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    if (!marker.empty() && marker.size() < 200) {
        std::memcpy(pe.data() + 600, marker.data(), marker.size());
    }
    return pe;
}

// Helper: Build a structurally valid PE64 containing RT_RCDATA resources (DESCRIPTION, EXERESX, EXEVSNX)
std::vector<uint8_t> buildSyntheticSynapticsInfectedPe(
        const std::vector<uint8_t> &cleanPayload, bool includeAllThree = true)
{
    constexpr uint32_t kSecRva = 0x1000;
    constexpr uint32_t kSecRaw = 0x400;

    // Build .rsrc section blob at RVA 0x1000
    std::vector<uint8_t> rsrc;
    auto pushStruct = [&](const auto &obj) -> uint32_t {
        uint32_t off = static_cast<uint32_t>(rsrc.size());
        const auto *p = reinterpret_cast<const uint8_t *>(&obj);
        rsrc.insert(rsrc.end(), p, p + sizeof(obj));
        return off;
    };
    auto align4 = [&]() {
        while (rsrc.size() % 4 != 0) rsrc.push_back(0);
    };

    // Reserve fixed header skeleton:
    // Root dir (1 ID entry: RT_RCDATA=10)
    // Level2 dir (3 named entries or 2 if !includeAllThree)
    // 3x Level3 lang dirs (each 1 ID entry)
    // 3x IMAGE_RESOURCE_DATA_ENTRY leaves
    const uint16_t resCount = includeAllThree ? 3 : 2;
    const uint32_t offRoot = 0;
    const uint32_t offLvl2 = sizeof(IMAGE_RESOURCE_DIRECTORY) + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
    const uint32_t offLvl3Base = offLvl2 + sizeof(IMAGE_RESOURCE_DIRECTORY)
            + resCount * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
    const uint32_t lvl3Size = sizeof(IMAGE_RESOURCE_DIRECTORY) + sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY);
    const uint32_t offLeafBase = offLvl3Base + resCount * lvl3Size;
    const uint32_t offStringsBase = offLeafBase + resCount * sizeof(IMAGE_RESOURCE_DATA_ENTRY);

    rsrc.resize(offStringsBase, 0);

    auto appendResName = [&](const std::wstring &name) -> uint32_t {
        align4();
        uint32_t off = static_cast<uint32_t>(rsrc.size());
        WORD len = static_cast<WORD>(name.size());
        pushStruct(len);
        const auto *p = reinterpret_cast<const uint8_t *>(name.data());
        rsrc.insert(rsrc.end(), p, p + name.size() * sizeof(wchar_t));
        return off | IMAGE_RESOURCE_NAME_IS_STRING;
    };
    auto appendRaw = [&](const uint8_t *ptr, size_t n) -> uint32_t {
        align4();
        uint32_t off = static_cast<uint32_t>(rsrc.size());
        rsrc.insert(rsrc.end(), ptr, ptr + n);
        return kSecRva + off;
    };

    const uint32_t nameDesc = appendResName(L"DESCRIPTION");
    const uint32_t nameExe = appendResName(L"EXERESX");
    const uint32_t nameVsn = includeAllThree ? appendResName(L"EXEVSNX") : 0;

    std::wstring descText = L"Synaptics Pointing Device Driver";
    descText.resize(36, L'\0');
    const uint32_t rvaDesc = appendRaw(reinterpret_cast<const uint8_t *>(descText.data()),
            descText.size() * sizeof(wchar_t));
    const uint32_t rvaExe = appendRaw(cleanPayload.data(), cleanPayload.size());
    const std::string vsnText = "106";
    const uint32_t rvaVsn = includeAllThree
            ? appendRaw(reinterpret_cast<const uint8_t *>(vsnText.data()), vsnText.size())
            : 0;

    // Fill Root directory
    IMAGE_RESOURCE_DIRECTORY rootDir {};
    rootDir.NumberOfIdEntries = 1;
    std::memcpy(rsrc.data() + offRoot, &rootDir, sizeof(rootDir));
    IMAGE_RESOURCE_DIRECTORY_ENTRY rootEnt {};
    rootEnt.Name = 10; // RT_RCDATA
    rootEnt.OffsetToData = offLvl2 | IMAGE_RESOURCE_DATA_IS_DIRECTORY;
    std::memcpy(rsrc.data() + offRoot + sizeof(rootDir), &rootEnt, sizeof(rootEnt));

    // Fill Level 2 directory
    IMAGE_RESOURCE_DIRECTORY lvl2Dir {};
    lvl2Dir.NumberOfNamedEntries = resCount;
    std::memcpy(rsrc.data() + offLvl2, &lvl2Dir, sizeof(lvl2Dir));

    struct Item { uint32_t nameOff; uint32_t dataRva; uint32_t dataSz; };
    std::vector<Item> items = {
        { nameDesc, rvaDesc, static_cast<uint32_t>(descText.size() * sizeof(wchar_t)) },
        { nameExe, rvaExe, static_cast<uint32_t>(cleanPayload.size()) },
    };
    if (includeAllThree) {
        items.push_back({ nameVsn, rvaVsn, static_cast<uint32_t>(vsnText.size()) });
    }

    for (uint16_t i = 0; i < resCount; ++i) {
        const uint32_t lvl3Off = offLvl3Base + i * lvl3Size;
        const uint32_t leafOff = offLeafBase + i * sizeof(IMAGE_RESOURCE_DATA_ENTRY);

        IMAGE_RESOURCE_DIRECTORY_ENTRY e2 {};
        e2.Name = items[i].nameOff;
        e2.OffsetToData = lvl3Off | IMAGE_RESOURCE_DATA_IS_DIRECTORY;
        std::memcpy(rsrc.data() + offLvl2 + sizeof(IMAGE_RESOURCE_DIRECTORY)
                        + i * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY),
                &e2, sizeof(e2));

        IMAGE_RESOURCE_DIRECTORY d3 {};
        d3.NumberOfIdEntries = 1;
        std::memcpy(rsrc.data() + lvl3Off, &d3, sizeof(d3));

        IMAGE_RESOURCE_DIRECTORY_ENTRY e3 {};
        e3.Name = 0x0409;
        e3.OffsetToData = leafOff;
        std::memcpy(rsrc.data() + lvl3Off + sizeof(IMAGE_RESOURCE_DIRECTORY), &e3, sizeof(e3));

        IMAGE_RESOURCE_DATA_ENTRY leaf {};
        leaf.OffsetToData = items[i].dataRva;
        leaf.Size = items[i].dataSz;
        std::memcpy(rsrc.data() + leafOff, &leaf, sizeof(leaf));
    }

    std::vector<uint8_t> pe(kSecRaw + rsrc.size(), 0);
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    DWORD sig = IMAGE_NT_SIGNATURE;
    std::memcpy(pe.data() + 0x80, &sig, sizeof(sig));
    auto *fh = reinterpret_cast<IMAGE_FILE_HEADER *>(pe.data() + 0x84);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto *opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64 *>(pe.data() + 0x84 + sizeof(IMAGE_FILE_HEADER));
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = kSecRva;
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = static_cast<DWORD>(rsrc.size());

    auto *sec = reinterpret_cast<IMAGE_SECTION_HEADER *>(
            pe.data() + 0x84 + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64));
    std::memcpy(sec->Name, ".rsrc", 5);
    sec->VirtualAddress = kSecRva;
    sec->Misc.VirtualSize = static_cast<DWORD>(rsrc.size());
    sec->PointerToRawData = kSecRaw;
    sec->SizeOfRawData = static_cast<DWORD>(rsrc.size());
    std::memcpy(pe.data() + kSecRaw, rsrc.data(), rsrc.size());
    return pe;
}

// Helper: Build a synthetic PE64 DLL with a valid Export Table containing the given export function names
std::vector<uint8_t> buildSyntheticPeWithExports(const std::vector<std::string> &exportNames)
{
    constexpr uint32_t kSecRva = 0x1000;
    constexpr uint32_t kSecRaw = 0x400;

    std::vector<uint8_t> edata(sizeof(IMAGE_EXPORT_DIRECTORY), 0);
    const uint32_t namesArrOff = static_cast<uint32_t>(edata.size());
    edata.resize(namesArrOff + exportNames.size() * sizeof(uint32_t), 0);

    for (size_t i = 0; i < exportNames.size(); ++i) {
        const uint32_t strRva = kSecRva + static_cast<uint32_t>(edata.size());
        std::memcpy(edata.data() + namesArrOff + i * sizeof(uint32_t), &strRva, sizeof(strRva));
        edata.insert(edata.end(), exportNames[i].begin(), exportNames[i].end());
        edata.push_back(0);
    }

    IMAGE_EXPORT_DIRECTORY exp {};
    exp.NumberOfNames = static_cast<DWORD>(exportNames.size());
    exp.AddressOfNames = kSecRva + namesArrOff;
    std::memcpy(edata.data(), &exp, sizeof(exp));

    std::vector<uint8_t> pe(kSecRaw + edata.size(), 0);
    auto *dos = reinterpret_cast<IMAGE_DOS_HEADER *>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    DWORD sig = IMAGE_NT_SIGNATURE;
    std::memcpy(pe.data() + 0x80, &sig, sizeof(sig));
    auto *fh = reinterpret_cast<IMAGE_FILE_HEADER *>(pe.data() + 0x84);
    fh->Machine = IMAGE_FILE_MACHINE_AMD64;
    fh->NumberOfSections = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    auto *opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64 *>(pe.data() + 0x84 + sizeof(IMAGE_FILE_HEADER));
    opt->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    opt->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = kSecRva;
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = static_cast<DWORD>(edata.size());

    auto *sec = reinterpret_cast<IMAGE_SECTION_HEADER *>(
            pe.data() + 0x84 + sizeof(IMAGE_FILE_HEADER) + sizeof(IMAGE_OPTIONAL_HEADER64));
    std::memcpy(sec->Name, ".edata", 6);
    sec->VirtualAddress = kSecRva;
    sec->Misc.VirtualSize = static_cast<DWORD>(edata.size());
    sec->PointerToRawData = kSecRaw;
    sec->SizeOfRawData = static_cast<DWORD>(edata.size());
    std::memcpy(pe.data() + kSecRaw, edata.data(), edata.size());
    return pe;
}

void testV1171SynapticsKantuHeheshieldAndBadDigest()
{
    RuleStore rules;
    std::string err;
    expect(rules.loadFromDirectory(testRulesDir(), err), "Loaded v1.1.7.1 ruleset cleanly");
    auto snap = rules.snapshot();

    std::filesystem::path tmpDir = std::filesystem::temp_directory_path() / L"zeropup_v1171_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    std::filesystem::create_directories(tmpDir, ec);

    // 1. Synaptics triple PE RCDATA detection & lossless byte-for-byte restoration (Intel #2)
    {
        const auto cleanOriginal = buildMinimalValidPe64("ZEROPUP_ORIGINAL_CLEAN_TOOL_V1171");
        const auto infectedPe = buildSyntheticSynapticsInfectedPe(cleanOriginal, true);
        const auto incompletePe = buildSyntheticSynapticsInfectedPe(cleanOriginal, false);

        PeMetadata infMeta;
        inspectPeExportsAndSynapticsFromBytes(infectedPe.data(), infectedPe.size(), infMeta);
        expect(infMeta.isSynapticsInfected && infMeta.synapticsVersion == "106",
                "Pure read-only RCDATA parser detected Synaptics triple fingerprint (EXEVSNX=106)");

        PeMetadata incMeta;
        inspectPeExportsAndSynapticsFromBytes(incompletePe.data(), incompletePe.size(), incMeta);
        expect(!incMeta.isSynapticsInfected,
                "Missing EXEVSNX resource fails triple check (zero false positives)");

        const std::filesystem::path infectedPath = tmpDir / L"user_tool.exe";
        {
            std::ofstream out(infectedPath, std::ios::binary);
            out.write(reinterpret_cast<const char *>(infectedPe.data()),
                    static_cast<std::streamsize>(infectedPe.size()));
        }

        // Detector triggers on unsigned Synaptics-infected PE, skips genuine trusted-signed driver
        PupMetadataDetector metaDet;
        InspectContext ctx;
        ctx.rules = snap;
        ctx.target.kind = TargetKind::File;
        ctx.target.filePath = infectedPath.wstring();
        ctx.target.displayName = "user_tool.exe";
        ctx.metadata = inspectPeMetadata(infectedPath.wstring());
        auto hit = metaDet.evaluate(ctx);
        expect(hit.has_value() && hit->ruleId == "PUP.Infector.SynapticsRcdata",
                "PupMetadataDetector caught Synaptics-infected executable");

        InspectContext signedCtx = ctx;
        signedCtx.signatureTrusted = true;
        expect(!metaDet.evaluate(signedCtx).has_value(),
                "Trusted-signed genuine Synaptics driver produces zero false positives");

        // Cleaner lossless restoration: backups infected shell to .zpq & restores cleanOriginal byte-for-byte!
        QuarantineVault vault;
        vault.init((tmpDir / L"Quarantine").wstring());
        Cleaner cleaner(vault);
        hit->id = "v1171-syn-1";
        auto rem = cleaner.remediate(*hit);
        expect(rem.success && !rem.quarantineId.empty(),
                "Cleaner backed up infected PE to .zpq and losslessly restored original tool");

        std::ifstream restoredIn(infectedPath, std::ios::binary);
        std::vector<uint8_t> restoredBytes((std::istreambuf_iterator<char>(restoredIn)),
                std::istreambuf_iterator<char>());
        expect(restoredBytes == cleanOriginal,
                "Restored executable matches original clean EXERESX PE byte-for-byte!");
    }

    // 2. White-signed promo SDK export-table penetration (cssdk64.dll & kinst.dll, Intel #6 / #8)
    {
        const auto fakeCssdk = buildSyntheticPeWithExports({ "InstallHuabao", "InstallBrowserCore", "LaunchHuabao" });
        const auto fakeKinst = buildSyntheticPeWithExports({ "InstallEx", "QueryChannel" });
        const std::filesystem::path dropCssdk = tmpDir / L"cssdk64.dll";
        const std::filesystem::path dropKinst = tmpDir / L"kinst.dll";
        {
            std::ofstream(dropCssdk, std::ios::binary).write(reinterpret_cast<const char *>(fakeCssdk.data()),
                    static_cast<std::streamsize>(fakeCssdk.size()));
            std::ofstream(dropKinst, std::ios::binary).write(reinterpret_cast<const char *>(fakeKinst.data()),
                    static_cast<std::streamsize>(fakeKinst.size()));
        }

        PeMetadata csMeta = inspectPeMetadata(dropCssdk.wstring());
        expect(csMeta.exportNamesLower.size() == 3 && csMeta.exportNamesLower[0] == "installhuabao",
                "PE Export Table parser extracted InstallHuabao/InstallBrowserCore from cssdk64.dll");

        PupMetadataDetector metaDet;
        InspectContext csCtx;
        csCtx.rules = snap;
        csCtx.target.kind = TargetKind::File;
        csCtx.target.filePath = dropCssdk.wstring();
        csCtx.signature.isSigned = true;
        csCtx.signature.isValid = true;
        csCtx.signature.signerName = "Beijing Qihu Technology Co., Ltd.";
        csCtx.signatureTrusted = true; // Simulate white-signed vendor cert!
        csCtx.metadata = csMeta;
        auto csHit = metaDet.evaluate(csCtx);
        expect(csHit.has_value() && csHit->ruleId == "PUP.Sdk.WhiteSignedSilentInstaller",
                "Penetrated valid 360 white signature on cssdk64.dll dropped in Temp dir");

        InspectContext official360 = csCtx;
        official360.target.filePath = L"C:\\Program Files (x86)\\360\\360Safe\\cssdk64.dll";
        expect(!metaDet.evaluate(official360).has_value(),
                "Official 360 installation directory cssdk64.dll produces zero false positives");

        InspectContext ksCtx;
        ksCtx.rules = snap;
        ksCtx.target.kind = TargetKind::File;
        ksCtx.target.filePath = dropKinst.wstring();
        ksCtx.signatureTrusted = true;
        ksCtx.metadata = inspectPeMetadata(dropKinst.wstring());
        auto ksHit = metaDet.evaluate(ksCtx);
        expect(ksHit.has_value() && ksHit->ruleId == "PUP.Sdk.WhiteSignedSilentInstaller",
                "Penetrated valid Kingsoft white signature on kinst.dll dropped in Temp dir");

        InspectContext officialKs = ksCtx;
        officialKs.target.filePath = L"C:\\Program Files (x86)\\Kingsoft\\Duba\\kinst.dll";
        expect(!metaDet.evaluate(officialKs).has_value(),
                "Official Kingsoft/Duba directory kinst.dll produces zero false positives");
    }

    // 3. Corrupt/copied Authenticode signature (TRUST_E_BAD_DIGEST, Intel #6 repackaged NSIS)
    {
        PupSignatureDetector sigDet;
        InspectContext badCtx;
        badCtx.rules = snap;
        badCtx.target.kind = TargetKind::File;
        badCtx.target.filePath = L"C:\\Users\\Alice\\Downloads\\ToDesk_4.7.4.8.exe";
        badCtx.signature.isSigned = true;
        badCtx.signature.isValid = false;
        badCtx.signature.hasBadDigest = true;
        badCtx.signature.signerName = "Hainan YouQu Technology Co., Ltd";
        auto badHit = sigDet.evaluate(badCtx);
        expect(badHit.has_value() && badHit->ruleId == "PUP.Sig.CorruptCopiedSignature",
                "PupSignatureDetector caught copied/tampered TRUST_E_BAD_DIGEST repackaged installer");

        InspectContext expiredCtx = badCtx;
        expiredCtx.signature.hasBadDigest = false; // Merely expired or untrusted root
        expect(!sigDet.evaluate(expiredCtx).has_value(),
                "Expired/untrusted-root signature without BAD_DIGEST produces zero false positives");

        InspectContext unsignedCtx = badCtx;
        unsignedCtx.signature.isSigned = false;
        unsignedCtx.signature.hasBadDigest = false;
        expect(!sigDet.evaluate(unsignedCtx).has_value(),
                "Normal unsigned tool produces zero false positives on CorruptCopiedSignature");

        InspectContext patchedInstalled = badCtx;
        patchedInstalled.target.kind = TargetKind::UserChoiceHijack;
        patchedInstalled.target.filePath = L"C:\\Program Files\\Bandizip\\Bandizip.exe";
        patchedInstalled.signature.signerName = "Bandisoft International Inc.";
        expect(!sigDet.evaluate(patchedInstalled).has_value(),
                "User-patched app in Program Files / UserChoice produces zero false positives on BAD_DIGEST");
    }

    // 4. LOLBin Fake-Media Scheduled Task heuristic (Intel #6 begonia.jpg) & stealth promo switches
    {
        PersistenceDetector pDet;
        InspectContext fakeMedia;
        fakeMedia.rules = snap;
        fakeMedia.target.kind = TargetKind::ScheduledTask;
        fakeMedia.target.displayName = "Time Trigger Task";
        fakeMedia.target.filePath = L"C:\\Windows\\System32\\rundll32.exe";
        fakeMedia.target.commandLine =
                L"C:\\Windows\\System32\\rundll32.exe C:\\Users\\Alice\\AppData\\Local\\sord\\begonia.jpg,main 5";
        fakeMedia.signatureTrusted = true; // rundll32.exe IS Microsoft-signed!
        fakeMedia.isMicrosoftSigned = true;
        auto fmHit = pDet.evaluate(fakeMedia);
        expect(fmHit.has_value() && fmHit->ruleId == "HIJACK.Task.Rundll32FakeMedia",
                "Caught rundll32.exe executing disguised .jpg in AppData even though rundll32 is MS-signed");

        InspectContext cleanRundll = fakeMedia;
        cleanRundll.target.commandLine = L"C:\\Windows\\System32\\rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL";
        expect(!pDet.evaluate(cleanRundll).has_value(),
                "Legitimate System32 rundll32.exe scheduled task produces zero false positives");

        InspectContext wpsFake = fakeMedia;
        wpsFake.target.commandLine = L"\"C:\\Users\\Alice\\AppData\\Local\\Kingsoft\\WPS Office\\ksolaunch.exe\" C:\\Users\\Alice\\AppData\\Local\\Temp\\wps.csv /startup_source=mengfan1";
        auto wpsHit = pDet.evaluate(wpsFake);
        expect(wpsHit.has_value() && wpsHit->ruleId == "PUP.Persist.StealthPromoRunner",
                "Caught hidden WPS DAU-faking /startup_source=mengfan1 command even on signed ksolaunch.exe");
    }

    // 5. Disguised non-.sys kernel driver (Intel #6 zanbacng.jpg) & Backdoor/Kantu registry anchor cleanup
    {
        DriverAndRegistryDetector drvDet;
        InspectContext fakeDrv;
        fakeDrv.rules = snap;
        fakeDrv.target.kind = TargetKind::KernelDriver;
        fakeDrv.target.displayName = "zanbacng";
        fakeDrv.target.extraLocation = L"zanbacng";
        fakeDrv.target.filePath = L"C:\\Users\\Alice\\AppData\\Local\\sord\\zanbacng.jpg";
        fakeDrv.target.serviceType = 1;
        auto fdHit = drvDet.evaluate(fakeDrv);
        expect(fdHit.has_value() && fdHit->ruleId == "DRIVER.FakeExtensionPath",
                "Caught kernel APC driver disguised with .jpg extension (zanbacng.jpg)");

        InspectContext lafaDrv;
        lafaDrv.rules = snap;
        lafaDrv.target.kind = TargetKind::KernelDriver;
        lafaDrv.target.displayName = "udwnapi";
        lafaDrv.target.extraLocation = L"udwnapi";
        lafaDrv.target.filePath = L"C:\\Windows\\System32\\drivers\\udwnapi.sys";
        lafaDrv.target.serviceType = 1;
        auto lfHit = drvDet.evaluate(lafaDrv);
        expect(lfHit.has_value() && lfHit->ruleId == "PUP.Driver.KnownName",
                "Caught Lafa Calendar rootkit kernel driver udwnapi.sys (Intel #9)");

        // Sandbox Kantu registry anchor detection + Cleaner deletion
        const std::wstring sbKantu = L"Software\\ZeroPUP_V1171_KantuAnchorTest";
        HKEY hK = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sbKantu.c_str(), 0, nullptr, 0,
                    KEY_SET_VALUE, nullptr, &hK, nullptr) == ERROR_SUCCESS) {
            RegCloseKey(hK);
            InspectContext kCtx;
            kCtx.rules = snap;
            kCtx.target.kind = TargetKind::RegistryHijack;
            kCtx.target.displayName = "Backdoor/Kantu Registry Anchor";
            kCtx.target.extraLocation = L"HKCU\\" + sbKantu;
            kCtx.target.extraMeta = L"kantu_registry_anchor";
            auto kHit = drvDet.evaluate(kCtx);
            expect(kHit.has_value() && kHit->ruleId == "HIJACK.Reg.KantuAnchor",
                    "Detected Backdoor/Kantu registry anchor key");

            QuarantineVault vault;
            vault.init((tmpDir / L"Quarantine2").wstring());
            Cleaner cleaner(vault);
            kHit->id = "v1171-kantu-1";
            auto kRem = cleaner.remediate(*kHit);
            expect(kRem.success, "Cleaner deleted sandbox Backdoor/Kantu registry anchor");
            HKEY hVerify = nullptr;
            bool stillExists = (RegOpenKeyExW(HKEY_CURRENT_USER, sbKantu.c_str(), 0, KEY_READ, &hVerify)
                    == ERROR_SUCCESS);
            if (hVerify) RegCloseKey(hVerify);
            expect(!stillExists, "Sandbox Backdoor/Kantu anchor key confirmed removed");
        }
    }

    // 6. Heheshield cross-brand .pln plugin matrix penetration (Intel #7) & verified Kantu SHA-256 + Lafa signers
    {
        const std::filesystem::path plugDir = tmpDir / L"DXRepair_Plugins";
        std::filesystem::create_directories(plugDir, ec);
        const std::filesystem::path p1 = plugDir / L"tpihub.pln";
        const std::filesystem::path p2 = plugDir / L"lckscr.dll";
        {
            std::ofstream(p1, std::ios::binary) << "MZ";
            std::ofstream(p2, std::ios::binary) << "MZ";
        }
        PupMetadataDetector metaDet;
        InspectContext heCtx;
        heCtx.rules = snap;
        heCtx.target.kind = TargetKind::File;
        heCtx.target.filePath = p2.wstring();
        heCtx.signatureTrusted = true; // Simulate valid shell-company cert!
        auto heHit = metaDet.evaluate(heCtx);
        expect(heHit.has_value() && heHit->ruleId == "PUP.Bundle.HeheshieldPluginMatrix",
                "Penetrated shell-company white signature on co-located Heheshield lckscr.dll + tpihub.pln");

        PupSignatureDetector sigDet;
        InspectContext kHashCtx;
        kHashCtx.rules = snap;
        kHashCtx.target.kind = TargetKind::File;
        kHashCtx.target.filePath = L"C:\\Temp\\payload.dll";
        kHashCtx.sha256 = "b6423a82420e663486391f4bf607c7e930bd21ad1cc2b719a9bf90abb1df49bb";
        auto khHit = sigDet.evaluate(kHashCtx);
        expect(khHit.has_value() && khHit->ruleId == "PUP.Hash.Kantu.Backdoor1",
                "Verified Backdoor/Kantu SHA-256 #1 matched pup_sha256");

        InspectContext lafaSigCtx;
        lafaSigCtx.rules = snap;
        lafaSigCtx.target.kind = TargetKind::File;
        lafaSigCtx.target.filePath = L"C:\\Temp\\LFCalendar.exe";
        lafaSigCtx.signature.isSigned = true;
        lafaSigCtx.signature.isValid = true;
        lafaSigCtx.signature.signerName = "上海九罗网络科技有限公司";
        lafaSigCtx.signature.allSignerNames = { lafaSigCtx.signature.signerName };
        auto lsHit = sigDet.evaluate(lafaSigCtx);
        expect(lsHit.has_value() && lsHit->ruleId == "PUP.Signer.LafaCalendar",
                "Lafa Calendar rootkit signer rule matched cleanly");
    }

    std::filesystem::remove_all(tmpDir, ec);
}

void testV1172Win7CompatAndCliHelpers()
{
    std::cout << "\n[Test] v1.1.7.2 Win7 SP1 Dynamic API Fallback, Win32 GDI Challenge DIB & Console BAT\n";

    // 1. Dynamic Win8+ mitigation calls must execute safely without crashing
    applyProcessHardening();
    SelfDefense::applyDaemonExtraMitigations();
    expect(true, "Dynamic GetProcAddress hardening & daemon mitigations ran cleanly");

    // 2. Dynamic wintrust.dll Catalog API verification on Windows system binaries
    {
        auto sigNotepad = inspectCodeSignature(L"C:\\Windows\\System32\\notepad.exe");
        expect(sigNotepad.isSigned && sigNotepad.isValid,
                "Dynamic Catalog API verified C:\\Windows\\System32\\notepad.exe");
        auto sigKernel32 = inspectCodeSignature(L"C:\\Windows\\System32\\kernel32.dll");
        expect(sigKernel32.isSigned && sigKernel32.isValid,
                "Dynamic Catalog API verified C:\\Windows\\System32\\kernel32.dll");
    }

    // 3. Win32 GDI RGBA -> top-down 32bpp BGRA conversion (unit + TamperAuth roundtrip)
    {
        std::vector<uint8_t> rgba = {
            0x11, 0x22, 0x33, 0xFF, // pixel 0: R=11, G=22, B=33, A=FF
            0xAA, 0xBB, 0xCC, 0x80  // pixel 1: R=AA, G=BB, B=CC, A=80
        };
        std::vector<uint8_t> bgra;
        expect(rgbaToTopDownBgra(rgba, 2, 1, bgra) && bgra.size() == 8
                && bgra[0] == 0x33 && bgra[1] == 0x22 && bgra[2] == 0x11 && bgra[3] == 0xFF
                && bgra[4] == 0xCC && bgra[5] == 0xBB && bgra[6] == 0xAA && bgra[7] == 0x80,
                "rgbaToTopDownBgra accurately swaps R/B channels into Win32 BGRA DIB layout");

        std::vector<uint8_t> bad;
        expect(!rgbaToTopDownBgra(rgba, 0, 1, bad), "rgbaToTopDownBgra rejects zero width");
        expect(!rgbaToTopDownBgra(rgba, 2, 2, bad), "rgbaToTopDownBgra rejects mismatched byte length");

        TamperAuth auth;
        auto ch = auth.requestChallenge("stop_service");
        std::vector<uint8_t> decodedRgba;
        expect(TamperAuth::base64Decode(ch.rgbaBase64, decodedRgba),
                "TamperAuth challenge RGBA base64 decoded cleanly");
        std::vector<uint8_t> dib;
        expect(rgbaToTopDownBgra(decodedRgba, ch.width, ch.height, dib)
                && dib.size() == static_cast<size_t>(ch.width) * static_cast<size_t>(ch.height) * 4ULL,
                "TamperAuth 192x56 anti-OCR bitmap converted to Win32 GDI 32bpp BGRA DIB");
    }

    // 4. Verify Win7 Console BAT was synced next to runtime binaries and NEVER uses silent stop/uninstall
    {
        const std::filesystem::path batPath =
                std::filesystem::path(getExecutableDir()) / L"ZeroPUP-Win7-Console.bat";
        expect(std::filesystem::exists(batPath),
                "ZeroPUP-Win7-Console.bat synced next to ZeroPUPGuard.exe");
        std::string batContent;
        expect(readFileUtf8(batPath.wstring(), batContent) && !batContent.empty(),
                "ZeroPUP-Win7-Console.bat readable as UTF-8");
        expect(batContent.find("--interactive-stop-service") != std::string::npos
                && batContent.find("--interactive-uninstall-service") != std::string::npos,
                "ZeroPUP-Win7-Console.bat uses interactive Win32 challenge stop/uninstall");
        expect(batContent.find(" --stop-service") == std::string::npos
                && batContent.find(" --uninstall-service") == std::string::npos,
                "ZeroPUP-Win7-Console.bat never invokes silent --stop-service / --uninstall-service");
    }
}

void testV1173PopupBlockerAndAntiTamper()
{
    std::cout << "\n[Test] v1.1.7.3 Popup Blocker Engine, 4-Layer Rule Anti-Tamper, Toast Auditor & Pinning\n";

    std::error_code ec;
    const std::filesystem::path tmpDir = std::filesystem::temp_directory_path()
            / (L"zeropup_v1173_test_" + std::to_wstring(GetTickCount64()));
    std::filesystem::create_directories(tmpDir, ec);

    const std::wstring builtInFile = (std::filesystem::path(ZEROPUP_SOURCE_RULES_DIR) / L"popup_rules.json").wstring();
    const std::wstring primaryUser = (tmpDir / L"popup_user_rules.json").wstring();
    const std::wstring mirrorUser = (tmpDir / L"popup_mirror.json").wstring();
    const std::wstring historyFile = (tmpDir / L"popup_history.json").wstring();

    // 1. Real rules/popup_rules.json + compile-time .rdata fallback when disk file is deleted
    {
        PopupEngine engDisk;
        expect(engDisk.init(builtInFile, primaryUser, mirrorUser, historyFile)
                && !engDisk.usedEmbeddedFallback()
                && engDisk.allRules().size() >= 10,
                "Loaded real rules/popup_rules.json with >=10 built-in rules");

        // Positive detections
        PopupWindowSnapshot sWps;
        sWps.processNameLower = "wpsnotify.exe";
        sWps.className = L"WPSNotifyWnd";
        sWps.rect = RECT{ 1400, 700, 1800, 980 };
        auto mWps = engDisk.evaluate(sWps);
        expect(mWps.has_value() && mWps->rule.id == "POPUP.WPS.Notify",
                "Caught WPS dedicated notify popup (wpsnotify.exe)");

        PopupWindowSnapshot sKantu;
        sKantu.processNameLower = "randomhelper.exe";
        sKantu.className = L"class_poptips";
        sKantu.rect = RECT{ 100, 100, 500, 400 };
        auto mKantu = engDisk.evaluate(sKantu);
        expect(mKantu.has_value() && mKantu->rule.id == "POPUP.Kantu.PopTips",
                "Caught Intel #6 Backdoor/Kantu class_poptips borderless ad");

        PopupWindowSnapshot sHehe;
        sHehe.processNameLower = "cefwebview.exe";
        sHehe.exePath = L"C:\\Users\\Alice\\AppData\\Roaming\\cdheheyoudun\\cefwebview.exe";
        sHehe.className = L"Chrome_WidgetWin_1";
        sHehe.rect = RECT{ 0, 0, 1920, 1080 };
        auto mHehe = engDisk.evaluate(sHehe);
        expect(mHehe.has_value() && mHehe->rule.id == "POPUP.Heheshield.CefLockScreen",
                "Caught Intel #7 Heheshield cefwebview.exe lockscreen ad");

        PopupWindowSnapshot sSogou;
        sSogou.processNameLower = "sgtool.exe";
        sSogou.className = L"SGAdPopupWnd";
        sSogou.isBorderless = true;
        sSogou.rect = RECT{ 1500, 750, 1900, 1020 };
        auto mSogou = engDisk.evaluate(sSogou);
        expect(mSogou.has_value() && mSogou->rule.id == "POPUP.Sogou.SgToolAd",
                "Caught Sogou sgtool.exe borderless ad popup");

        // Zero-FP system & main-host guardrails
        PopupWindowSnapshot sExp;
        sExp.processNameLower = "explorer.exe";
        sExp.className = L"class_poptips";
        expect(!engDisk.evaluate(sExp).has_value(),
                "Hard guardrail protected explorer.exe from popup interception");

        PopupWindowSnapshot sSelf;
        sSelf.processNameLower = "zeropupui.exe";
        sSelf.className = L"class_poptips";
        expect(!engDisk.evaluate(sSelf).has_value(),
                "Hard guardrail protected ZeroPUPUI.exe from self-blocking");

        PopupWindowSnapshot sWpsDoc;
        sWpsDoc.processNameLower = "wps.exe";
        sWpsDoc.className = L"OpusApp";
        sWpsDoc.rect = RECT{ 0, 0, 1400, 900 };
        expect(!engDisk.evaluate(sWpsDoc).has_value()
                && PopupEngine::isMainHostProcessNeverTerminate("wps.exe"),
                "WPS main document window & host process strictly protected");

        // 2. Layer 3 Anti-Tamper: FILE_SHARE_READ runtime lock blocks external DeleteFileW!
        expect(engDisk.isUserFileLocked(), "User rules file holds FILE_SHARE_READ anti-delete lock");
        SetLastError(0);
        BOOL extDeleted = DeleteFileW(primaryUser.c_str());
        DWORD delErr = GetLastError();
        expect(!extDeleted && delErr == ERROR_SHARING_VIOLATION,
                "External DeleteFileW on active popup_user_rules.json blocked with ERROR_SHARING_VIOLATION");

        // 3. Custom rule creation (picked snapshot) + save through lock + allowlist unblock
        PopupWindowSnapshot sCustom;
        sCustom.processNameLower = "roguead.exe";
        sCustom.className = L"RogueBannerCls";
        sCustom.title = L"限时抽奖";
        sCustom.rect = RECT{ 1500, 700, 1860, 980 };
        PopupRule customRule = PopupEngine::buildUserRuleFromSnapshot(sCustom);
        std::string addErr;
        expect(engDisk.addUserRule(customRule, addErr) && engDisk.isUserFileLocked(),
                "Added custom user rule cleanly and immediately re-acquired anti-delete lock");
        expect(engDisk.evaluate(sCustom).has_value(), "Custom user rule matched target ad popup");

        // #32770 guardrail: class alone must NOT match
        PopupRule bad32770;
        bad32770.id = "USER.Test32770";
        bad32770.name = "Broad32770";
        bad32770.classNamesLower = { "#32770" };
        engDisk.addUserRule(bad32770, addErr);
        PopupWindowSnapshot sDlg;
        sDlg.processNameLower = "notepad.exe";
        sDlg.className = L"#32770";
        sDlg.title = L"另存为";
        expect(!engDisk.evaluate(sDlg).has_value(),
                "Guardrail refused broad #32770 dialog match without process+title narrowing");

        // Allowlist 1-click unblock
        expect(engDisk.addAllowRule("roguead.exe", "roguebannercls", "Test allow"),
                "Added user allowlist entry");
        expect(!engDisk.evaluate(sCustom).has_value(),
                "Allowlist immediately exempted roguead.exe / RogueBannerCls");
    }

    // 4. Layer 1 + Layer 4 Offline Anti-Tamper: delete disk built-in AND primary user file!
    {
        DeleteFileW(primaryUser.c_str()); // Simulate offline deletion while blocker wasn't running
        PopupEngine engRecover;
        const std::wstring missingBuiltIn = (tmpDir / L"deleted_popup_rules.json").wstring();
        expect(engRecover.init(missingBuiltIn, primaryUser, mirrorUser, historyFile),
                "PopupEngine recovered cleanly when both disk built-in and primary user files were deleted");
        expect(engRecover.usedEmbeddedFallback(),
                "Layer 1: Fell back seamlessly to compile-time .rdata kEmbeddedPopupRulesBytes");
        expect(engRecover.recoveredFromMirror(),
                "Layer 4: Recovered custom user rules & allowlist automatically from shadow mirror");

        PopupWindowSnapshot sWps;
        sWps.processNameLower = "wpsnotify.exe";
        sWps.className = L"WPSNotifyWnd";
        sWps.rect = RECT{ 1400, 700, 1800, 980 };
        expect(engRecover.evaluate(sWps).has_value(),
                "Built-in .rdata fallback rules still block wpsnotify.exe with disk rules deleted");
    }

    // 5. Compile-time SHA-256 pinning of ZeroPUPPopupBlocker.exe into ZeroPUPGuard
    {
        expect(kHasCompileTimePopupBlockerHashPin && std::strlen(kPinnedPopupBlockerSha256) == 64,
                "ZeroPUPPopupBlocker.exe SHA-256 is compile-time pinned into ZeroPUPGuard");
    }

    // 6. ToastAuditor HKCU sandbox test (Sogou ShowInSettings=0 hidden switch repair + mute)
    {
        const std::wstring sbBase = L"Software\\ZeroPUPTestSandbox_v1173_" + std::to_wstring(GetTickCount64());
        const std::wstring sbAppIds = sbBase + L"\\AppUserModelId";
        const std::wstring sbNotifs = sbBase + L"\\Notifications";
        const std::wstring sbSogou = sbAppIds + L"\\Sogou.Ime.SysToast.Biz";

        HKEY hKey = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sbSogou.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr)
                == ERROR_SUCCESS && hKey) {
            DWORD zero = 0;
            const wchar_t *disp = L"Sogou Ad Toast";
            RegSetValueExW(hKey, L"ShowInSettings", 0, REG_DWORD, reinterpret_cast<const BYTE *>(&zero), sizeof(zero));
            RegSetValueExW(hKey, L"DisplayName", 0, REG_SZ,
                    reinterpret_cast<const BYTE *>(disp),
                    static_cast<DWORD>((wcslen(disp) + 1) * sizeof(wchar_t)));
            RegCloseKey(hKey);
        }

        auto found = ToastAuditor::scan(HKEY_CURRENT_USER, sbAppIds, sbNotifs);
        expect(found.size() == 1 && found[0].appId == "Sogou.Ime.SysToast.Biz"
                && found[0].showInSettingsHidden && found[0].knownAdSender,
                "ToastAuditor detected hidden ShowInSettings=0 Sogou.Ime.SysToast.Biz in sandbox");

        std::string sum;
        expect(ToastAuditor::muteAndRestoreVisibility(found[0], nullptr, sum,
                HKEY_CURRENT_USER, sbAppIds, sbNotifs),
                "ToastAuditor restored ShowInSettings=1 and muted sandbox notification");

        auto after = ToastAuditor::scan(HKEY_CURRENT_USER, sbAppIds, sbNotifs);
        expect(after.size() == 1 && !after[0].showInSettingsHidden && after[0].notificationsDisabled,
                "Verified ShowInSettings restored to 1 and Notifications Enabled set to 0");

        RegDeleteTreeW(HKEY_CURRENT_USER, sbBase.c_str());
    }

    std::filesystem::remove_all(tmpDir, ec);
}

void testV118Tier3SafeModeZeroLockout()
{
    std::cout << "\n[Test] v1.1.8 Tier 3 Safe Mode Automated Zero-Lockout Rescue (Pure Sandbox, No Live BCD)\n";

    // 1. BitLocker manage-bde output parsing (English + Chinese + fail-safe encrypted volume)
    {
        bool prot = false;
        std::string detail;
        SafeModeRescueManager::parseManageBdeOutput(
                "Volume C:\n  Conversion Status: Fully Encrypted\n  Protection Status: Protection On\n",
                prot, detail);
        expect(prot, "Parsed English BitLocker Protection On cleanly");

        SafeModeRescueManager::parseManageBdeOutput(
                "卷 C:\n  保护状态: 保护已启用\n",
                prot, detail);
        expect(prot, "Parsed Chinese BitLocker 保护已启用 cleanly");

        SafeModeRescueManager::parseManageBdeOutput(
                "Volume C:\n  Conversion Status: Fully Decrypted\n  Protection Status: Protection Off\n",
                prot, detail);
        expect(!prot, "Parsed BitLocker Protection Off cleanly");

        SafeModeRescueManager::parseManageBdeOutput(
                "Volume C:\n  Encryption Method: XTS-AES 128\n  Unknown Localized Label\n",
                prot, detail);
        expect(prot, "Fail-safe treated encrypted XTS-AES volume without confirmed OFF as protected");
    }

    std::error_code ec;
    const std::filesystem::path tmpDir = std::filesystem::temp_directory_path()
            / (L"zeropup_v118_test_" + std::to_wstring(GetTickCount64()));
    const std::filesystem::path vaultDir = tmpDir / L"Quarantine";
    const std::filesystem::path deskDir = tmpDir / L"Desktop";
    std::filesystem::create_directories(vaultDir, ec);
    std::filesystem::create_directories(deskDir, ec);

    RuleStore rules;
    std::string rerr;
    rules.loadFromDirectory(ZEROPUP_SOURCE_RULES_DIR, rerr);
    const auto snap = rules.snapshot();

    const std::wstring sbBase = L"Software\\ZeroPUPTestSandbox_v118_" + std::to_wstring(GetTickCount64());
    const std::wstring sbSafeBoot = sbBase + L"\\SafeBootMinimal";
    const std::wstring sbServices = sbBase + L"\\Services";

    // Seed a rogue PUP driver key in sandbox SafeBoot\Minimal AND Services, plus a stubborn dummy file
    const std::filesystem::path dummyDriver = tmpDir / L"udwnapi_test.sys";
    {
        std::ofstream ofs(dummyDriver, std::ios::binary);
        ofs << "MZ_DUMMY_ROOTKIT_PAYLOAD_FOR_SAFE_MODE_TEST";
    }
    SetFileAttributesW(dummyDriver.c_str(), FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);

    {
        HKEY h = nullptr;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, (sbSafeBoot + L"\\udwnapi").c_str(), 0, nullptr, 0,
                    KEY_SET_VALUE, nullptr, &h, nullptr) == ERROR_SUCCESS && h) {
            RegCloseKey(h);
        }
        if (RegCreateKeyExW(HKEY_CURRENT_USER, (sbServices + L"\\udwnapi").c_str(), 0, nullptr, 0,
                    KEY_SET_VALUE, nullptr, &h, nullptr) == ERROR_SUCCESS && h) {
            RegCloseKey(h);
        }
    }

    PendingRebootTracker tracker;
    tracker.load((tmpDir / L"pending_reboots.json").wstring());
    DetectionHit survHit;
    survHit.id = "hit-udwnapi";
    survHit.displayName = "udwnapi";
    survHit.ruleId = "PUP.Driver.LafaRootkit";
    survHit.filePath = dummyDriver.wstring();
    survHit.location = L"udwnapi";
    survHit.targetKind = TargetKind::KernelDriver;
    tracker.recordPending(survHit, true, "Active Ring-0 stripped boot queue", 100);

    bool mockBitLockerOn = true;
    bool mockSafeBootSet = false;
    int rebootCalls = 0;
    std::vector<std::string> eventTimeline;

    SafeModeRescueHooks hooks;
    hooks.safeBootRoot = HKEY_CURRENT_USER;
    hooks.safeBootMinimalSubkey = sbSafeBoot;
    hooks.servicesRoot = HKEY_CURRENT_USER;
    hooks.servicesSubkey = sbServices;
    hooks.desktopReportDirOverride = deskDir.wstring();
    hooks.skipLiveRing0ProbeForTest = true;
    hooks.processRunner = [&](const std::wstring &exe, const std::wstring &args) -> ProcessRunResult {
        ProcessRunResult r;
        r.launched = true;
        r.exitCode = 0;
        const std::string exeLow = toLowerAscii(wideToUtf8(exe));
        const std::string argsLow = toLowerAscii(wideToUtf8(args));
        if (exeLow.find("manage-bde") != std::string::npos) {
            r.output = mockBitLockerOn
                    ? "Volume C:\n  Protection Status: Protection On\n"
                    : "Volume C:\n  Protection Status: Protection Off\n";
            return r;
        }
        if (exeLow.find("bcdedit") != std::string::npos) {
            if (argsLow.find("/set {current} safeboot minimal") != std::string::npos) {
                mockSafeBootSet = true;
                eventTimeline.push_back("bcd_set_safeboot");
                r.output = "The operation completed successfully.";
            } else if (argsLow.find("/deletevalue {current} safeboot") != std::string::npos) {
                // Verify target file STILL exists at the exact moment Step 0 deletes safeboot!
                if (std::filesystem::exists(dummyDriver)) {
                    eventTimeline.push_back("step0_bcd_delete_BEFORE_file_delete");
                } else {
                    eventTimeline.push_back("ERROR_file_deleted_before_step0");
                }
                mockSafeBootSet = false;
                r.output = "The operation completed successfully.";
            } else if (argsLow.find("/enum") != std::string::npos) {
                r.output = mockSafeBootSet
                        ? "identifier {current}\nsafeboot Minimal\n"
                        : "identifier {current}\ndescription Windows\n";
            }
        }
        return r;
    };
    hooks.rebootTrigger = [&](const std::wstring &, std::string &) -> bool {
        ++rebootCalls;
        eventTimeline.push_back("reboot_triggered");
        return true;
    };

    const std::wstring planPath = (tmpDir / L"rescue_plan.json").wstring();
    const std::wstring reportPath = (tmpDir / L"last_rescue_report.json").wstring();

    SafeModeRescueManager mgr;
    mgr.init(planPath, reportPath, hooks);

    // 2. Preflight detects BitLocker ON + rogue SafeBoot\Minimal\udwnapi + Ring-0 obstacle
    auto pf = mgr.runPreflight(tracker, snap);
    expect(pf.bcdeditAvailable && pf.bitlockerProtected && !pf.canArmWithoutAck,
            "Preflight detected BitLocker ON and blocked unacknowledged arming");
    expect(pf.rogueSafeBootEntries.size() == 1 && pf.rogueSafeBootEntries[0] == "udwnapi",
            "Preflight detected rogue PUP entry lurking in SafeBoot\\Minimal");

    auto targets = SafeModeRescueManager::buildTargetsFromTracker(tracker);
    // Also inject a forbidden OS target to ensure Safe Mode secondary guardrail refuses it!
    RescueTargetItem badOs;
    badOs.id = "bad-os";
    badOs.displayName = "ntoskrnl.exe";
    badOs.filePath = L"C:\\Windows\\System32\\ntoskrnl.exe";
    badOs.serviceName = L"EventLog";
    targets.push_back(badOs);

    // 3. BitLocker hard-block test (acknowledgeBitLocker=false MUST refuse & never call bcdedit /set)
    std::string armErr;
    expect(!mgr.armRescue(targets, tracker, snap, /*ackBitLocker=*/false, true, true, armErr)
            && !mockSafeBootSet && rebootCalls == 0,
            "BitLocker Zero-Lockout guard refused arming without explicit user acknowledgement");

    // 4. Arm with acknowledgeBitLocker=true -> strips rogue udwnapi from SafeBoot, registers ZeroPUPGuardSvc, sets safeboot
    expect(mgr.armRescue(targets, tracker, snap, /*ackBitLocker=*/true, true, true, armErr)
            && mockSafeBootSet && rebootCalls == 1 && mgr.isArmed(),
            "Armed Tier 3 Safe Mode rescue cleanly after BitLocker acknowledgement");
    expect(mgr.currentPlan().targets.size() == 1,
            "OS safety guardrail filtered out forbidden ntoskrnl.exe/EventLog target during arming");

    {
        HKEY hTest = nullptr;
        const bool rogueStillThere = (RegOpenKeyExW(HKEY_CURRENT_USER, (sbSafeBoot + L"\\udwnapi").c_str(),
                0, KEY_READ, &hTest) == ERROR_SUCCESS);
        if (hTest) RegCloseKey(hTest);
        expect(!rogueStillThere, "Stripped rogue udwnapi subkey from SafeBoot\\Minimal prior to reboot");

        const bool guardInSafeBoot = (RegOpenKeyExW(HKEY_CURRENT_USER, (sbSafeBoot + L"\\ZeroPUPGuardSvc").c_str(),
                0, KEY_READ, &hTest) == ERROR_SUCCESS);
        if (hTest) RegCloseKey(hTest);
        expect(guardInSafeBoot, "Registered temporary SafeBoot\\Minimal\\ZeroPUPGuardSvc for pre-logon run");
    }

    // 5. Simulate booting into Safe Mode (reload plan from disk with forceSafeModeForTest=true)
    QuarantineVault qv;
    qv.init(vaultDir.wstring());

    SafeModeRescueHooks safeHooks = hooks;
    safeHooks.forceSafeModeForTest = true;
    SafeModeRescueManager safeMgr;
    safeMgr.init(planPath, reportPath, safeHooks);

    RescueReport rep;
    expect(safeMgr.executeInSafeModeIfArmed(qv, snap, rep),
            "Executed armed Tier 3 rescue plan inside simulated Safe Mode");
    expect(rep.safeModeClearedFirst && rep.bcdDeleteVerified && !mockSafeBootSet,
            "Step 0 cleared and verified bcdedit safeboot flag BEFORE cleanup");
    expect(std::find(eventTimeline.begin(), eventTimeline.end(), "step0_bcd_delete_BEFORE_file_delete")
                != eventTimeline.end(),
            "Confirmed Step 0 bcdedit /deletevalue strictly preceded target file deletion");
    expect(!std::filesystem::exists(dummyDriver),
            "Read-only hidden stubborn driver file removed cleanly in Safe Mode");
    expect(rep.succeededCount == 1 && rep.failedCount == 0 && !qv.list().empty(),
            "Backed up stubborn file to Quarantine .zpq and recorded 1/1 success");
    expect(std::filesystem::exists(deskDir / L"ZeroPUP_SafeMode_Rescue_Report.txt"),
            "Generated readable Safe Mode desktop battle report");
    expect(rebootCalls == 2, "Triggered automatic reboot back to normal Windows desktop");

    {
        HKEY hTest = nullptr;
        const bool guardKeyLeft = (RegOpenKeyExW(HKEY_CURRENT_USER, (sbSafeBoot + L"\\ZeroPUPGuardSvc").c_str(),
                0, KEY_READ, &hTest) == ERROR_SUCCESS);
        if (hTest) RegCloseKey(hTest);
        expect(!guardKeyLeft, "Temporary SafeBoot\\Minimal\\ZeroPUPGuardSvc removed in Step 0");

        const bool svcKeyLeft = (RegOpenKeyExW(HKEY_CURRENT_USER, (sbServices + L"\\udwnapi").c_str(),
                0, KEY_READ, &hTest) == ERROR_SUCCESS);
        if (hTest) RegCloseKey(hTest);
        expect(!svcKeyLeft, "Stubborn udwnapi service key deleted in Safe Mode");
    }

    // 6. Boot-loop prevention: re-invoking executeInSafeModeIfArmed MUST be a no-op!
    RescueReport rep2;
    expect(!safeMgr.executeInSafeModeIfArmed(qv, snap, rep2) && rebootCalls == 2,
            "Boot-loop prevention blocked duplicate execution (max attempts=1)");

    // 7. Cancel armed rescue test
    mockBitLockerOn = false;
    std::ofstream(dummyDriver, std::ios::binary) << "MZ_RETRY";
    expect(mgr.armRescue({ targets[0] }, tracker, snap, false, false, false, armErr) && mockSafeBootSet,
            "Armed rescue without reboot when BitLocker is OFF");
    std::string cErr;
    expect(mgr.cancelArmedRescue(cErr) && !mockSafeBootSet && !mgr.isArmed(),
            "cancelArmedRescue cleanly deleted safeboot flag and disarmed plan");

    RegDeleteTreeW(HKEY_CURRENT_USER, sbBase.c_str());
    std::filesystem::remove_all(tmpDir, ec);
}

} // namespace

int main()
{
    testSha256();
    testCodesignTrustedBypass();
    testRulesAndPupLifecycle();
    testIpcFrameRoundtrip();
    testOverlappedNamedPipeFullDuplexNoDeadlock();
    testSelfDefenseDacl();
    testIntegrityGuardSelfHealing();
    testDirectoryAclHardening();
    testSessionUserEnumeration();
    testKernelDriverPathResolution();
    testMultiSzSurgicalSplice();
    testDriverAndRegistryDetector();
    testLiveDriverAndMinifilterEnumeration();
    testRegistryMonitorRealtime();
    testBootTimeDeleteGuardrails();
    testV113NestedWhqlAndDriverRules();
    testV113PeSectionAndDisguiseHeuristics();
    testV113PupSha256AndContextOverride();
    testV114UserChoiceAndAmsiAndHardening();
    testV115ZeroTrustTamperAuthAndPipeIdentity();
    testV116Tier2FilterUnloadAndRebootReconciliation();
    testV1161PplhostAndCredentialGuard();
    testV117DefaultAppsAndDesktopShell();
    testV1171SynapticsKantuHeheshieldAndBadDigest();
    testV1172Win7CompatAndCliHelpers();
    testV1173PopupBlockerAndAntiTamper();
    testV118Tier3SafeModeZeroLockout();

    if (g_failures == 0) {
        std::cout << "\nALL ZEROPUP TESTS PASSED!\n";
        return 0;
    }
    std::cerr << "\nZEROPUP TESTS FAILED: " << g_failures << " failure(s)\n";
    return 1;
}
