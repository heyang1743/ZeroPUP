#include "common/ipc_protocol.h"
#include "common/paths.h"
#include "common/sha256.h"
#include "core/engines/engine_registry.h"
#include "core/inspect/codesign.h"
#include "core/inspect/lnk_parser.h"
#include "core/remediation/allowlist.h"
#include "core/remediation/cleaner.h"
#include "core/remediation/quarantine.h"
#include "core/rules/rule_store.h"
#include "core/scanner/scan_manager.h"

#include <windows.h>

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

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

} // namespace

int main()
{
    testSha256();
    testCodesignTrustedBypass();
    testRulesAndPupLifecycle();
    testIpcFrameRoundtrip();

    if (g_failures == 0) {
        std::cout << "\nALL ZEROPUP TESTS PASSED!\n";
        return 0;
    }
    std::cerr << "\nZEROPUP TESTS FAILED: " << g_failures << " failure(s)\n";
    return 1;
}
