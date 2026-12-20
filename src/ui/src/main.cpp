#include "app.h"
#include "rpc_client.h"
#include "tray_host.h"
#include "common/hardening.h"
#include "common/ipc_protocol.h"
#include "common/paths.h"
#include "common/self_defense.h"

#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

using namespace zeropup;

void copyTextToClipboard(const std::string &utf8)
{
    std::wstring w = utf8ToWide(utf8);
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    size_t bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hMem) {
        void *ptr = GlobalLock(hMem);
        if (ptr) {
            memcpy(ptr, w.c_str(), bytes);
            GlobalUnlock(hMem);
            SetClipboardData(CF_UNICODETEXT, hMem);
        }
    }
    CloseClipboard();
}

std::wstring browseForFolder(HWND owner)
{
    std::wstring out;
    IFileOpenDialog *dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                IID_PPV_ARGS(&dlg)))
            && dlg) {
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        if (SUCCEEDED(dlg->Show(owner))) {
            IShellItem *item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    out = path;
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return out;
}

bool runGuardBinaryElevatedAndWait(const std::wstring &args, DWORD &outExitCode)
{
    outExitCode = 1;
    std::wstring guardExe = (std::filesystem::path(getExecutableDir()) / L"ZeroPUPGuard.exe").wstring();
    std::error_code ec;
    if (!std::filesystem::exists(guardExe, ec)) {
        return false;
    }
    SHELLEXECUTEINFOW sei {};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = guardExe.c_str();
    sei.lpParameters = args.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) {
        return false;
    }
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 15000);
        GetExitCodeProcess(sei.hProcess, &outExitCode);
        CloseHandle(sei.hProcess);
    }
    return true;
}

bool launchGuardBinary(const std::wstring &args, bool runElevated)
{
    std::wstring guardExe = (std::filesystem::path(getExecutableDir()) / L"ZeroPUPGuard.exe").wstring();
    std::error_code ec;
    if (!std::filesystem::exists(guardExe, ec)) {
        return false;
    }
    if (runElevated) {
        HINSTANCE r = ShellExecuteW(
                nullptr, L"runas", guardExe.c_str(), args.c_str(), nullptr, SW_HIDE);
        return reinterpret_cast<intptr_t>(r) > 32;
    }
    STARTUPINFOW si {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi {};
    std::wstring cmd = L"\"" + guardExe + L"\" " + args;
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, getExecutableDir().c_str(), &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool decodeBase64Bytes(const std::string &b64, std::vector<uint8_t> &out)
{
    auto val = [](unsigned char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    out.clear();
    out.reserve((b64.size() * 3) / 4);
    uint32_t buf = 0;
    int bits = 0;
    for (unsigned char c : b64) {
        if (c == '=' || c == '\r' || c == '\n' || c == ' ') continue;
        int v = val(c);
        if (v < 0) return false;
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
        }
    }
    return true;
}

slint::Image makeChallengeImageFromBase64(const std::string &rgbaB64, int width, int height)
{
    if (width <= 0 || height <= 0) return slint::Image();
    std::vector<uint8_t> bytes;
    const size_t expected = static_cast<size_t>(width) * static_cast<size_t>(height) * 4ULL;
    if (!decodeBase64Bytes(rgbaB64, bytes) || bytes.size() < expected) {
        return slint::Image();
    }
    slint::SharedPixelBuffer<slint::Rgba8Pixel> pix(
            static_cast<uint32_t>(width), static_cast<uint32_t>(height));
    memcpy(pix.begin(), bytes.data(), expected);
    return slint::Image(pix);
}

int runStandaloneMaintenanceAuth(const std::wstring &reason)
{
    auto rpc = std::make_shared<RpcClient>();
    if (!rpc->connect(kPipeName)) {
        return 1;
    }

    auto win = MaintenanceAuthWindow::create();
    const bool zh = win->global<I18n>().get_zh();
    const bool isUninstall = (reason == L"uninstall");
    win->set_auth_title(slint::SharedString(
            isUninstall
                    ? (zh ? "卸载 ZeroPUP 安全验证" : "Uninstall ZeroPUP Security Verification")
                    : (zh ? "升级 ZeroPUP 安全验证" : "Upgrade ZeroPUP Security Verification")));
    win->set_auth_description(slint::SharedString(
            isUninstall
                    ? (zh ? "ZeroPUP 强力自保护已开启。为防止流氓软件静默卸载防护，请完成以下人机验证后再继续卸载。"
                          : "ZeroPUP Self-Defense is active. Complete verification below to authorize uninstallation.")
                    : (zh ? "ZeroPUP 强力自保护已开启。为防止恶意覆盖降级，请完成以下人机验证后再继续安装升级。"
                          : "ZeroPUP Self-Defense is active. Complete verification below to authorize upgrade.")));

    struct State {
        std::mutex mtx;
        std::string challengeId;
        std::atomic<bool> authorized { false };
    };
    auto st = std::make_shared<State>();

    auto fetchChallenge = [winWeak = slint::ComponentWeakHandle<MaintenanceAuthWindow>(win),
                                  rpc, st](const std::string &keepErr) {
        std::thread([winWeak, rpc, st, keepErr]() {
            minijson::Value p = minijson::Value::object();
            p.set("action", "maintenance_unlock");
            minijson::Value res;
            std::string err;
            bool ok = rpc->call("security.requestChallenge", p, res, err, 5000);
            std::string svcDir, svcVer;
            if (!ok && err.find("Untrusted RPC client") != std::string::npos) {
                minijson::Value stRes;
                std::string stErr;
                if (rpc->call("status.get", minijson::Value::object(), stRes, stErr, 2000)) {
                    svcDir = stRes.get("service_exe_dir").asString();
                    svcVer = stRes.get("version").asString();
                }
            }
            slint::invoke_from_event_loop([winWeak, st, ok, res, err, keepErr, svcDir, svcVer]() {
                if (auto opt = winWeak.lock()) {
                    auto &w = *opt;
                    w->set_auth_busy(false);
                    if (ok) {
                        {
                            std::lock_guard<std::mutex> lock(st->mtx);
                            st->challengeId = res.get("challenge_id").asString();
                        }
                        w->set_auth_challenge_image(makeChallengeImageFromBase64(
                                res.get("rgba_base64").asString(),
                                res.get("width").asInt(192),
                                res.get("height").asInt(56)));
                        w->set_auth_pin_required(res.get("pin_required").asBool(false));
                        w->set_auth_code_input("");
                        w->set_auth_error(slint::SharedString(keepErr));
                    } else {
                        std::string friendlyErr = err;
                        const bool zh = w->global<I18n>().get_zh();
                        if (err.find("Unknown RPC method") != std::string::npos) {
                            friendlyErr = zh
                                    ? "当前后台运行的是旧版 ZeroPUPGuardSvc（不支持动态验证码），请先停止旧版服务或重新运行最新版安装包更新服务。"
                                    : "Running ZeroPUPGuardSvc is an older version (pre-v1.1.5) without challenge auth. Please stop the old service or re-run the latest installer.";
                        } else if (err.find("Untrusted RPC client") != std::string::npos) {
                            friendlyErr = zh
                                    ? ("当前运行的后台服务" + (svcVer.empty() ? "" : (" (v" + svcVer + ")"))
                                       + (svcDir.empty() ? "" : (" 位于 " + svcDir))
                                       + "，与当前打开的界面路径或版本不匹配。请关闭本窗口并从服务所在目录启动配对的 ZeroPUPUI.exe 完成验证。")
                                    : ("Running ZeroPUPGuardSvc" + (svcVer.empty() ? "" : (" (v" + svcVer + ")"))
                                       + (svcDir.empty() ? "" : (" in " + svcDir))
                                       + " does not match this UI binary path/hash. Launch the matching ZeroPUPUI.exe from the service directory.");
                        }
                        w->set_auth_error(slint::SharedString(friendlyErr));
                    }
                }
            });
        }).detach();
    };

    win->on_refresh_challenge([fetchChallenge]() { fetchChallenge(""); });
    win->on_cancelled([]() { slint::quit_event_loop(); });
    win->on_submitted([winWeak = slint::ComponentWeakHandle<MaintenanceAuthWindow>(win),
                              rpc, st, fetchChallenge](slint::SharedString code, slint::SharedString pin) {
        std::string sCode(code), sPin(pin), chId;
        {
            std::lock_guard<std::mutex> lock(st->mtx);
            chId = st->challengeId;
        }
        if (auto opt = winWeak.lock()) {
            (*opt)->set_auth_busy(true);
            (*opt)->set_auth_error("");
        }
        std::thread([winWeak, rpc, st, fetchChallenge, chId, sCode, sPin]() {
            minijson::Value vp = minijson::Value::object();
            vp.set("challenge_id", chId);
            vp.set("code", sCode);
            vp.set("pin", sPin);
            vp.set("action", "maintenance_unlock");
            minijson::Value vres;
            std::string verr;
            if (!rpc->call("security.verifyChallenge", vp, vres, verr, 6000)) {
                fetchChallenge(verr);
                return;
            }
            const std::string ticket = vres.get("ticket").asString();
            minijson::Value mp = minijson::Value::object();
            mp.set("auth_ticket", ticket);
            mp.set("keep_ui", false);
            minijson::Value mres;
            std::string merr;
            if (!rpc->call("security.prepareMaintenance", mp, mres, merr, 8000)) {
                fetchChallenge(merr);
                return;
            }
            st->authorized.store(true);
            slint::invoke_from_event_loop([]() { slint::quit_event_loop(); });
        }).detach();
    });

    fetchChallenge("");
    win->show();
    slint::run_event_loop();
    rpc->disconnect();
    return st->authorized.load() ? 0 : 1;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmdLine, int)
{
    applyProcessHardening();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    // Standalone maintenance authorization dialog invoked by Inno Setup (upgrade / uninstall)
    if (lpCmdLine && wcsstr(lpCmdLine, L"--maintenance-auth") != nullptr) {
        std::wstring reason = L"upgrade";
        if (wcsstr(lpCmdLine, L"uninstall") != nullptr) {
            reason = L"uninstall";
        }
        int rc = runStandaloneMaintenanceAuth(reason);
        CoUninitialize();
        return rc;
    }

    const bool startMinimized = lpCmdLine && wcsstr(lpCmdLine, L"--minimized") != nullptr;

    // Single-instance UI guard
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\ZeroPUPUISingleInstanceMutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        return 0;
    }

    auto ui = AppWindow::create();
    auto rpc = std::make_shared<RpcClient>();
    auto tray = std::make_shared<TrayHost>();

    auto hitsModel = std::make_shared<slint::VectorModel<ScanHitItem>>();
    auto eventsModel = std::make_shared<slint::VectorModel<GuardEventItem>>();
    auto quarantineModel = std::make_shared<slint::VectorModel<QuarantineRowItem>>();
    auto allowlistModel = std::make_shared<slint::VectorModel<AllowlistRowItem>>();
    auto enginesModel = std::make_shared<slint::VectorModel<EngineRowItem>>();
    auto tamperEventsModel = std::make_shared<slint::VectorModel<TamperEventItem>>();
    auto watchedDirsModel = std::make_shared<slint::VectorModel<slint::SharedString>>();

    ui->set_scan_hits(hitsModel);
    ui->set_guard_events(eventsModel);
    ui->set_quarantine_items(quarantineModel);
    ui->set_allowlist_items(allowlistModel);
    ui->set_engines(enginesModel);
    ui->set_tamper_events(tamperEventsModel);
    ui->set_watched_dirs(watchedDirsModel);

    auto toastTimer = std::make_shared<slint::Timer>();
    auto showToast = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), toastTimer](const std::string &msg, const std::string &kind) {
        slint::invoke_from_event_loop([uiWeak, toastTimer, msg, kind]() {
            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                w->set_toast_kind(slint::SharedString(kind));
                w->set_toast_message(slint::SharedString(msg));
                toastTimer->start(slint::TimerMode::SingleShot, std::chrono::milliseconds(3200),
                        [uiWeak]() {
                            if (auto opt2 = uiWeak.lock()) {
                                (*opt2)->set_toast_message("");
                            }
                        });
            }
        });
    };

    auto updateSelectedCount = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), hitsModel]() {
        int count = 0;
        for (size_t i = 0; i < hitsModel->row_count(); ++i) {
            if (auto row = hitsModel->row_data(i); row && row->selected) ++count;
        }
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            w->set_scan_selected_count(count);
        }
    };

    auto refreshScanResults = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, hitsModel, updateSelectedCount]() {
        minijson::Value res;
        std::string err;
        if (!rpc->call("scan.getResults", minijson::Value::object(), res, err)) return;
        std::vector<ScanHitItem> rows;
        for (const auto &v : res.get("hits").asArray()) {
            ScanHitItem item;
            item.id = slint::SharedString(v.get("id").asString());
            item.selected = true;
            item.target_kind = slint::SharedString(v.get("target_kind").asString());
            item.display_name = slint::SharedString(v.get("display_name").asString());
            item.rule_id = slint::SharedString(v.get("rule_id").asString());
            item.category = slint::SharedString(v.get("category").asString());
            item.severity = slint::SharedString(v.get("severity").asString());
            item.file_path = slint::SharedString(v.get("file_path").asString());
            item.location = slint::SharedString(v.get("location").asString());
            item.signer_name = slint::SharedString(v.get("signer_name").asString());
            item.signature_valid = v.get("signature_valid").asBool(false);
            item.sha256 = slint::SharedString(v.get("sha256").asString());
            item.evidence = slint::SharedString(v.get("evidence").asString());
            rows.push_back(std::move(item));
        }
        const auto &prog = res.get("progress");
        slint::invoke_from_event_loop([uiWeak, hitsModel, rows = std::move(rows), prog, updateSelectedCount]() {
            hitsModel->set_vector(rows);
            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                w->set_scan_running(prog.get("running").asBool(false));
                w->set_scan_total_items(prog.get("total_items").asInt(0));
                w->set_scan_scanned_items(prog.get("scanned_items").asInt(0));
                w->set_scan_current_item(slint::SharedString(prog.get("current_item").asString()));
                w->set_scan_finished_at(slint::SharedString(prog.get("finished_at").asString()));
            }
            updateSelectedCount();
        });
    };

    auto refreshEvents = [rpc, eventsModel]() {
        minijson::Value res;
        std::string err;
        if (!rpc->call("guard.listEvents", minijson::Value::object(), res, err)) return;
        std::vector<GuardEventItem> rows;
        for (const auto &v : res.get("events").asArray()) {
            const auto &h = v.get("hit");
            GuardEventItem item;
            item.id = slint::SharedString(v.get("id").asString());
            item.timestamp = slint::SharedString(v.get("timestamp").asString());
            item.source = slint::SharedString(v.get("source").asString());
            item.action_taken = slint::SharedString(v.get("action_taken").asString());
            item.display_name = slint::SharedString(h.get("display_name").asString());
            item.rule_id = slint::SharedString(h.get("rule_id").asString());
            item.file_path = slint::SharedString(h.get("file_path").asString());
            item.evidence = slint::SharedString(h.get("evidence").asString());
            rows.push_back(std::move(item));
        }
        slint::invoke_from_event_loop([eventsModel, rows = std::move(rows)]() {
            eventsModel->set_vector(rows);
        });
    };

    auto refreshQuarantineAndAllowlist = [rpc, quarantineModel, allowlistModel]() {
        minijson::Value qRes, aRes;
        std::string err;
        if (rpc->call("quarantine.list", minijson::Value::object(), qRes, err)) {
            std::vector<QuarantineRowItem> rows;
            for (const auto &v : qRes.get("items").asArray()) {
                QuarantineRowItem item;
                item.id = slint::SharedString(v.get("id").asString());
                item.timestamp = slint::SharedString(v.get("timestamp").asString());
                item.display_name = slint::SharedString(v.get("display_name").asString());
                item.rule_id = slint::SharedString(v.get("rule_id").asString());
                item.reason = slint::SharedString(v.get("reason").asString());
                item.original_path = slint::SharedString(v.get("original_path").asString());
                item.target_kind = slint::SharedString(v.get("target_kind").asString());
                item.sha256 = slint::SharedString(v.get("sha256").asString());
                rows.push_back(std::move(item));
            }
            slint::invoke_from_event_loop([quarantineModel, rows = std::move(rows)]() {
                quarantineModel->set_vector(rows);
            });
        }
        if (rpc->call("allowlist.list", minijson::Value::object(), aRes, err)) {
            std::vector<AllowlistRowItem> rows;
            for (const auto &v : aRes.get("entries").asArray()) {
                AllowlistRowItem item;
                item.id = slint::SharedString(v.get("id").asString());
                item.entry_type = slint::SharedString(v.get("type").asString());
                item.value = slint::SharedString(v.get("value").asString());
                item.note = slint::SharedString(v.get("note").asString());
                item.created_at = slint::SharedString(v.get("created_at").asString());
                rows.push_back(std::move(item));
            }
            slint::invoke_from_event_loop([allowlistModel, rows = std::move(rows)]() {
                allowlistModel->set_vector(rows);
            });
        }
    };

    auto refreshEngines = [rpc, enginesModel]() {
        minijson::Value res;
        std::string err;
        if (!rpc->call("engines.list", minijson::Value::object(), res, err)) return;
        std::vector<EngineRowItem> rows;
        for (const auto &v : res.get("engines").asArray()) {
            EngineRowItem item;
            item.id = slint::SharedString(v.get("id").asString());
            item.name = slint::SharedString(v.get("name").asString());
            item.description = slint::SharedString(v.get("description").asString());
            item.enabled = v.get("enabled").asBool(false);
            item.future_slot = v.get("future_slot").asBool(false);
            rows.push_back(std::move(item));
        }
        slint::invoke_from_event_loop([enginesModel, rows = std::move(rows)]() {
            enginesModel->set_vector(rows);
        });
    };

    auto refreshTamperEvents = [rpc, tamperEventsModel]() {
        minijson::Value res;
        std::string err;
        if (!rpc->call("security.listTamperEvents", minijson::Value::object(), res, err)) return;
        std::vector<TamperEventItem> rows;
        for (const auto &v : res.get("events").asArray()) {
            TamperEventItem item;
            item.id = slint::SharedString(v.get("id").asString());
            item.timestamp = slint::SharedString(v.get("timestamp").asString());
            item.kind = slint::SharedString(v.get("kind").asString());
            item.target = slint::SharedString(v.get("target").asString());
            item.details = slint::SharedString(v.get("details").asString());
            rows.push_back(std::move(item));
        }
        slint::invoke_from_event_loop([tamperEventsModel, rows = std::move(rows)]() {
            tamperEventsModel->set_vector(rows);
        });
    };

    auto shownReconcileSummary = std::make_shared<std::string>();
    auto refreshStatus = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, tray, watchedDirsModel,
                                 shownReconcileSummary]() {
        if (!rpc->isConnected()) {
            if (!rpc->connect(kPipeName)) {
                SelfDefense::setProcessProtected(false);
                slint::invoke_from_event_loop([uiWeak, tray]() {
                    if (auto opt = uiWeak.lock()) (*opt)->set_connected(false);
                    tray->updateStatus(false, false, 0);
                });
                return;
            }
        }
        minijson::Value res;
        std::string err;
        if (!rpc->call("status.get", minijson::Value::object(), res, err)) {
            SelfDefense::setProcessProtected(false);
            slint::invoke_from_event_loop([uiWeak, tray]() {
                if (auto opt = uiWeak.lock()) (*opt)->set_connected(false);
                tray->updateStatus(false, false, 0);
            });
            return;
        }

        std::vector<slint::SharedString> dirs;
        for (const auto &d : res.get("watched_dirs").asArray()) {
            dirs.push_back(slint::SharedString(d.asString()));
        }

        slint::invoke_from_event_loop([uiWeak, tray, res, dirs = std::move(dirs), watchedDirsModel,
                                              shownReconcileSummary]() {
            watchedDirsModel->set_vector(dirs);
            const bool prot = res.get("protection_enabled").asBool(true);
            const int pending = res.get("pending_alerts_count").asInt(0);
            tray->updateStatus(true, prot, pending);

            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                const bool selfDef = res.get("self_defense_enabled").asBool(true);
                SelfDefense::setProcessProtected(selfDef);
                w->set_connected(true);
                w->set_app_version(slint::SharedString(res.get("version").asString("1.1.8")));
                const int ring0Count = res.get("ring0_resistance_count").asInt(0);
                const std::string recSummary = res.get("last_reboot_reconcile_summary").asString();
                if (!recSummary.empty() && *shownReconcileSummary != recSummary) {
                    *shownReconcileSummary = recSummary;
                    w->set_reboot_reconcile_banner(slint::SharedString(recSummary));
                    if (ring0Count > 0) {
                        w->set_ring0_resistance_alert(true);
                    }
                    tray->showBalloon(L"ZeroPUP Reboot Cleanup Report", utf8ToWide(recSummary));
                }
                w->set_service_installed(res.get("service_installed").asBool(false));
                w->set_service_running(res.get("service_running").asBool(false));
                w->set_protection_enabled(prot);
                w->set_fs_monitor_enabled(res.get("fs_monitor_enabled").asBool(true));
                w->set_proc_monitor_enabled(res.get("proc_monitor_enabled").asBool(true));
                w->set_reg_monitor_enabled(res.get("reg_monitor_enabled").asBool(true));
                w->set_self_defense_enabled(selfDef);
                w->set_process_dacl_hardened(res.get("process_dacl_hardened").asBool(false));
                w->set_scm_recovery_active(res.get("scm_recovery_active").asBool(false));
                w->set_install_dir_protected(res.get("install_dir_protected").asBool(false));
                w->set_data_dir_protected(res.get("data_dir_protected").asBool(false));
                w->set_integrity_sealed_count(res.get("integrity_sealed_count").asInt(0));
                w->set_tamper_heals_count(res.get("tamper_heals_count").asInt(0));
                w->set_hvci_enabled(res.get("hvci_enabled").asBool(false));
                w->set_secure_boot_enabled(res.get("secure_boot_enabled").asBool(false));
                w->set_ucpd_enabled(res.get("ucpd_enabled").asBool(false));
                w->set_credential_guard_enabled(res.get("credential_guard_enabled").asBool(false));
                w->set_lsa_run_as_ppl_enabled(res.get("lsa_run_as_ppl_enabled").asBool(false));
                w->set_pin_configured(res.get("pin_configured").asBool(false));
                w->set_rescue_armed(res.get("rescue_armed").asBool(false));
                w->set_rescue_pending_count(res.get("pending_reboot_ledger_count").asInt(0));
                w->set_rescue_last_summary(slint::SharedString(res.get("last_rescue_summary").asString()));
                w->set_paused_minutes_left(res.get("paused_minutes_left").asInt(0));
                w->set_pup_rules_count(res.get("pup_rules_count").asInt(0));
                w->set_trusted_signers_count(res.get("trusted_signers_count").asInt(0));
                w->set_quarantine_count(res.get("quarantine_count").asInt(0));
                w->set_allowlist_count(res.get("allowlist_count").asInt(0));
                w->set_data_dir(slint::SharedString(res.get("data_dir").asString()));
                w->set_rules_dir(slint::SharedString(res.get("rules_dir").asString()));
                w->set_rules_updated_at(slint::SharedString(res.get("rules_updated_at").asString()));
            }
        });
    };

    // Real-time push notifications from ZeroPUPGuard
    rpc->setNotificationCallback([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), tray,
                                         refreshScanResults, refreshEvents, refreshTamperEvents,
                                         refreshStatus, showToast](
                                         const std::string &eventName, const minijson::Value &params) {
        if (eventName == "event.uiExitForMaintenance") {
            SelfDefense::setProcessProtected(false);
            slint::invoke_from_event_loop([]() { slint::quit_event_loop(); });
        } else if (eventName == "event.tamperAlert") {
            const std::string details = params.get("details").asString("Anti-tamper defense triggered");
            tray->showBalloon(L"ZeroPUP Self-Defense Alert", utf8ToWide(details));
            showToast(details, "warning");
            std::thread([refreshTamperEvents, refreshStatus]() {
                refreshTamperEvents();
                refreshStatus();
            }).detach();
        } else if (eventName == "event.scanProgress") {
            const bool running = params.get("running").asBool(false);
            slint::invoke_from_event_loop([uiWeak, params]() {
                if (auto opt = uiWeak.lock()) { auto &w = *opt;
                    w->set_scan_running(params.get("running").asBool(false));
                    w->set_scan_total_items(params.get("total_items").asInt(0));
                    w->set_scan_scanned_items(params.get("scanned_items").asInt(0));
                    w->set_scan_current_item(slint::SharedString(params.get("current_item").asString()));
                    w->set_scan_finished_at(slint::SharedString(params.get("finished_at").asString()));
                }
            });
            if (!running) {
                std::thread([refreshScanResults]() { refreshScanResults(); }).detach();
            }
        } else if (eventName == "event.guardAlert") {
            const auto &hit = params.get("hit");
            tray->showBalloon(L"ZeroPUP PUP Alert",
                    utf8ToWide(hit.get("display_name").asString() + " — " + hit.get("evidence").asString()));
            slint::invoke_from_event_loop([uiWeak, params, hit]() {
                if (auto opt = uiWeak.lock()) { auto &w = *opt;
                    w->show();
                    w->set_alert_id(slint::SharedString(params.get("id").asString()));
                    w->set_alert_source(slint::SharedString(params.get("source").asString()));
                    w->set_alert_display_name(slint::SharedString(hit.get("display_name").asString()));
                    w->set_alert_file_path(slint::SharedString(hit.get("file_path").asString()));
                    w->set_alert_rule_id(slint::SharedString(hit.get("rule_id").asString()));
                    w->set_alert_signer_name(slint::SharedString(hit.get("signer_name").asString()));
                    w->set_alert_evidence(slint::SharedString(hit.get("evidence").asString()));
                    w->set_alert_sha256(slint::SharedString(hit.get("sha256").asString()));
                    const std::string tk = hit.get("target_kind").asString();
                    const std::string rid = hit.get("rule_id").asString();
                    w->set_alert_is_user_choice(tk == "user_choice_hijack" || rid.starts_with("HIJACK.UserChoice."));
                    w->set_show_alert_dialog(true);
                    TrayHost::setFramelessLayoutMetrics(w->get_sidebar_collapsed() ? 64 : 228, true);
                }
            });
            std::thread([refreshEvents]() { refreshEvents(); }).detach();
        }
    });

    // Window & Frameless Callbacks
    ui->on_window_minimize([]() { TrayHost::minimizeTopLevelWindow(); });
    ui->on_window_toggle_maximize([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            bool maxNow = TrayHost::toggleMaximizeTopLevelWindow(w->get_is_maximized());
            w->set_is_maximized(maxNow);
        }
    });
    ui->on_window_close_to_tray([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            w->hide();
        }
    });
    ui->on_sidebar_toggled([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)](bool collapsed) {
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            bool modal = w->get_show_alert_dialog() || w->get_show_confirm() || w->get_show_auth_dialog();
            TrayHost::setFramelessLayoutMetrics(collapsed ? 64 : 228, modal);
        }
    });
    ui->on_modal_state_changed([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)](bool modalOpen) {
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            TrayHost::setFramelessLayoutMetrics(w->get_sidebar_collapsed() ? 64 : 228, modalOpen);
        }
    });

    ui->on_page_selected([refreshStatus, refreshScanResults, refreshEvents,
                                 refreshQuarantineAndAllowlist, refreshEngines,
                                 refreshTamperEvents](int page) {
        std::thread([=]() {
            refreshStatus();
            if (page == 1) refreshScanResults();
            else if (page == 2) refreshEvents();
            else if (page == 3) refreshQuarantineAndAllowlist();
            else if (page == 4) {
                refreshEngines();
                refreshTamperEvents();
            }
        }).detach();
    });

    // Service start button (UAC): auto-registers & starts ZeroPUPGuardSvc and reports actual result
    ui->on_start_service([refreshStatus, refreshEngines, refreshEvents, refreshTamperEvents, showToast]() {
        showToast("Starting ZeroPUPGuardSvc Windows Service (UAC)...", "info");
        std::thread([refreshStatus, refreshEngines, refreshEvents, refreshTamperEvents, showToast]() {
            DWORD exitCode = 1;
            if (!runGuardBinaryElevatedAndWait(L"--start-service", exitCode)) {
                showToast("Administrator approval cancelled or ZeroPUPGuard.exe not found", "danger");
                return;
            }
            if (exitCode == 0) {
                Sleep(400);
                refreshStatus();
                refreshEngines();
                refreshEvents();
                refreshTamperEvents();
                showToast("ZeroPUPGuardSvc is now running", "success");
            } else {
                refreshStatus();
                showToast("ZeroPUPGuardSvc failed to start (exit " + std::to_string(exitCode)
                                + "). Check C:\\ProgramData\\ZeroPUP\\guard.log",
                        "danger");
            }
        }).detach();
    });

    // Zero-Trust Security Challenge / Tamper PIN dialog orchestration
    struct AuthDialogState {
        std::mutex mtx;
        std::string mode = "challenge";
        std::string scope;
        std::string challengeId;
        std::function<void(const std::string &ticket)> onAuthorized;
        std::function<void()> onCancelled;
    };
    auto authState = std::make_shared<AuthDialogState>();

    auto fetchDialogChallenge = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui),
                                        rpc, authState](const std::string &scope, const std::string &keepErr) {
        std::thread([uiWeak, rpc, authState, scope, keepErr]() {
            minijson::Value p = minijson::Value::object();
            p.set("action", scope);
            minijson::Value res;
            std::string err;
            const bool ok = rpc->call("security.requestChallenge", p, res, err, 5000);
            std::string svcDir, svcVer;
            if (!ok && err.find("Untrusted RPC client") != std::string::npos) {
                minijson::Value stRes;
                std::string stErr;
                if (rpc->call("status.get", minijson::Value::object(), stRes, stErr, 2000)) {
                    svcDir = stRes.get("service_exe_dir").asString();
                    svcVer = stRes.get("version").asString();
                }
            }
            slint::invoke_from_event_loop([uiWeak, authState, ok, res, err, keepErr, svcDir, svcVer]() {
                if (auto opt = uiWeak.lock()) {
                    auto &w = *opt;
                    w->set_auth_busy(false);
                    if (ok) {
                        {
                            std::lock_guard<std::mutex> lock(authState->mtx);
                            authState->challengeId = res.get("challenge_id").asString();
                        }
                        w->set_auth_challenge_image(makeChallengeImageFromBase64(
                                res.get("rgba_base64").asString(),
                                res.get("width").asInt(192),
                                res.get("height").asInt(56)));
                        w->set_auth_pin_required(res.get("pin_required").asBool(false));
                        w->set_auth_code_input("");
                        w->set_auth_error(slint::SharedString(keepErr));
                    } else {
                        std::string friendlyErr = err;
                        const bool zh = w->global<I18n>().get_zh();
                        if (err.find("Unknown RPC method") != std::string::npos) {
                            friendlyErr = zh
                                    ? "当前后台运行的是旧版 ZeroPUPGuardSvc（不支持动态验证码），请先停止旧版服务或重新运行最新版安装包更新服务。"
                                    : "Running ZeroPUPGuardSvc is an older version (pre-v1.1.5) without challenge auth. Please stop the old service or re-run the latest installer.";
                        } else if (err.find("Untrusted RPC client") != std::string::npos) {
                            friendlyErr = zh
                                    ? ("当前运行的后台服务" + (svcVer.empty() ? "" : (" (v" + svcVer + ")"))
                                       + (svcDir.empty() ? "" : (" 位于 " + svcDir))
                                       + "，与当前打开的界面路径或版本不匹配。请关闭本窗口并从服务所在目录启动配对的 ZeroPUPUI.exe 完成验证。")
                                    : ("Running ZeroPUPGuardSvc" + (svcVer.empty() ? "" : (" (v" + svcVer + ")"))
                                       + (svcDir.empty() ? "" : (" in " + svcDir))
                                       + " does not match this UI binary path/hash. Launch the matching ZeroPUPUI.exe from the service directory.");
                        }
                        w->set_auth_error(slint::SharedString(friendlyErr));
                    }
                }
            });
        }).detach();
    };

    auto openAuthDialog = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui),
                                  authState, fetchDialogChallenge](
                                  const std::string &mode,
                                  const std::string &scope,
                                  const std::string &titleZh, const std::string &titleEn,
                                  const std::string &descZh, const std::string &descEn,
                                  std::function<void(const std::string &ticket)> onAuthorized,
                                  std::function<void()> onCancelled) {
        {
            std::lock_guard<std::mutex> lock(authState->mtx);
            authState->mode = mode;
            authState->scope = scope;
            authState->challengeId.clear();
            authState->onAuthorized = std::move(onAuthorized);
            authState->onCancelled = std::move(onCancelled);
        }
        slint::invoke_from_event_loop([uiWeak, mode, scope, titleZh, titleEn, descZh, descEn,
                                              fetchDialogChallenge]() {
            if (auto opt = uiWeak.lock()) {
                auto &w = *opt;
                const bool zh = w->global<I18n>().get_zh();
                w->set_auth_mode(slint::SharedString(mode));
                w->set_auth_title(slint::SharedString(zh ? titleZh : titleEn));
                w->set_auth_description(slint::SharedString(zh ? descZh : descEn));
                w->set_auth_error("");
                w->set_auth_code_input("");
                w->set_auth_pin_input("");
                w->set_auth_new_pin_input("");
                w->set_auth_confirm_pin_input("");
                w->set_auth_busy(true);
                w->set_show_auth_dialog(true);
                TrayHost::setFramelessLayoutMetrics(w->get_sidebar_collapsed() ? 64 : 228, true);
                fetchDialogChallenge(scope, "");
            }
        });
    };

    auto runMaybeChallenged = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui),
                                      openAuthDialog](
                                      const std::string &scope,
                                      const std::string &titleZh, const std::string &titleEn,
                                      const std::string &descZh, const std::string &descEn,
                                      std::function<void(const std::string &ticket)> onExec,
                                      std::function<void()> onCancel = {}) {
        bool needAuth = false;
        if (auto opt = uiWeak.lock()) {
            needAuth = (*opt)->get_self_defense_enabled() && (*opt)->get_scm_recovery_active();
        }
        if (!needAuth) {
            onExec("");
            return;
        }
        openAuthDialog("challenge", scope, titleZh, titleEn, descZh, descEn,
                std::move(onExec), std::move(onCancel));
    };

    ui->on_auth_refresh_challenge([authState, fetchDialogChallenge]() {
        std::string scope;
        {
            std::lock_guard<std::mutex> lock(authState->mtx);
            scope = authState->scope;
        }
        fetchDialogChallenge(scope, "");
    });

    ui->on_auth_cancel([authState]() {
        std::function<void()> cancelCb;
        {
            std::lock_guard<std::mutex> lock(authState->mtx);
            cancelCb = std::move(authState->onCancelled);
            authState->onAuthorized = nullptr;
            authState->onCancelled = nullptr;
        }
        if (cancelCb) {
            cancelCb();
        }
    });

    ui->on_auth_submit_challenge([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui),
                                         rpc, authState, fetchDialogChallenge,
                                         refreshTamperEvents](
                                         slint::SharedString code, slint::SharedString pin) {
        std::string sCode(code), sPin(pin), chId, scope;
        {
            std::lock_guard<std::mutex> lock(authState->mtx);
            chId = authState->challengeId;
            scope = authState->scope;
        }
        if (auto opt = uiWeak.lock()) {
            (*opt)->set_auth_busy(true);
            (*opt)->set_auth_error("");
        }
        std::thread([uiWeak, rpc, authState, fetchDialogChallenge, refreshTamperEvents,
                            chId, scope, sCode, sPin]() {
            minijson::Value vp = minijson::Value::object();
            vp.set("challenge_id", chId);
            vp.set("code", sCode);
            vp.set("pin", sPin);
            vp.set("action", scope);
            minijson::Value vres;
            std::string verr;
            if (!rpc->call("security.verifyChallenge", vp, vres, verr, 6000)) {
                fetchDialogChallenge(scope, verr);
                refreshTamperEvents();
                return;
            }
            const std::string ticket = vres.get("ticket").asString();
            std::function<void(const std::string &)> cb;
            {
                std::lock_guard<std::mutex> lock(authState->mtx);
                cb = std::move(authState->onAuthorized);
                authState->onAuthorized = nullptr;
                authState->onCancelled = nullptr;
            }
            slint::invoke_from_event_loop([uiWeak]() {
                if (auto opt = uiWeak.lock()) {
                    auto &w = *opt;
                    w->set_auth_busy(false);
                    w->set_show_auth_dialog(false);
                    TrayHost::setFramelessLayoutMetrics(w->get_sidebar_collapsed() ? 64 : 228, false);
                }
            });
            if (cb) {
                cb(ticket);
            }
        }).detach();
    });

    ui->on_open_pin_manager([openAuthDialog]() {
        openAuthDialog("manage-pin", "manage_pin",
                "维护密码管理（Tamper PIN）", "Manage Maintenance PIN",
                "设置或修改 PBKDF2-HMAC-SHA256 维护密码，高危操作需同时输入图形验证码与密码；忘记时可在安全模式重置。",
                "Configure or update PBKDF2-HMAC-SHA256 Tamper PIN. Boot into Windows Safe Mode to reset if forgotten.",
                nullptr, nullptr);
    });

    auto handlePinMutation = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui),
                                     rpc, authState, fetchDialogChallenge,
                                     refreshStatus, refreshTamperEvents, showToast](
                                     const std::string &code, const std::string &curPin,
                                     const std::string &newPin) {
        std::string chId;
        {
            std::lock_guard<std::mutex> lock(authState->mtx);
            chId = authState->challengeId;
        }
        if (auto opt = uiWeak.lock()) {
            (*opt)->set_auth_busy(true);
            (*opt)->set_auth_error("");
        }
        std::thread([uiWeak, rpc, fetchDialogChallenge, refreshStatus, refreshTamperEvents,
                            showToast, chId, code, curPin, newPin]() {
            minijson::Value p = minijson::Value::object();
            p.set("challenge_id", chId);
            p.set("code", code);
            p.set("current_pin", curPin);
            p.set("new_pin", newPin);
            minijson::Value res;
            std::string err;
            if (!rpc->call("security.setPin", p, res, err, 6000)) {
                fetchDialogChallenge("manage_pin", err);
                refreshTamperEvents();
                return;
            }
            slint::invoke_from_event_loop([uiWeak]() {
                if (auto opt = uiWeak.lock()) {
                    auto &w = *opt;
                    w->set_auth_busy(false);
                    w->set_show_auth_dialog(false);
                    TrayHost::setFramelessLayoutMetrics(w->get_sidebar_collapsed() ? 64 : 228, false);
                }
            });
            showToast(newPin.empty()
                            ? "Maintenance PIN cleared"
                            : "Maintenance PIN saved (PBKDF2-HMAC-SHA256)",
                    "success");
            refreshStatus();
        }).detach();
    };
    ui->on_auth_save_pin([handlePinMutation](slint::SharedString c, slint::SharedString cur, slint::SharedString nw) {
        handlePinMutation(std::string(c), std::string(cur), std::string(nw));
    });
    ui->on_auth_clear_pin([handlePinMutation](slint::SharedString c, slint::SharedString cur) {
        handlePinMutation(std::string(c), std::string(cur), "");
    });

    // Service stop button: verified via zero-trust visual challenge (+ optional PIN) directly on GuardSvc
    ui->on_stop_service([rpc, runMaybeChallenged, refreshStatus, showToast]() {
        runMaybeChallenged("stop_service",
                "停止 ZeroPUPGuardSvc 后台服务", "Stop ZeroPUPGuardSvc Service",
                "停止后台服务将暂停所有实时驱动与流氓拦截。请完成人机验证以确认是本人操作。",
                "Stopping the background service pauses all real-time protection. Verify below to continue.",
                [rpc, refreshStatus, showToast](const std::string &ticket) {
                    std::thread([rpc, refreshStatus, showToast, ticket]() {
                        minijson::Value p = minijson::Value::object();
                        if (!ticket.empty()) p.set("auth_ticket", ticket);
                        minijson::Value res;
                        std::string err;
                        if (rpc->call("security.stopService", p, res, err, 6000)) {
                            SelfDefense::setProcessProtected(false);
                            Sleep(600);
                            refreshStatus();
                            showToast("ZeroPUPGuardSvc stopped (Self-Defense unlocked)", "warning");
                        } else {
                            refreshStatus();
                            showToast("Failed to stop ZeroPUPGuardSvc: " + err, "danger");
                        }
                    }).detach();
                });
    });

    ui->on_open_core_isolation([showToast]() {
        ShellExecuteW(nullptr, L"open", L"windowsdefender://coreisolation/", nullptr, nullptr, SW_SHOWNORMAL);
        showToast("Opening Windows Security -> Core Isolation (Memory Integrity)", "info");
    });
    ui->on_open_default_apps([showToast]() {
        ShellExecuteW(nullptr, L"open", L"ms-settings:defaultapps", nullptr, nullptr, SW_SHOWNORMAL);
        showToast("Opening Windows Settings -> Default Apps", "info");
    });
    ui->on_open_popup_blocker([showToast]() {
        const std::wstring exe = (std::filesystem::path(getExecutableDir()) / L"ZeroPUPPopupBlocker.exe").wstring();
        std::error_code ec;
        if (!std::filesystem::exists(exe, ec)) {
            showToast("ZeroPUPPopupBlocker.exe not found in install directory", "warning");
            return;
        }
        ShellExecuteW(nullptr, L"open", exe.c_str(), nullptr, getExecutableDir().c_str(), SW_SHOWNORMAL);
        showToast("Launched ZeroPUP Popup Blocker", "success");
    });

    auto refreshRescuePreflight = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, showToast](bool notifyUser) {
        std::thread([uiWeak, rpc, showToast, notifyUser]() {
            minijson::Value res;
            std::string err;
            if (!rpc->call("rescue.preflight", minijson::Value::object(), res, err, 10000)) {
                if (notifyUser) showToast("Safe Mode preflight failed: " + err, "danger");
                return;
            }
            slint::invoke_from_event_loop([uiWeak, res, showToast, notifyUser]() {
                if (auto opt = uiWeak.lock()) {
                    auto &w = *opt;
                    w->set_rescue_armed(res.get("rescue_armed").asBool(false));
                    w->set_rescue_pending_count(res.get("pending_targets_count").asInt(0));
                    w->set_rescue_bitlocker_on(res.get("bitlocker_protected").asBool(false));
                    w->set_rescue_bitlocker_detail(slint::SharedString(res.get("bitlocker_detail").asString()));
                    w->set_rescue_last_summary(slint::SharedString(res.get("last_rescue_summary").asString()));
                }
                if (notifyUser) {
                    const bool bl = res.get("bitlocker_protected").asBool(false);
                    const int cnt = res.get("pending_targets_count").asInt(0);
                    showToast(bl ? ("BitLocker ON! Stubborn targets=" + std::to_string(cnt))
                                 : ("Preflight OK (BitLocker OFF). Stubborn targets=" + std::to_string(cnt)),
                              bl ? "warning" : "success");
                }
            });
        }).detach();
    };

    ui->on_run_rescue_preflight([refreshRescuePreflight]() {
        refreshRescuePreflight(true);
    });
    ui->on_arm_safe_mode_rescue([openAuthDialog, rpc, refreshRescuePreflight, showToast](bool ackBitLocker) {
        openAuthDialog(
                "challenge",
                "safe_mode_rescue",
                "Tier 3 安全模式一键清除安全验证",
                "Tier 3 Safe Mode Rescue Authorization",
                "即将武装一次性最小安全模式引导并重启电脑。进入安全模式后第一步会自动清除 safeboot 标志，绝不锁死系统。请输入下方 6 位图形验证码以确认：",
                "Arm one-shot Safe Mode Minimal rescue and reboot. Step 0 clears safeboot before touching any file so you cannot get stuck in a boot loop.",
                [rpc, refreshRescuePreflight, showToast, ackBitLocker](const std::string &ticket) {
                    std::thread([rpc, refreshRescuePreflight, showToast, ackBitLocker, ticket]() {
                        minijson::Value p = minijson::Value::object();
                        p.set("auth_ticket", ticket);
                        p.set("acknowledge_bitlocker", ackBitLocker);
                        p.set("write_desktop_report", true);
                        p.set("trigger_reboot", true);
                        minijson::Value res;
                        std::string err;
                        if (rpc->call("rescue.armSafeMode", p, res, err, 12000)) {
                            showToast("Tier 3 Safe Mode rescue armed — rebooting cleanly...", "success");
                            refreshRescuePreflight(false);
                        } else {
                            showToast("Arm Safe Mode rescue failed: " + err, "danger");
                        }
                    }).detach();
                },
                nullptr);
    });
    ui->on_cancel_safe_mode_rescue([rpc, refreshRescuePreflight, showToast]() {
        std::thread([rpc, refreshRescuePreflight, showToast]() {
            minijson::Value res;
            std::string err;
            if (rpc->call("rescue.cancelArmed", minijson::Value::object(), res, err, 8000)) {
                showToast("Cancelled Safe Mode rescue and cleared safeboot flag", "info");
                refreshRescuePreflight(false);
            } else {
                showToast("Cancel failed: " + err, "danger");
            }
        }).detach();
    });

    // Scanner actions
    ui->on_start_quick_scan([rpc, showToast]() {
        std::thread([rpc, showToast]() {
            minijson::Value p = minijson::Value::object();
            p.set("mode", "quick_pup");
            minijson::Value res;
            std::string err;
            if (!rpc->call("scan.start", p, res, err)) {
                showToast("Failed to start scan: " + err, "danger");
            }
        }).detach();
    });
    ui->on_start_custom_scan([rpc, showToast](slint::SharedString path) {
        std::string s(path);
        std::thread([rpc, showToast, s]() {
            minijson::Value p = minijson::Value::object();
            p.set("mode", "custom_path");
            minijson::Value arr = minijson::Value::array();
            arr.push(s);
            p.set("paths", std::move(arr));
            minijson::Value res;
            std::string err;
            if (!rpc->call("scan.start", p, res, err)) {
                showToast("Custom scan error: " + err, "danger");
            }
        }).detach();
    });
    ui->on_browse_scan_folder([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        std::wstring chosen = browseForFolder(nullptr);
        if (!chosen.empty()) {
            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                w->set_custom_scan_path(slint::SharedString(wideToUtf8(chosen)));
            }
        }
    });
    ui->on_cancel_scan([rpc]() {
        std::thread([rpc]() {
            minijson::Value res;
            std::string err;
            rpc->call("scan.cancel", minijson::Value::object(), res, err);
        }).detach();
    });
    ui->on_toggle_hit_selected([hitsModel, updateSelectedCount](int idx, bool val) {
        if (idx >= 0 && static_cast<size_t>(idx) < hitsModel->row_count()) {
            if (auto row = hitsModel->row_data(static_cast<size_t>(idx))) {
                row->selected = val;
                hitsModel->set_row_data(static_cast<size_t>(idx), *row);
                updateSelectedCount();
            }
        }
    });
    ui->on_select_all_hits([hitsModel, updateSelectedCount](bool val) {
        for (size_t i = 0; i < hitsModel->row_count(); ++i) {
            if (auto row = hitsModel->row_data(i)) {
                row->selected = val;
                hitsModel->set_row_data(i, *row);
            }
        }
        updateSelectedCount();
    });
    ui->on_remediate_selected([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, hitsModel,
                                      refreshScanResults, refreshQuarantineAndAllowlist,
                                      refreshStatus, showToast]() {
        std::vector<std::string> ids;
        for (size_t i = 0; i < hitsModel->row_count(); ++i) {
            if (auto row = hitsModel->row_data(i); row && row->selected) {
                ids.push_back(std::string(row->id));
            }
        }
        if (ids.empty()) return;
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            minijson::Value arr = minijson::Value::array();
            for (const auto &id : ids) arr.push(id);
            p.set("hit_ids", std::move(arr));
            minijson::Value res;
            std::string err;
            if (rpc->call("remediate.apply", p, res, err, 20000)) {
                int ok = res.get("succeeded").asInt(0);
                bool rebootReq = res.get("reboot_required").asBool(false);
                bool ring0Resist = res.get("ring0_resistance_detected").asBool(false);
                if (ring0Resist) {
                    slint::invoke_from_event_loop([uiWeak]() {
                        if (auto opt = uiWeak.lock()) (*opt)->set_ring0_resistance_alert(true);
                    });
                    showToast("Ring-0 driver resisted Tier 2 cleanup — Safe Mode Rescue (Tier 3) recommended", "danger");
                } else if (rebootReq) {
                    slint::invoke_from_event_loop([uiWeak]() {
                        if (auto opt = uiWeak.lock()) (*opt)->set_reboot_pending_alert(true);
                    });
                    showToast("Cleaned " + std::to_string(ok) + " item(s) — reboot required for locked driver removal", "warning");
                } else {
                    showToast("Cleaned & quarantined " + std::to_string(ok) + " item(s)", "success");
                }
            } else {
                showToast("Remediation error: " + err, "danger");
            }
            refreshScanResults();
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
    });
    ui->on_allowlist_hit([rpc, runMaybeChallenged, refreshScanResults, refreshQuarantineAndAllowlist,
                                 refreshStatus, showToast](slint::SharedString hitId, slint::SharedString path,
                                 slint::SharedString sha) {
        std::string hid(hitId), spath(path), ssha(sha);
        runMaybeChallenged("allowlist_add",
                "添加信任白名单验证", "Verify Allowlist Addition",
                "将文件或哈希加入白名单后 ZeroPUP 将放行该目标。请完成人机验证防止恶意软件伪造放行。",
                "Allowlisted items are bypassed by ZeroPUP detectors. Verify below to authorize.",
                [rpc, refreshScanResults, refreshQuarantineAndAllowlist, refreshStatus, showToast,
                        hid, spath, ssha](const std::string &ticket) {
                    std::thread([=]() {
                        minijson::Value p = minijson::Value::object();
                        p.set("type", !ssha.empty() ? "sha256" : "path");
                        p.set("value", !ssha.empty() ? ssha : spath);
                        p.set("note", "Trusted from scanner: " + spath);
                        p.set("hit_id", hid);
                        if (!ticket.empty()) p.set("auth_ticket", ticket);
                        minijson::Value res;
                        std::string err;
                        if (rpc->call("allowlist.add", p, res, err)) {
                            showToast("Added to allowlist", "success");
                        } else {
                            showToast("Allowlist failed: " + err, "danger");
                        }
                        refreshScanResults();
                        refreshQuarantineAndAllowlist();
                        refreshStatus();
                    }).detach();
                });
    });

    // Guard config toggles (weakening protection / monitors / pause requires zero-trust challenge)
    auto pushGuardConfig = [rpc, runMaybeChallenged, refreshStatus, showToast](
                                   const std::string &key, minijson::Value val,
                                   bool isWeakening, const std::string &successToast = {}) {
        auto exec = [rpc, refreshStatus, showToast, key, val, successToast](const std::string &ticket) {
            std::thread([rpc, refreshStatus, showToast, key, val, successToast, ticket]() {
                minijson::Value p = minijson::Value::object();
                p.set(key, val);
                if (!ticket.empty()) p.set("auth_ticket", ticket);
                minijson::Value res;
                std::string err;
                if (rpc->call("guard.setConfig", p, res, err)) {
                    if (!successToast.empty()) showToast(successToast, "warning");
                } else {
                    showToast("Guard config rejected: " + err, "danger");
                }
                refreshStatus();
            }).detach();
        };
        if (isWeakening) {
            runMaybeChallenged("weaken_guard",
                    "关闭或暂停实时防护验证", "Verify Protection Reduction",
                    "此操作将降低或暂停 ZeroPUP 实时防护，请完成人机验证以确认是本人操作。",
                    "This action disables or pauses real-time protection. Verify below to continue.",
                    std::move(exec),
                    [refreshStatus]() { std::thread(refreshStatus).detach(); });
        } else {
            exec("");
        }
    };
    ui->on_toggle_protection([pushGuardConfig](bool v) { pushGuardConfig("protection_enabled", v, !v); });
    ui->on_toggle_fs_monitor([pushGuardConfig](bool v) { pushGuardConfig("fs_monitor_enabled", v, !v); });
    ui->on_toggle_proc_monitor([pushGuardConfig](bool v) { pushGuardConfig("proc_monitor_enabled", v, !v); });
    ui->on_toggle_reg_monitor([pushGuardConfig](bool v) { pushGuardConfig("reg_monitor_enabled", v, !v); });
    ui->on_pause_15m([pushGuardConfig]() {
        pushGuardConfig("pause_minutes", 15, true, "Protection paused for 15 minutes");
    });
    ui->on_add_watched_dir([rpc, watchedDirsModel, refreshStatus](slint::SharedString dir) {
        std::vector<std::string> dirs;
        for (size_t i = 0; i < watchedDirsModel->row_count(); ++i) {
            if (auto r = watchedDirsModel->row_data(i)) dirs.push_back(std::string(*r));
        }
        dirs.push_back(std::string(dir));
        std::thread([rpc, refreshStatus, dirs = std::move(dirs)]() {
            minijson::Value p = minijson::Value::object();
            minijson::Value arr = minijson::Value::array();
            for (const auto &d : dirs) arr.push(d);
            p.set("watched_dirs", std::move(arr));
            minijson::Value res;
            std::string err;
            rpc->call("guard.setConfig", p, res, err);
            refreshStatus();
        }).detach();
    });
    ui->on_remove_watched_dir([rpc, watchedDirsModel, refreshStatus](int idx) {
        std::vector<std::string> dirs;
        for (size_t i = 0; i < watchedDirsModel->row_count(); ++i) {
            if (static_cast<int>(i) == idx) continue;
            if (auto r = watchedDirsModel->row_data(i)) dirs.push_back(std::string(*r));
        }
        std::thread([rpc, refreshStatus, dirs = std::move(dirs)]() {
            minijson::Value p = minijson::Value::object();
            minijson::Value arr = minijson::Value::array();
            for (const auto &d : dirs) arr.push(d);
            p.set("watched_dirs", std::move(arr));
            minijson::Value res;
            std::string err;
            rpc->call("guard.setConfig", p, res, err);
            refreshStatus();
        }).detach();
    });
    ui->on_refresh_events([refreshEvents]() { std::thread(refreshEvents).detach(); });

    // Quarantine & Allowlist actions
    ui->on_refresh_quarantine([refreshQuarantineAndAllowlist, refreshStatus]() {
        std::thread([=]() { refreshQuarantineAndAllowlist(); refreshStatus(); }).detach();
    });
    ui->on_restore_quarantine([rpc, runMaybeChallenged, refreshQuarantineAndAllowlist, refreshStatus,
                                      showToast](slint::SharedString id, bool alsoAllow) {
        std::string sid(id);
        auto exec = [rpc, refreshQuarantineAndAllowlist, refreshStatus, showToast,
                            sid, alsoAllow](const std::string &ticket) {
            std::thread([=]() {
                minijson::Value p = minijson::Value::object();
                p.set("id", sid);
                p.set("also_allowlist", alsoAllow);
                if (!ticket.empty()) p.set("auth_ticket", ticket);
                minijson::Value res;
                std::string err;
                if (rpc->call("quarantine.restore", p, res, err)) {
                    showToast("Item restored successfully", "success");
                } else {
                    showToast("Restore failed: " + err, "danger");
                }
                refreshQuarantineAndAllowlist();
                refreshStatus();
            }).detach();
        };
        if (alsoAllow) {
            runMaybeChallenged("allowlist_add",
                    "恢复并加入白名单验证", "Verify Restore & Allowlist",
                    "此操作将把隔离文件还原并加入永久白名单，请完成人机验证。",
                    "Restoring and allowlisting bypasses future scans for this item. Verify below to continue.",
                    std::move(exec));
        } else {
            exec("");
        }
    });
    ui->on_delete_quarantine([rpc, refreshQuarantineAndAllowlist, refreshStatus, showToast](
                                     slint::SharedString id) {
        std::string sid(id);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("id", sid);
            minijson::Value res;
            std::string err;
            if (rpc->call("quarantine.delete", p, res, err)) {
                showToast("Deleted permanently", "info");
            }
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
    });
    ui->on_add_allowlist([rpc, runMaybeChallenged, refreshQuarantineAndAllowlist, refreshStatus, showToast](
                                 slint::SharedString type, slint::SharedString val) {
        std::string st(type), sv(val);
        if (sv.empty()) return;
        runMaybeChallenged("allowlist_add",
                "手动添加白名单验证", "Verify Manual Allowlist Entry",
                "为防止恶意软件自行添加白名单绕过查杀，新增白名单规则必须通过人机验证。",
                "Adding a manual allowlist rule requires human verification to prevent self-whitelisting.",
                [rpc, refreshQuarantineAndAllowlist, refreshStatus, showToast, st, sv](const std::string &ticket) {
                    std::thread([=]() {
                        minijson::Value p = minijson::Value::object();
                        p.set("type", st);
                        p.set("value", sv);
                        p.set("note", "Manual user entry");
                        if (!ticket.empty()) p.set("auth_ticket", ticket);
                        minijson::Value res;
                        std::string err;
                        if (rpc->call("allowlist.add", p, res, err)) {
                            showToast("Allowlist entry added", "success");
                        } else {
                            showToast("Allowlist failed: " + err, "danger");
                        }
                        refreshQuarantineAndAllowlist();
                        refreshStatus();
                    }).detach();
                });
    });
    ui->on_remove_allowlist([rpc, refreshQuarantineAndAllowlist, refreshStatus](slint::SharedString id) {
        std::string sid(id);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("id", sid);
            minijson::Value res;
            std::string err;
            rpc->call("allowlist.remove", p, res, err);
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
    });

    // Settings & Rules actions
    ui->on_reload_rules([rpc, refreshStatus, showToast]() {
        std::thread([=]() {
            minijson::Value res;
            std::string err;
            if (rpc->call("rules.reload", minijson::Value::object(), res, err)) {
                showToast("External JSON rules reloaded", "success");
                refreshStatus();
            } else {
                showToast("Rule reload failed: " + err, "danger");
            }
        }).detach();
    });
    ui->on_open_rules_folder([]() {
        ShellExecuteW(nullptr, L"open", getRulesDir().c_str(), nullptr, nullptr, SW_SHOW);
    });
    ui->on_open_data_folder([]() {
        ShellExecuteW(nullptr, L"open", getDataDir().c_str(), nullptr, nullptr, SW_SHOW);
    });
    ui->on_toggle_engine([rpc, runMaybeChallenged, refreshEngines, showToast](slint::SharedString id, bool en) {
        std::string sid(id);
        auto exec = [rpc, refreshEngines, showToast, sid, en](const std::string &ticket) {
            std::thread([=]() {
                minijson::Value p = minijson::Value::object();
                p.set("id", sid);
                p.set("enabled", en);
                if (!ticket.empty()) p.set("auth_ticket", ticket);
                minijson::Value res;
                std::string err;
                if (!rpc->call("engines.setEnabled", p, res, err)) {
                    showToast("Engine toggle rejected: " + err, "danger");
                }
                refreshEngines();
            }).detach();
        };
        if (!en) {
            runMaybeChallenged("weaken_guard",
                    "禁用检测引擎验证", "Verify Disabling Detection Engine",
                    "关闭检测引擎可能放过流氓驱动或劫持行为，请完成人机验证。",
                    "Disabling a detection engine reduces protection. Verify below to continue.",
                    std::move(exec),
                    [refreshEngines]() { std::thread(refreshEngines).detach(); });
        } else {
            exec("");
        }
    });
    ui->on_toggle_self_defense([rpc, runMaybeChallenged, refreshStatus, refreshTamperEvents, showToast](bool en) {
        auto exec = [rpc, refreshStatus, refreshTamperEvents, showToast, en](const std::string &ticket) {
            std::thread([=]() {
                minijson::Value p = minijson::Value::object();
                p.set("enabled", en);
                if (!ticket.empty()) p.set("auth_ticket", ticket);
                minijson::Value res;
                std::string err;
                if (rpc->call("security.setSelfDefense", p, res, err)) {
                    SelfDefense::setProcessProtected(en);
                    showToast(en ? "Self-Defense enabled (LocalSystem DACL + ACL + Integrity)"
                                 : "Self-Defense unlocked (safe for maintenance)",
                            en ? "success" : "warning");
                } else {
                    showToast("Self-Defense toggle failed: " + err, "danger");
                }
                refreshStatus();
                refreshTamperEvents();
            }).detach();
        };
        if (!en) {
            runMaybeChallenged("disable_self_defense",
                    "关闭防篡改自保护验证", "Verify Disabling Self-Defense",
                    "关闭自保护后将解锁进程/服务 DACL 与目录 NTFS ACL，请完成人机验证以确认是本人操作。",
                    "Disabling Self-Defense unlocks process/service DACLs and folder ACLs. Verify below to continue.",
                    std::move(exec),
                    [refreshStatus]() { std::thread(refreshStatus).detach(); });
        } else {
            exec("");
        }
    });
    ui->on_refresh_tamper_events([refreshTamperEvents]() {
        std::thread(refreshTamperEvents).detach();
    });
    ui->on_theme_changed([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)](bool dark) {
        if (auto opt = uiWeak.lock()) { auto &w = *opt;
            TrayHost::styleTopLevelWindow(dark, w->get_is_maximized());
        }
    });
    ui->on_language_changed([tray](bool zh) { tray->setChinese(zh); });

    // Real-time alert decision ("allowlist" requires zero-trust human verification!)
    ui->on_resolve_alert([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, runMaybeChallenged,
                                 refreshEvents, refreshQuarantineAndAllowlist, refreshStatus,
                                 showToast](slint::SharedString id, slint::SharedString action) {
        std::string sid(id), sact(action);
        if (sact == "open_default_apps") {
            ShellExecuteW(nullptr, L"open", L"ms-settings:defaultapps", nullptr, nullptr, SW_SHOW);
            sact = "allow_once";
        }
        auto exec = [uiWeak, rpc, refreshEvents, refreshQuarantineAndAllowlist, refreshStatus,
                            showToast, sid, sact](const std::string &ticket) {
            std::thread([=]() {
                minijson::Value p = minijson::Value::object();
                p.set("alert_id", sid);
                p.set("action", sact);
                if (!ticket.empty()) p.set("auth_ticket", ticket);
                minijson::Value res;
                std::string err;
                if (rpc->call("guard.resolveAlert", p, res, err, 15000)) {
                    if (res.get("ring0_resistance_detected").asBool(false)) {
                        slint::invoke_from_event_loop([uiWeak]() {
                            if (auto opt = uiWeak.lock()) (*opt)->set_ring0_resistance_alert(true);
                        });
                    } else if (res.get("reboot_required").asBool(false)) {
                        slint::invoke_from_event_loop([uiWeak]() {
                            if (auto opt = uiWeak.lock()) (*opt)->set_reboot_pending_alert(true);
                        });
                    }
                    showToast(res.get("summary").asString("Alert resolved"),
                            res.get("ring0_resistance_detected").asBool(false) ? "danger" : "success");
                } else {
                    showToast("Alert action failed: " + err, "danger");
                }
                refreshEvents();
                refreshQuarantineAndAllowlist();
                refreshStatus();
            }).detach();
        };
        if (sact == "allowlist") {
            runMaybeChallenged("allowlist_add",
                    "放行并加入白名单验证", "Verify Alert Allowlisting",
                    "确认将此被拦截项永久加入白名单？请完成人机验证以防恶意软件伪造放行。",
                    "Permanently allowlisting a blocked alert requires human verification.",
                    std::move(exec));
        } else {
            exec("");
        }
    });
    ui->on_copy_text([showToast](slint::SharedString t) {
        copyTextToClipboard(std::string(t));
        showToast("Copied to clipboard", "info");
    });

    // Native Win32 system tray
    TrayHost::Callbacks trayCbs;
    trayCbs.onShowWindow = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        slint::invoke_from_event_loop([uiWeak]() {
            if (auto opt = uiWeak.lock()) {
                auto &w = *opt;
                w->show();
                TrayHost::styleTopLevelWindow(w->global<Theme>().get_dark_mode(), w->get_is_maximized());
                TrayHost::installFramelessSubclass([uiWeak](bool maximized) {
                    slint::invoke_from_event_loop([uiWeak, maximized]() {
                        if (auto o = uiWeak.lock()) (*o)->set_is_maximized(maximized);
                    });
                });
            }
        });
    };
    trayCbs.onQuickScan = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        slint::invoke_from_event_loop([uiWeak]() {
            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                w->show();
                w->set_active_page(1);
                w->invoke_start_quick_scan();
            }
        });
    };
    trayCbs.onToggleProtection = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)](bool en) {
        slint::invoke_from_event_loop([uiWeak, en]() {
            if (auto opt = uiWeak.lock()) (*opt)->invoke_toggle_protection(en);
        });
    };
    trayCbs.onPause15Min = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui)]() {
        slint::invoke_from_event_loop([uiWeak]() {
            if (auto opt = uiWeak.lock()) (*opt)->invoke_pause_15m();
        });
    };
    trayCbs.onQuit = []() {
        slint::invoke_from_event_loop([]() { slint::quit_event_loop(); });
    };
    tray->start(std::move(trayCbs));

    // Show window unless launched minimized to tray at Windows logon
    if (!startMinimized) {
        ui->show();
    }
    slint::Timer initTimer;
    initTimer.start(slint::TimerMode::SingleShot, std::chrono::milliseconds(80),
            [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), startMinimized]() {
                if (!startMinimized) {
                    TrayHost::styleTopLevelWindow(true, false);
                    TrayHost::installFramelessSubclass([uiWeak](bool maximized) {
                        slint::invoke_from_event_loop([uiWeak, maximized]() {
                            if (auto opt = uiWeak.lock()) (*opt)->set_is_maximized(maximized);
                        });
                    });
                }
            });

    // Connect to ZeroPUPGuardSvc named pipe and poll status every 3s
    std::thread([rpc, refreshStatus, refreshEngines, refreshEvents, refreshTamperEvents]() {
        rpc->connect(kPipeName);
        refreshStatus();
        refreshEngines();
        refreshEvents();
        refreshTamperEvents();
    }).detach();

    slint::Timer pollTimer;
    pollTimer.start(slint::TimerMode::Repeated, std::chrono::seconds(3), [refreshStatus]() {
        std::thread(refreshStatus).detach();
    });

    slint::run_event_loop();

    SelfDefense::setProcessProtected(false);
    tray->stop();
    rpc->disconnect();
    if (hMutex) CloseHandle(hMutex);
    CoUninitialize();
    return 0;
}
