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

#include <chrono>
#include <filesystem>
#include <memory>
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

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR lpCmdLine, int)
{
    applyProcessHardening();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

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

    auto refreshStatus = [uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, tray, watchedDirsModel]() {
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

        slint::invoke_from_event_loop([uiWeak, tray, res, dirs = std::move(dirs), watchedDirsModel]() {
            watchedDirsModel->set_vector(dirs);
            const bool prot = res.get("protection_enabled").asBool(true);
            const int pending = res.get("pending_alerts_count").asInt(0);
            tray->updateStatus(true, prot, pending);

            if (auto opt = uiWeak.lock()) { auto &w = *opt;
                const bool selfDef = res.get("self_defense_enabled").asBool(true);
                SelfDefense::setProcessProtected(selfDef);
                w->set_connected(true);
                w->set_app_version(slint::SharedString(res.get("version").asString("1.1.4")));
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
            bool modal = w->get_show_alert_dialog() || w->get_show_confirm();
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

    // Service stop button (UAC): safely unlocks Self-Defense and stops ZeroPUPGuardSvc without closing UI
    ui->on_stop_service([refreshStatus, showToast]() {
        showToast("Unlocking Self-Defense and stopping ZeroPUPGuardSvc (UAC)...", "info");
        std::thread([refreshStatus, showToast]() {
            DWORD exitCode = 1;
            if (!runGuardBinaryElevatedAndWait(L"--stop-service", exitCode)) {
                showToast("Administrator approval cancelled or ZeroPUPGuard.exe not found", "danger");
                return;
            }
            if (exitCode == 0) {
                SelfDefense::setProcessProtected(false);
                Sleep(300);
                refreshStatus();
                showToast("ZeroPUPGuardSvc stopped (Self-Defense unlocked)", "warning");
            } else {
                refreshStatus();
                showToast("Failed to stop ZeroPUPGuardSvc (exit " + std::to_string(exitCode) + ")", "danger");
            }
        }).detach();
    });

    ui->on_open_core_isolation([showToast]() {
        ShellExecuteW(nullptr, L"open", L"windowsdefender://coreisolation/", nullptr, nullptr, SW_SHOWNORMAL);
        showToast("Opening Windows Security -> Core Isolation (Memory Integrity)", "info");
    });
    ui->on_open_default_apps([showToast]() {
        ShellExecuteW(nullptr, L"open", L"ms-settings:defaultapps", nullptr, nullptr, SW_SHOWNORMAL);
        showToast("Opening Windows Settings -> Default Apps", "info");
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
                if (rebootReq) {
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
    ui->on_allowlist_hit([rpc, refreshScanResults, refreshQuarantineAndAllowlist, refreshStatus,
                                 showToast](slint::SharedString hitId, slint::SharedString path,
                                 slint::SharedString sha) {
        std::string hid(hitId), spath(path), ssha(sha);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("type", !ssha.empty() ? "sha256" : "path");
            p.set("value", !ssha.empty() ? ssha : spath);
            p.set("note", "Trusted from scanner: " + spath);
            p.set("hit_id", hid);
            minijson::Value res;
            std::string err;
            if (rpc->call("allowlist.add", p, res, err)) {
                showToast("Added to allowlist", "success");
            }
            refreshScanResults();
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
    });

    // Guard config toggles
    auto pushGuardConfig = [rpc, refreshStatus](const std::string &key, minijson::Value val) {
        std::thread([rpc, refreshStatus, key, val = std::move(val)]() {
            minijson::Value p = minijson::Value::object();
            p.set(key, val);
            minijson::Value res;
            std::string err;
            rpc->call("guard.setConfig", p, res, err);
            refreshStatus();
        }).detach();
    };
    ui->on_toggle_protection([pushGuardConfig](bool v) { pushGuardConfig("protection_enabled", v); });
    ui->on_toggle_fs_monitor([pushGuardConfig](bool v) { pushGuardConfig("fs_monitor_enabled", v); });
    ui->on_toggle_proc_monitor([pushGuardConfig](bool v) { pushGuardConfig("proc_monitor_enabled", v); });
    ui->on_toggle_reg_monitor([pushGuardConfig](bool v) { pushGuardConfig("reg_monitor_enabled", v); });
    ui->on_pause_15m([pushGuardConfig, showToast]() {
        pushGuardConfig("pause_minutes", 15);
        showToast("Protection paused for 15 minutes", "warning");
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
    ui->on_restore_quarantine([rpc, refreshQuarantineAndAllowlist, refreshStatus, showToast](
                                      slint::SharedString id, bool alsoAllow) {
        std::string sid(id);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("id", sid);
            p.set("also_allowlist", alsoAllow);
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
    ui->on_add_allowlist([rpc, refreshQuarantineAndAllowlist, refreshStatus, showToast](
                                 slint::SharedString type, slint::SharedString val) {
        std::string st(type), sv(val);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("type", st);
            p.set("value", sv);
            p.set("note", "Manual user entry");
            minijson::Value res;
            std::string err;
            if (rpc->call("allowlist.add", p, res, err)) {
                showToast("Allowlist entry added", "success");
            }
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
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
    ui->on_toggle_engine([rpc, refreshEngines](slint::SharedString id, bool en) {
        std::string sid(id);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("id", sid);
            p.set("enabled", en);
            minijson::Value res;
            std::string err;
            rpc->call("engines.setEnabled", p, res, err);
            refreshEngines();
        }).detach();
    });
    ui->on_toggle_self_defense([rpc, refreshStatus, refreshTamperEvents, showToast](bool en) {
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("enabled", en);
            minijson::Value res;
            std::string err;
            if (rpc->call("security.setSelfDefense", p, res, err)) {
                SelfDefense::setProcessProtected(en);
                showToast(en ? "Self-Defense enabled (LocalSystem DACL + ACL + Integrity)"
                             : "Self-Defense unlocked (safe for maintenance)",
                        en ? "success" : "warning");
            } else if (!en && err.find("Administrator") != std::string::npos) {
                DWORD exitCode = 1;
                if (runGuardBinaryElevatedAndWait(L"--disable-self-defense", exitCode) && exitCode == 0) {
                    SelfDefense::setProcessProtected(false);
                    showToast("Self-Defense unlocked (safe for maintenance)", "warning");
                } else {
                    showToast("Administrator approval cancelled or failed", "danger");
                }
            } else {
                showToast("Self-Defense toggle failed: " + err, "danger");
            }
            refreshStatus();
            refreshTamperEvents();
        }).detach();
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

    // Real-time alert decision
    ui->on_resolve_alert([uiWeak = slint::ComponentWeakHandle<AppWindow>(ui), rpc, refreshEvents,
                                 refreshQuarantineAndAllowlist, refreshStatus,
                                 showToast](slint::SharedString id, slint::SharedString action) {
        std::string sid(id), sact(action);
        std::thread([=]() {
            minijson::Value p = minijson::Value::object();
            p.set("alert_id", sid);
            p.set("action", sact);
            minijson::Value res;
            std::string err;
            if (rpc->call("guard.resolveAlert", p, res, err, 15000)) {
                if (res.get("reboot_required").asBool(false)) {
                    slint::invoke_from_event_loop([uiWeak]() {
                        if (auto opt = uiWeak.lock()) (*opt)->set_reboot_pending_alert(true);
                    });
                }
                showToast(res.get("summary").asString("Alert resolved"), "success");
            } else {
                showToast("Alert action failed: " + err, "danger");
            }
            refreshEvents();
            refreshQuarantineAndAllowlist();
            refreshStatus();
        }).detach();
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
