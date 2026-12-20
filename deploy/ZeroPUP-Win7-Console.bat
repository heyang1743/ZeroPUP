@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1
title ZeroPUP v1.1.8 - Windows 7 / WinPE 控制台 (Guard CLI)
color 0B

set "GUARD_DIR=%~dp0"
set "GUARD_EXE=%GUARD_DIR%ZeroPUPGuard.exe"

if not exist "%GUARD_EXE%" (
    echo.
    echo [错误] 未在当前目录找到 ZeroPUPGuard.exe：
    echo        %GUARD_EXE%
    echo 请将本脚本与 ZeroPUPGuard.exe 及 rules 文件夹放在同一目录后再运行。
    echo.
    pause
    exit /b 1
)

set "IS_ADMIN=0"
net session >nul 2>&1
if "%errorlevel%"=="0" set "IS_ADMIN=1"

:MENU
cls
echo ========================================================================
echo    ZeroPUP v1.1.8  ^|  Windows 7 SP1 x64 / WinPE 控制台工具
echo    纯用户态轻量流氓软件查杀与守护  (零内核驱动 / 零强行弹窗)
echo ========================================================================
if "%IS_ADMIN%"=="1" (
    echo  当前权限: [管理员权限 - 完整支持服务安装、清理与安全模式强清]
) else (
    echo  当前权限: [标准用户 - 建议右键“以管理员身份运行”以执行服务/系统清理]
)
echo  后端路径: %GUARD_EXE%
echo ------------------------------------------------------------------------
echo.
echo   [1] 快速全盘流氓软件体检         (只读扫描，不修改系统)
echo   [2] 一键体检并隔离清理           (先列清单并二次确认，自动加密备份)
echo   [3] 扫描指定目录 / 安装包        (支持直接拖入文件夹或安装包路径)
echo   [4] 查看实时状态与规则统计       (系统版本 / 服务 / 自保护 / 隔离区)
echo   --------------------------------------------------------------------
echo   [5] 安装并启动后台实时守护服务   (开机自启 + 目录/服务防篡改自保护)
echo   [6] 停止或卸载后台守护服务       (触发原生 6 位防 OCR 图形验证码)
echo   --------------------------------------------------------------------
echo   [7] 隔离区管理                   (查看隔离清单 / 按 ID 无损恢复)
echo   [8] 启动独立垃圾广告弹窗拦截器   (纯 Win32 图形窗口 / 抓窗 / 防删规则)
echo   [9] Tier 3 安全模式防锁死强清    (BitLocker 预检 + 顽固内核驱动清除)
echo   [H] 打开规则目录 / 查看日志 / Win7 兼容与安全模式急救说明
echo   [0] 退出控制台
echo.
echo ========================================================================
set "CHOICE="
set /p "CHOICE=请输入功能编号 (0-9 或 H) 后按回车: "

if "%CHOICE%"=="1" goto OPT_SCAN
if "%CHOICE%"=="2" goto OPT_CLEAN
if "%CHOICE%"=="3" goto OPT_CUSTOM
if "%CHOICE%"=="4" goto OPT_STATUS
if "%CHOICE%"=="5" goto OPT_START_SVC
if "%CHOICE%"=="6" goto OPT_STOP_SVC
if "%CHOICE%"=="7" goto OPT_QUARANTINE
if "%CHOICE%"=="8" goto OPT_POPUP
if "%CHOICE%"=="9" goto OPT_RESCUE
if /i "%CHOICE%"=="H" goto OPT_HELP
if "%CHOICE%"=="0" goto OPT_EXIT

echo.
echo [提示] 无效输入，请键入 0 到 9 或 H。
timeout /t 2 /nobreak >nul 2>&1
goto MENU

:OPT_SCAN
cls
echo [1] 正在执行 ZeroPUP 快速全盘流氓软件体检（只读）...
echo ------------------------------------------------------------------------
"%GUARD_EXE%" --scan-cli
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_CLEAN
cls
echo [2] 正在执行 ZeroPUP 体检与安全清理（命中文件将先加密备份至隔离区）...
if "%IS_ADMIN%"=="0" (
    echo [警告] 当前非管理员权限，系统服务/驱动/HKLM 注册表清理可能失败。
)
echo ------------------------------------------------------------------------
"%GUARD_EXE%" --scan-clean
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_CUSTOM
cls
echo [3] 扫描指定文件或目录
echo ------------------------------------------------------------------------
echo 提示：您可以直接把文件或文件夹拖进本窗口，然后按回车。
set "TARGET_PATH="
set /p "TARGET_PATH=请输入目标路径 (直接回车返回主菜单): "
if not defined TARGET_PATH goto MENU
set "TARGET_PATH=%TARGET_PATH:"=%"
if not exist "%TARGET_PATH%" (
    echo.
    echo [错误] 找不到指定路径: %TARGET_PATH%
    pause
    goto MENU
)
echo.
set "DO_CLEAN="
set /p "DO_CLEAN=发现命中项时是否进入交互清理确认? [y/N]: "
echo ------------------------------------------------------------------------
if /i "%DO_CLEAN%"=="y" (
    "%GUARD_EXE%" --scan-path "%TARGET_PATH%" --clean
) else (
    "%GUARD_EXE%" --scan-path "%TARGET_PATH%"
)
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_STATUS
cls
echo [4] ZeroPUP 当前运行状态
echo ------------------------------------------------------------------------
"%GUARD_EXE%" --status-cli
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_START_SVC
cls
echo [5] 安装并启动 ZeroPUPGuardSvc 后台实时守护服务
echo ------------------------------------------------------------------------
if "%IS_ADMIN%"=="0" (
    echo [错误] 安装或启动系统服务必须使用管理员权限！
    echo        请关闭本窗口，右键点击 ZeroPUP-Win7-Console.bat 选择“以管理员身份运行”。
    pause
    goto MENU
)
"%GUARD_EXE%" --start-service
if "%errorlevel%"=="0" (
    echo.
    echo [成功] ZeroPUPGuardSvc 后台实时守护服务已运行并启用防篡改自保护！
    "%GUARD_EXE%" --status-cli
) else (
    echo.
    echo [失败] 服务启动失败 (退出码 %errorlevel%)，请检查管理员权限或运行日志。
)
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_STOP_SVC
cls
echo [6] 停止或卸载 ZeroPUPGuardSvc 后台守护服务
echo ------------------------------------------------------------------------
echo 说明：为防止流氓软件通过命令行静默关闭保护，ZeroPUP 严禁静默停服。
echo       选择下方操作后，系统将弹出原生 Windows 6 位动态图形验证码窗口，
echo       通过本人视觉验证后才会安全解锁并执行。
echo.
echo   [A] 仅停止后台守护服务   (保留服务注册，随时可重新启动)
echo   [B] 彻底卸载后台守护服务 (移除服务并解除程序目录与数据目录自保护锁)
echo   [0] 返回主菜单
echo ------------------------------------------------------------------------
if "%IS_ADMIN%"=="0" (
    echo [错误] 停止或卸载系统服务需要管理员权限，请右键以管理员身份运行本脚本。
    pause
    goto MENU
)
set "SUB_CHOICE="
set /p "SUB_CHOICE=请选择 (A / B / 0): "
if /i "%SUB_CHOICE%"=="A" (
    echo.
    echo 正在拉起原生图形安全验证窗口，请在弹窗中输入 6 位动态验证码...
    "%GUARD_EXE%" --interactive-stop-service
    pause
    goto MENU
)
if /i "%SUB_CHOICE%"=="B" (
    echo.
    echo 正在拉起原生图形安全验证窗口，请在弹窗中输入 6 位动态验证码...
    "%GUARD_EXE%" --interactive-uninstall-service
    pause
    goto MENU
)
goto MENU

:OPT_QUARANTINE
cls
echo [7] 隔离区管理
echo ------------------------------------------------------------------------
"%GUARD_EXE%" --quarantine-list
echo ------------------------------------------------------------------------
echo.
set "RESTORE_ID="
set /p "RESTORE_ID=如需恢复某项，请粘贴其 ID 后回车 (直接回车返回主菜单): "
if not defined RESTORE_ID goto MENU
echo.
"%GUARD_EXE%" --quarantine-restore "%RESTORE_ID%"
pause
goto MENU

:OPT_POPUP
cls
echo [8] 启动 ZeroPUP 独立垃圾广告弹窗拦截器 (Win7 ~ Win11 通用)
echo ------------------------------------------------------------------------
if exist "%GUARD_DIR%ZeroPUPPopupBlocker.exe" (
    start "" "%GUARD_DIR%ZeroPUPPopupBlocker.exe"
    echo [成功] 已启动 ZeroPUPPopupBlocker.exe 图形弹窗拦截窗口！
    echo        支持拖拽十字准星抓窗、全局无焦点热键 Ctrl+Shift+X 与四层防删规则。
) else (
    echo [错误] 未在当前目录找到 ZeroPUPPopupBlocker.exe。
)
echo ------------------------------------------------------------------------
pause
goto MENU

:OPT_RESCUE
cls
echo [9] Tier 3 安全模式全自动防锁死强力清除
echo ------------------------------------------------------------------------
"%GUARD_EXE%" --rescue-preflight
echo.
echo   [A] 武装一次性安全模式清除并重启 (弹出 6 位验证码; 进入安全模式第一步自动删 safeboot)
echo   [C] 取消尚未重启的安全模式引导武装
echo   [0] 返回主菜单
echo ------------------------------------------------------------------------
set "R_CHOICE="
set /p "R_CHOICE=请选择 (A / C / 0): "
if /i "%R_CHOICE%"=="A" (
    if "%IS_ADMIN%"=="0" (
        echo [错误] 需要管理员权限。
        pause
        goto MENU
    )
    "%GUARD_EXE%" --interactive-arm-rescue
    pause
    goto MENU
)
if /i "%R_CHOICE%"=="C" (
    "%GUARD_EXE%" --rescue-cancel
    pause
    goto MENU
)
goto MENU

:OPT_HELP
cls
echo [H] 目录快捷方式与 Windows 7 SP1 兼容说明
echo ------------------------------------------------------------------------
echo  * 规则目录 : %GUARD_DIR%rules
echo  * 数据目录 : %ProgramData%\ZeroPUP
echo  * 运行日志 : %ProgramData%\ZeroPUP\guard.log
echo.
echo  [Windows 7 SP1 x64 运行前提]
echo    1. 需已安装 Windows 7 SP1 及微软通用 C 运行时补丁 KB2999226
echo       (2016 年后更新过系统的 Win7 均已自带；若缺失 ucrtbase.dll 请安装 KB2999226)。
echo    2. 图形主界面 ZeroPUPUI.exe 基于现代 Direct3D 12 / WinRT 渲染，仅支持 Win10 1809+ / Win11；
echo       Windows 7 SP1 用户使用本控制台 + ZeroPUPGuard.exe + ZeroPUPPopupBlocker.exe
echo       即可享受完整的查杀、实时监控、图形弹窗拦截、Tier 3 安全模式强清与防篡改自保护能力。
echo.
echo  [紧急逃生提示]
echo    若忘记自保护 PIN 码或异常锁定，可重启进入 Windows 安全模式 (Safe Mode)，
echo    以管理员身份执行:  ZeroPUPGuard.exe --safe-mode-reset
echo ------------------------------------------------------------------------
echo   [R] 打开规则目录 (rules)
echo   [L] 用记事本打开运行日志 (guard.log)
echo   [0] 返回主菜单
set "H_CHOICE="
set /p "H_CHOICE=请选择 (R / L / 0): "
if /i "%H_CHOICE%"=="R" (
    if exist "%GUARD_DIR%rules" start "" explorer.exe "%GUARD_DIR%rules"
)
if /i "%H_CHOICE%"=="L" (
    if exist "%ProgramData%\ZeroPUP\guard.log" (
        start "" notepad.exe "%ProgramData%\ZeroPUP\guard.log"
    ) else (
        echo [提示] 尚未生成日志文件: %ProgramData%\ZeroPUP\guard.log
        pause
    )
)
goto MENU

:OPT_EXIT
endlocal
exit /b 0
