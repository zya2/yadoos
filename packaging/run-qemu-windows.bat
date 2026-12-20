@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title YadoOS v0.3.1 (QEMU)

echo ==================================================
echo  YadoOS v0.3.1 - virtualization-specialized OS
echo  (update-proof hypervisor, tentative name)
echo ==================================================
echo.

rem --- Find qemu-system-x86_64.exe (PATH first, then the default install) ---
set "QEMU="
where qemu-system-x86_64.exe >nul 2>nul
if not errorlevel 1 set "QEMU=qemu-system-x86_64.exe"
if not defined QEMU if exist "C:\Program Files\qemu\qemu-system-x86_64.exe" set "QEMU=C:\Program Files\qemu\qemu-system-x86_64.exe"

if not defined QEMU (
    echo ERROR: qemu-system-x86_64.exe was not found.
    echo.
    echo Install QEMU with winget:
    echo     winget install -e --id SoftwareFreedomConservancy.QEMU
    echo.
    echo Then run this file again.
    echo.
    pause
    exit /b 1
)

rem --- The disk image is the whole OS disk (ESP A/B + data) ---
set "IMG=yadoos-v0.3.1.img"
if not exist "%IMG%" (
    echo ERROR: %IMG% is missing. Keep this .bat next to the .img file.
    pause
    exit /b 1
)

rem --- UEFI firmware: bundled OVMF first, then QEMU's own edk2 files ---
for %%F in ("%QEMU%") do set "QEMU_DIR=%%~dpF"
set "CODE="
set "VARS_SRC="
if exist "OVMF_CODE.fd" set "CODE=OVMF_CODE.fd"
if exist "OVMF_VARS_TEMPLATE.fd" set "VARS_SRC=OVMF_VARS_TEMPLATE.fd"
if not defined CODE if exist "%QEMU_DIR%share\edk2-x86_64-code.fd" set "CODE=%QEMU_DIR%share\edk2-x86_64-code.fd"
if not defined VARS_SRC if exist "%QEMU_DIR%share\edk2-x86_64-vars.fd" set "VARS_SRC=%QEMU_DIR%share\edk2-x86_64-vars.fd"
if not defined CODE (
    echo ERROR: UEFI firmware ^(OVMF_CODE.fd^) was not found.
    echo Keep OVMF_CODE.fd and OVMF_VARS_TEMPLATE.fd next to this .bat.
    pause
    exit /b 1
)
rem Writable copy of the UEFI variables, created once. A vars
rem file whose size does not match the code/template pair makes
rem pflash fail or silently reset NVRAM: move it aside and
rem recreate from the template.
if exist "OVMF_VARS.fd" (
    for %%F in ("OVMF_VARS.fd") do set "VARS_SIZE=%%~zF"
    for %%F in ("%CODE%") do set "CODE_SIZE=%%~zF"
    if not "!VARS_SIZE!"=="!CODE_SIZE!" (
        echo WARNING: OVMF_VARS.fd size does not match the firmware.
        echo Moving it to OVMF_VARS.fd.bak and recreating it.
        move /y "OVMF_VARS.fd" "OVMF_VARS.fd.bak" >nul
    )
)
if not exist "OVMF_VARS.fd" (
    if defined VARS_SRC copy "%VARS_SRC%" OVMF_VARS.fd >nul
)
if not exist "OVMF_VARS.fd" (
    echo ERROR: could not create OVMF_VARS.fd in this folder.
    echo Try moving the folder to Desktop or Documents.
    pause
    exit /b 1
)

rem --- Pick free TCP ports for the web GUI HTTPS (8443..8462), ---
rem --- HTTP redirect (8080..8099), and a free block of 10 for ---
rem --- guest VNC (VM 101 = base+0, 102 = base+1, ...).         ---
rem IMPORTANT: keep the probe free of escaped quotes; cmd cannot parse
rem them inside this for /f line and the window closes instantly.
set "HTTPS_PORT="
set "WEB_PORT="
set "VNC_BASE="
for /f "tokens=1,2,3" %%P in ('powershell -NoProfile -NonInteractive -Command "$t=0; foreach ($i in 8443..8462) { try { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $i); $l.Start(); $l.Stop(); $t = $i; break } catch { } }; $h=0; foreach ($i in 8080..8099) { try { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $i); $l.Start(); $l.Stop(); $h = $i; break } catch { } }; $v=0; foreach ($b in 15901,15911,15921,15931,15941,15951,15961,15971,15981,15991) { $ok=$true; foreach ($o in 0..9) { try { $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $b+$o); $l.Start(); $l.Stop() } catch { $ok=$false; break } }; if ($ok) { $v=$b; break } }; Write-Output ($t.ToString() + [char]32 + $h.ToString() + [char]32 + $v.ToString())" 2^>nul') do (
    set "HTTPS_PORT=%%P"
    set "WEB_PORT=%%Q"
    set "VNC_BASE=%%R"
)
if not defined HTTPS_PORT set "HTTPS_PORT=8443"
if not defined WEB_PORT set "WEB_PORT=8080"
if not defined VNC_BASE set "VNC_BASE=15901"
echo %VNC_BASE%| findstr /r "^[0-9][0-9]*$" >nul || set "VNC_BASE=15901"
if %VNC_BASE% LSS 15901 set "VNC_BASE=15901"
if %VNC_BASE% GTR 15991 set "VNC_BASE=15901"
set /a VNC1=%VNC_BASE%
set /a VNC2=%VNC_BASE%+1
set /a VNC3=%VNC_BASE%+2
set /a VNC4=%VNC_BASE%+3
set /a VNC5=%VNC_BASE%+4
set /a VNC6=%VNC_BASE%+5
set /a VNC7=%VNC_BASE%+6
set /a VNC8=%VNC_BASE%+7
set /a VNC9=%VNC_BASE%+8
set /a VNC10=%VNC_BASE%+9
echo %HTTPS_PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "HTTPS_PORT=8443"
echo %WEB_PORT%| findstr /r "^[0-9][0-9]*$" >nul || set "WEB_PORT=8080"
if %HTTPS_PORT% LSS 8443 set "HTTPS_PORT=8443"
if %HTTPS_PORT% GTR 8462 set "HTTPS_PORT=8443"
if %WEB_PORT% LSS 8080 set "WEB_PORT=8080"
if %WEB_PORT% GTR 8099 set "WEB_PORT=8080"

echo Starting YadoOS in QEMU (UEFI boot from %IMG%)...
echo.
echo   A QEMU window shows the boot menu, then the console screen:
echo   desktop with VM list, host load, Web GUI URL and PIN.
echo   Keys (VM list focused): arrows select a VM, Enter start/stop,
echo   P new PIN, I installer, R reboot, S shutdown.
echo.
echo       Web GUI:  https://127.0.0.1:%HTTPS_PORT%/
echo                 (self-signed certificate: the browser warning
echo                  is expected; check the fingerprint on the
echo                  console screen, then continue)
echo       HTTP:     http://127.0.0.1:%WEB_PORT%/  (redirects to HTTPS)
echo       Guest VNC: VM 101 = 127.0.0.1:%VNC1%, 102 = %VNC2%, ...
echo                 (VNC password is the PIN on the console screen)
echo.
echo   The web GUI PIN (6 digits) is shown on the YadoOS screen
echo   in the QEMU window. Create a VM, or import a SabaOS/TokiOS
echo   image as a template and clone it into a VM.
echo.
echo   NOTE: guests inside YadoOS run under TCG emulation
echo   (no nested KVM). With WHPX acceleration for YadoOS itself
echo   this is usable; without it (plain TCG) a guest like TokiOS
echo   can stay on a black screen for 10-20 minutes before its
echo   GUI appears - that is slowness, not a hang. Enable the
echo   Windows Hypervisor Platform feature for WHPX.
echo.
if not "%HTTPS_PORT%"=="8443" echo   Note: port 8443 was busy, so HTTPS port %HTTPS_PORT% is used.
if not "%HTTPS_PORT%"=="8443" echo.
echo   Close the QEMU window (or press Ctrl+C here) to stop.
echo   Data persists in %IMG%: VMs, templates and settings
echo   survive restarts. Copy the .img to back it up; replace
echo   it with a fresh copy to reset everything.
echo.

rem Acceleration: WHPX when the Windows hypervisor is present
rem (huge difference: without it YadoOS+guest is double TCG and
rem a TokiOS guest took 18 min to reach its GUI in testing).
rem kernel-irqchip=off is the documented WHPX pairing for pc.
set "ACCEL=tcg"
for /f %%H in ('powershell -NoProfile -NonInteractive -Command "if ((Get-CimInstance Win32_ComputerSystem).HypervisorPresent) { 'whpx' } else { 'tcg' }" 2^>nul') do set "ACCEL=%%H"
if "%ACCEL%"=="whpx" (
    set "ACCEL_ARG=-accel whpx,kernel-irqchip=off"
    echo Acceleration: WHPX
) else (
    set "ACCEL_ARG=-accel tcg"
    echo Acceleration: TCG only - guests will be very slow.
    echo Enable Windows Hypervisor Platform for WHPX.
)
echo.
rem Machine pc (i440fx): q35 panicked at boot on some Windows QEMU
rem builds in the SabaOS v0.2.0 era. The boot menu also has a
rem "fallback (noapic)" entry for odd firmware/hardware.
rem Inside the OS: web GUI HTTPS 8443 + HTTP 8080, guest VNC 5901+.
rem 4 cores / 4 GiB so a 2-vCPU low-latency guest can pin to
rem spare cores without starving (2-core host pinned both vCPUs
rem onto one core).
rem All host forwards bind 127.0.0.1 only: the management GUI
rem and guest VNC must never be reachable from the LAN through
rem this starter.
set "RETRIED="
:run_qemu
for /f %%T in ('powershell -NoProfile -NonInteractive -Command "[int][double]::Parse((Get-Date -UFormat %s))" 2^>nul') do set "START_TS=%%T"
"%QEMU%" ^
    -machine pc ^
    %ACCEL_ARG% ^
    -m 4096 ^
    -smp 4 ^
    -drive if=pflash,format=raw,readonly=on,file="%CODE%" ^
    -drive if=pflash,format=raw,file=OVMF_VARS.fd ^
    -drive file="%IMG%",format=raw,if=virtio ^
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:%HTTPS_PORT%-:8443,hostfwd=tcp:127.0.0.1:%WEB_PORT%-:8080,hostfwd=tcp:127.0.0.1:%VNC1%-:5901,hostfwd=tcp:127.0.0.1:%VNC2%-:5902,hostfwd=tcp:127.0.0.1:%VNC3%-:5903,hostfwd=tcp:127.0.0.1:%VNC4%-:5904,hostfwd=tcp:127.0.0.1:%VNC5%-:5905,hostfwd=tcp:127.0.0.1:%VNC6%-:5906,hostfwd=tcp:127.0.0.1:%VNC7%-:5907,hostfwd=tcp:127.0.0.1:%VNC8%-:5908,hostfwd=tcp:127.0.0.1:%VNC9%-:5909,hostfwd=tcp:127.0.0.1:%VNC10%-:5910 ^
    -device virtio-net-pci,netdev=net0 ^
    -device virtio-rng-pci ^
    -vga std ^
    -device qemu-xhci,id=xhci ^
    -device usb-tablet,bus=xhci.0 ^
    -device usb-kbd,bus=xhci.0 ^
    -serial stdio

set "RC=%ERRORLEVEL%"
rem WHPX can be present but unusable (feature half-enabled,
rem nested virtualization conflicts). If QEMU died within 30s
rem under WHPX, retry once with TCG instead of giving up.
if not "%RC%"=="0" if "%ACCEL%"=="whpx" if not defined RETRIED (
    for /f %%T in ('powershell -NoProfile -NonInteractive -Command "[int][double]::Parse((Get-Date -UFormat %s))" 2^>nul') do set "END_TS=%%T"
    set /a ELAPSED=!END_TS!-!START_TS!
    if !ELAPSED! LSS 30 (
        echo.
        echo WHPX failed to start QEMU. Retrying with TCG emulation...
        echo Guests will be very slow; enable Windows Hypervisor
        echo Platform fully for WHPX.
        set "ACCEL=tcg"
        set "ACCEL_ARG=-accel tcg"
        set "RETRIED=1"
        goto run_qemu
    )
)
echo.
if not "%RC%"=="0" (
    echo QEMU exited with error code %RC%.
    echo If another program grabbed a port just now, run this
    echo file again and it will pick different free ports.
) else (
    echo YadoOS stopped. Data is saved in %IMG%.
)
pause
endlocal
