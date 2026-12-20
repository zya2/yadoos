YadoOS v0.3.1 - Windows QEMU starter
====================================

1. Install QEMU if needed:
     winget install -e --id SoftwareFreedomConservancy.QEMU
2. Double-click run-qemu-windows.bat.
3. The QEMU window shows the console screen with the Web GUI PIN.
4. Open the https://127.0.0.1:<port>/ URL printed in the console
   window (self-signed certificate warning is expected), log in
   with the PIN, and create a VM or import a template image.

Notes:
- Guests inside this QEMU run under TCG emulation (slow). Keep
  guest RAM at 256-512 MiB for testing. On real hardware YadoOS
  uses KVM automatically.
- Guest VNC: VM 101 -> 127.0.0.1:15901, 102 -> 15902, etc.
  (the .bat probes a free block of 10 ports and prints the base).
  All forwards bind 127.0.0.1 only.
  The VNC password is the PIN shown on the console screen.
- Everything persists inside yadoos-v0.3.1.img. Copy it to back
  up; replace it with a fresh copy to reset.
- yadoos-v0.3.1-update.zip is the A/B update package: apply it
  from the Web GUI host page to test the update/rollback flow.
