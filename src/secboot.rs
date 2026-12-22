//! Secure Boot + TPM 2.0 for x86_64 guests (v0.12.0, feature 8).
//!
//! Why: Windows 11 refuses to install without UEFI Secure Boot
//! *capability* and a TPM 2.0. YadoOS already boots UEFI guests
//! with QEMU's bundled edk2 (`edk2-x86_64-code.fd`), but that build
//! has no Secure Boot feature and no SMM stack. QEMU also bundles
//! `edk2-x86_64-secure-code.fd` (Secure Boot + SMM), and Alpine
//! packages `swtpm` (libtpms-based TPM emulator). This module is
//! the whole feature in one place so vm.rs only wires it in:
//!
//! * [`SecBootCfg`] - per-VM settings + validation.
//! * Firmware selection ([`find_secure_code`]) and the QEMU
//!   arguments Secure Boot needs ([`machine_suffix`],
//!   [`global_args`], [`pflash_args`]).
//! * swtpm process supervision ([`start_swtpm`] /
//!   [`SwtpmHandle::stop`]) and its QEMU arguments
//!   ([`tpm_qemu_args`]).
//! * Key enrollment: turning the empty edk2 variable-store
//!   template into a Microsoft-keys-enrolled one at VM creation
//!   time ([`enroll_microsoft_vars`]), plus [`inspect_vars`] to
//!   report what an existing NVRAM contains.
//!
//! Verified on the build sandbox (TCG, host QEMU 8.2 + the exact
//! `edk2-x86_64-secure-code.fd` from the YadoOS rootfs + Alpine
//! swtpm 0.10.2 running on the rootfs musl loader): a guest with
//! enrolled keys reports `SecureBoot=1, SetupMode=0`, the kernel
//! logs "Secure boot enabled", unsigned and foreign-signed EFI
//! binaries are rejected with "Access Denied", and the guest sees
//! a TPM 2.0 (`tpm_tis MSFT0101:00: 2.0 TPM`, `/dev/tpm0`,
//! `tpm_version_major=2`; `tpm-crb` also verified). Real Windows
//! 11 was *not* tested (no install media / licence in the
//! sandbox); the pieces Windows Setup checks are exactly the
//! ones above.
//!
//! Key-management policy (decided here, surfaced in the UI):
//!
//! * Default enrollment is the Microsoft OEM set, like a real
//!   PC: PK = "Windows OEM Devices PK" (2023), KEK = Microsoft
//!   KEK CA 2011 + KEK 2K CA 2023, db = Windows Production PCA
//!   2011 + Windows UEFI CA 2023 + Microsoft UEFI CA 2011 +
//!   Microsoft UEFI CA 2023 + Microsoft Option ROM UEFI CA 2023,
//!   dbx = dummy empty-hash entry (firmware expects dbx to
//!   exist), SecureBootEnable on. Both 2011 and 2023 generations
//!   are enrolled because the 2011 CAs expire in June 2026 and
//!   new shim/Windows bootloaders are signed with the 2023 CAs.
//!   Windows and shim-signed Linux boot out of the box.
//! * The PK private key stays with Microsoft, so a guest admin
//!   cannot silently replace KEK/db - same as a physical OEM
//!   machine. The escape hatch is also the same: enter the
//!   firmware setup UI (boot menu), switch to Custom Mode /
//!   clear PK there (physical-presence equivalent), or reset
//!   the VM's NVRAM from YadoOS. [`EnrollPolicy::Custom`] exists
//!   for a future "bring your own PK" option; it is not wired
//!   to the UI in v0.12.0.
//! * Enrollment happens once, when the VM's `nvram.fd` is first
//!   created (or explicitly reset). Toggling Secure Boot on an
//!   existing VM must not silently rewrite its NVRAM: boot
//!   entries and any guest-enrolled keys live there. The marker
//!   file logic in vm.rs (`nvram.code`) already recreates NVRAM
//!   when the code firmware changes; secure vs non-secure code
//!   are different paths, so switching modes recreates NVRAM
//!   (old copy kept as `nvram.fd.bak`) - the UI must say so.
//! * TPM state (`<vm>/tpm/tpm2-00.permall`) *is* the TPM's
//!   identity: BitLocker and friends seal secrets to it. It is
//!   created 0600, lives on the data partition next to the VM
//!   disks, and must be backed up / cloned / deleted together
//!   with the VM *only* when the user means it: a cloned VM
//!   must get a fresh TPM (and fresh NVRAM), a backup restore
//!   that wants BitLocker to keep working must restore the TPM
//!   state too. Losing it is equivalent to replacing the
//!   motherboard TPM (recovery key territory). The state file
//!   is not additionally encrypted; its secrecy is the data
//!   partition's, same as the VM disks themselves.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// ------------------------------------------------------------ config ----

/// TPM device presented to the guest. `none` is the default for
/// every existing VM; Windows 11 wants `tis2` (or `crb2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TpmKind {
    #[default]
    None,
    /// TPM 2.0 over the TIS interface (`-device tpm-tis`).
    /// The classic, most compatible choice; verified with
    /// Linux and the interface Windows Setup has accepted
    /// since the first swtpm guides.
    Tis2,
    /// TPM 2.0 over the CRB interface (`-device tpm-crb`).
    /// Newer interface, also verified with Linux.
    Crb2,
    /// TPM 1.2 over TIS, for legacy guests. Not enough for
    /// Windows 11.
    Tis12,
}

impl TpmKind {
    /// Config-file value (`tpm=` in yadoos.conf).
    pub fn as_str(&self) -> &'static str {
        match self {
            TpmKind::None => "none",
            TpmKind::Tis2 => "tpm2-tis",
            TpmKind::Crb2 => "tpm2-crb",
            TpmKind::Tis12 => "tpm1.2-tis",
        }
    }

    pub fn parse(s: &str) -> Result<TpmKind, String> {
        match s.trim() {
            "" | "none" => Ok(TpmKind::None),
            "tpm2-tis" => Ok(TpmKind::Tis2),
            "tpm2-crb" => Ok(TpmKind::Crb2),
            "tpm1.2-tis" => Ok(TpmKind::Tis12),
            other => Err(format!(
                "TPMは none/tpm2-tis/tpm2-crb/tpm1.2-tis のどれかです: {other}"
            )),
        }
    }

    pub fn is_tpm2(&self) -> bool {
        matches!(self, TpmKind::Tis2 | TpmKind::Crb2)
    }

    /// QEMU `-device` model name.
    fn device_model(&self) -> Option<&'static str> {
        match self {
            TpmKind::None => None,
            TpmKind::Tis2 | TpmKind::Tis12 => Some("tpm-tis"),
            TpmKind::Crb2 => Some("tpm-crb"),
        }
    }
}

/// Per-VM Secure Boot / TPM settings. Stored in yadoos.conf as
/// `secure_boot=on|off` and `tpm=<TpmKind::as_str>`; both default
/// to off/none so existing configs are unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecBootCfg {
    pub secure_boot: bool,
    pub tpm: TpmKind,
}

impl SecBootCfg {
    pub fn new(secure_boot: bool, tpm: TpmKind) -> SecBootCfg {
        SecBootCfg { secure_boot, tpm }
    }

    /// The Windows 11 combination.
    pub fn windows11() -> SecBootCfg {
        SecBootCfg {
            secure_boot: true,
            tpm: TpmKind::Tis2,
        }
    }

    pub fn any(&self) -> bool {
        self.secure_boot || self.tpm != TpmKind::None
    }

    /// Machine type this config forces, if any. The SMM stack in
    /// the secure edk2 build needs q35's TSEG + SMI broadcast;
    /// on i440fx (`pc`) it hangs before printing anything
    /// (verified: no serial output, QEMU had to be killed).
    pub fn required_machine(&self) -> Option<&'static str> {
        if self.secure_boot {
            Some("q35")
        } else {
            None
        }
    }

    /// Validate against the VM's arch / firmware / machine.
    /// `arch` is the vm.rs arch id, `firmware` is "bios"|"uefi",
    /// `machine` is "pc"|"q35" for the x86 family.
    pub fn validate(&self, arch: &str, firmware: &str, machine: &str) -> Result<(), String> {
        if self.secure_boot {
            if arch != "x86_64" {
                return Err(format!(
                    "Secure Bootはx86_64ゲストでのみ使えます（現在: {arch}）"
                ));
            }
            if firmware != "uefi" {
                return Err(
                    "Secure BootにはUEFIファームウェアが必要です（firmware=uefiにしてください）"
                        .into(),
                );
            }
            if machine != "q35" {
                return Err(
                    "Secure Bootにはq35マシンが必要です（SMMが要るため。machine=q35にしてください）"
                        .into(),
                );
            }
        }
        if self.tpm != TpmKind::None && !matches!(arch, "x86_64" | "i386") {
            return Err(format!(
                "TPMはx86_64/i386ゲストでのみ使えます（現在: {arch}）"
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------- firmware ----

/// Secure-Boot-capable edk2 code firmware candidates, in order.
/// The first is QEMU's bundled build (what the YadoOS image
/// ships; already in the rootfs, kept by build.py's
/// `edk2-x86_64` prune prefix, so it costs no extra image
/// size). The rest cover developer machines with a distro OVMF.
/// Note Alpine's own `ovmf` package also ships
/// `OVMF_CODE.secboot.fd`, but its plain build never
/// initializes the display under TCG (see vm::ovmf_code), so it
/// is deliberately not a candidate here either.
pub fn secure_code_candidates(arch: &str) -> Vec<PathBuf> {
    match arch {
        "x86_64" => [
            "/usr/share/qemu/edk2-x86_64-secure-code.fd",
            "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
            "/usr/share/OVMF/OVMF_CODE.secboot.fd",
            "/usr/share/edk2/x64/OVMF_CODE.secboot.fd",
        ]
        .iter()
        .map(PathBuf::from)
        .collect(),
        _ => Vec::new(),
    }
}

pub fn find_secure_code(arch: &str) -> Option<PathBuf> {
    secure_code_candidates(arch)
        .into_iter()
        .find(|p| p.exists())
}

/// Empty variable-store template candidates. The QEMU/Alpine
/// template is byte-identical to Alpine's
/// `OVMF_VARS.secboot.fd` (both are the empty store; neither
/// has keys enrolled - enrollment is [`enroll_microsoft_vars`]).
pub fn vars_template_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/qemu/edk2-i386-vars.fd",
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
        "/usr/share/edk2/x64/OVMF_VARS.fd",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

pub fn find_vars_template() -> Option<PathBuf> {
    vars_template_candidates().into_iter().find(|p| p.exists())
}

/// Suffix for the QEMU `-machine` value. SMM must be on for
/// the secure edk2 build; without it the firmware asserts.
pub fn machine_suffix(cfg: &SecBootCfg) -> &'static str {
    if cfg.secure_boot {
        ",smm=on"
    } else {
        ""
    }
}

/// Extra QEMU `-global` arguments. `cfi.pflash01 secure=on`
/// restricts variable-store writes to SMM code (without it
/// Secure Boot is decorative: the guest OS could rewrite db).
/// `ICH9-LPC.disable_s3=1` is the long-standing OVMF+SMM
/// requirement (S3 resume path hangs otherwise).
pub fn global_args(cfg: &SecBootCfg) -> Vec<String> {
    if !cfg.secure_boot {
        return Vec::new();
    }
    vec![
        "-global".into(),
        "driver=cfi.pflash01,property=secure,value=on".into(),
        "-global".into(),
        "ICH9-LPC.disable_s3=1".into(),
    ]
}

/// pflash drives for code (read-only) + per-VM NVRAM.
pub fn pflash_args(code: &Path, nvram: &Path) -> Vec<String> {
    vec![
        "-drive".into(),
        format!(
            "if=pflash,unit=0,format=raw,readonly=on,file={}",
            code.to_string_lossy()
        ),
        "-drive".into(),
        format!(
            "if=pflash,unit=1,format=raw,file={}",
            nvram.to_string_lossy()
        ),
    ]
}

// -------------------------------------------------------------- swtpm ----

/// swtpm binary. `YADOOS_SWTPM` overrides it for developer
/// machines / tests, mirroring `YADOOS_QEMU` in vm.rs.
pub fn swtpm_binary() -> PathBuf {
    std::env::var("YADOOS_SWTPM")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/bin/swtpm"))
}

/// Persistent TPM state directory inside the VM directory.
/// Contains `tpm2-00.permall` (TPM 2.0) / `tpm-00.permall`
/// (TPM 1.2). See the module docs: this is the TPM identity.
pub fn tpm_state_dir(vm_dir: &Path) -> PathBuf {
    vm_dir.join("tpm")
}

/// Control socket QEMU connects to. Kept short on purpose:
/// Unix socket paths are limited to ~108 bytes.
pub fn swtpm_sock_path(vm_dir: &Path) -> PathBuf {
    vm_dir.join("swtpm.sock")
}

pub fn swtpm_log_path(vm_dir: &Path) -> PathBuf {
    vm_dir.join("swtpm.log")
}

/// QEMU arguments wiring the guest TPM device to swtpm's
/// socket. Empty when no TPM is configured.
pub fn tpm_qemu_args(cfg: &SecBootCfg, sock_path: &Path) -> Vec<String> {
    let Some(model) = cfg.tpm.device_model() else {
        return Vec::new();
    };
    vec![
        "-chardev".into(),
        format!("socket,id=chrtpm,path={}", sock_path.to_string_lossy()),
        "-tpmdev".into(),
        "emulator,id=tpm0,chardev=chrtpm".into(),
        "-device".into(),
        format!("{model},tpmdev=tpm0"),
    ]
}

/// A running swtpm process. Owned by the VM's `Running` entry
/// in vm.rs; stopped when QEMU exits (reap path) or when the
/// start fails partway. Dropping without `stop()` also kills
/// it, so a forgotten handle cannot leak a TPM holding the
/// state file lock.
pub struct SwtpmHandle {
    child: Option<Child>,
    pub sock_path: PathBuf,
    pub state_dir: PathBuf,
    pub log_path: PathBuf,
}

impl SwtpmHandle {
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    pub fn is_alive(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Kill swtpm and reap it (bounded). Tolerates the PID 1
    /// reaper having collected the child first, like the rest
    /// of vm.rs: a `wait` error after `kill` is not a failure.
    /// The state file is already flushed by swtpm on every
    /// command, so SIGKILL does not lose TPM state; QEMU
    /// disconnecting also makes swtpm exit on its own, this is
    /// the belt-and-braces path.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

impl Drop for SwtpmHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start swtpm for a VM (no-op returning `None` when the VM
/// has no TPM). Must be called before QEMU starts: QEMU's
/// chardev socket connects at startup and QEMU exits if the
/// socket is not there. On failure the caller must not start
/// QEMU (a Windows 11 guest without its TPM is a broken
/// promise, not a degradation).
pub fn start_swtpm(vm_dir: &Path, cfg: &SecBootCfg) -> Result<Option<SwtpmHandle>, String> {
    if cfg.tpm == TpmKind::None {
        return Ok(None);
    }
    let bin = swtpm_binary();
    if !bin.exists() {
        return Err(format!(
            "swtpmが見つかりません: {}（TPMを使うにはswtpmが必要です）",
            bin.display()
        ));
    }
    let state_dir = tpm_state_dir(vm_dir);
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("TPM状態ディレクトリ作成失敗: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
    }
    let sock_path = swtpm_sock_path(vm_dir);
    if sock_path.to_string_lossy().len() >= 108 {
        return Err(format!(
            "swtpmソケットパスが長すぎます: {}",
            sock_path.display()
        ));
    }
    // Stale socket from a crashed previous run.
    let _ = std::fs::remove_file(&sock_path);
    let log_path = swtpm_log_path(vm_dir);
    let mut cmd = Command::new(&bin);
    cmd.arg("socket");
    if cfg.tpm.is_tpm2() {
        cmd.arg("--tpm2");
    }
    cmd.arg("--tpmstate")
        .arg(format!("dir={},mode=0600", state_dir.to_string_lossy()))
        .arg("--ctrl")
        .arg(format!("type=unixio,path={}", sock_path.to_string_lossy()))
        // Volatile state cleared at each power-on, like a real
        // TPM; persistent state (permall) is kept.
        .arg("--flags")
        .arg("startup-clear")
        .arg("--log")
        .arg(format!("level=5,file={}", log_path.to_string_lossy()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("swtpm起動失敗: {e}"))?;
    // Wait for the control socket; swtpm creates it once it is
    // ready to accept QEMU's connection.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if sock_path.exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let log = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = log
                    .trim()
                    .chars()
                    .rev()
                    .take(300)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                return Err(format!("swtpmが起動直後に終了しました ({status}): {tail}"));
            }
            Ok(None) => {}
            Err(e) => return Err(format!("swtpm起動確認失敗: {e}")),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return Err("swtpmソケットが作成されませんでした（10秒タイムアウト）".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(Some(SwtpmHandle {
        child: Some(child),
        sock_path,
        state_dir,
        log_path,
    }))
}

/// Delete a VM's TPM state (explicit user action only: this
/// is "replace the motherboard TPM"). The VM must be stopped.
/// Returns whether anything was removed.
pub fn reset_tpm_state(vm_dir: &Path) -> Result<bool, String> {
    let dir = tpm_state_dir(vm_dir);
    if !dir.exists() {
        return Ok(false);
    }
    std::fs::remove_dir_all(&dir).map_err(|e| format!("TPM状態削除失敗: {e}"))?;
    Ok(true)
}

/// Whether a TPM state file already exists for this VM
/// (for UI display: "TPM state: present / not created yet").
pub fn tpm_state_exists(vm_dir: &Path, cfg: &SecBootCfg) -> bool {
    let name = if cfg.tpm.is_tpm2() {
        "tpm2-00.permall"
    } else {
        "tpm-00.permall"
    };
    tpm_state_dir(vm_dir).join(name).exists()
}

// --------------------------------------------------- key enrollment ----
//
// The edk2 variable store is a firmware volume whose header is
// followed by a sequence of authenticated variable records
// (60-byte header: start id, state, attributes, monotonic
// count, timestamp, pubkey index, name/data sizes, vendor
// GUID, then UTF-16 name and data, 4-byte aligned, 0xFF
// erased flash after the last record). Writing the initial
// PK/KEK/db/dbx records into a copy of the empty template is
// exactly what virt-fw-vars / EnrollDefaultKeys do; doing it
// here keeps the image free of a Python tool and of an opaque
// pre-enrolled 540 KiB blob, and makes "reset NVRAM to
// Microsoft defaults" a pure function. The output was verified
// by booting it (SecureBoot=1, unsigned binary rejected) and
// by parsing it back with virt-fw-vars.
//
// The Microsoft certificates below are public CA certificates
// (the same DER blobs every distro ships in its OVMF vars
// template). SHA-256 fingerprints, for audit:
//   Windows OEM Devices PK            2F:56:9E:8E:DA:F9:65:7D:...
//   Microsoft Corporation KEK CA 2011 A1:11:7F:51:6A:32:CE:FC:...
//   Microsoft Corporation KEK 2K 2023 3C:D3:F0:30:9E:DA:E2:28:...
//   Windows Production PCA 2011       E8:E9:5F:07:33:A5:5E:8B:...
//   Windows UEFI CA 2023              07:6F:1F:EA:90:AC:29:15:...
//   Microsoft Corporation UEFI CA 2011 48:E9:9B:99:1F:57:FC:52:...
//   Microsoft UEFI CA 2023            F6:12:4E:34:12:5B:EE:3F:...
//   Microsoft Option ROM UEFI CA 2023 E5:BE:3E:64:C6:E6:6A:28:...

/// Which keys to enroll into a fresh variable store.
pub enum EnrollPolicy<'a> {
    /// Microsoft OEM set (the v0.12.0 default, see module docs).
    Microsoft,
    /// Bring-your-own PK: the given DER certificate becomes
    /// PK and KEK and is added to db; optionally the Microsoft
    /// db certificates are added too so Windows/shim still
    /// boot. Not wired to the UI yet.
    Custom {
        cert_der: &'a [u8],
        include_microsoft_db: bool,
    },
}

/// Summary of an existing variable store, for UI display and
/// for deciding whether NVRAM already has keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VarsInfo {
    pub var_count: usize,
    pub has_pk: bool,
    pub has_kek: bool,
    pub has_db: bool,
    pub has_dbx: bool,
    /// `SecureBootEnable` variable (firmware-internal switch;
    /// the guest-visible `SecureBoot` is derived from it + PK).
    pub secure_boot_enable: Option<bool>,
    pub custom_mode: Option<bool>,
}

impl VarsInfo {
    /// Keys enrolled and Secure Boot switched on.
    pub fn secure_boot_ready(&self) -> bool {
        self.has_pk && self.has_db && self.secure_boot_enable == Some(true)
    }
}

const VAR_START_ID: u16 = 0x55aa;
const VAR_STATE_ADDED: u8 = 0x3f;
const VAR_HEADER_SIZE: usize = 60;
/// NV + BS + RT + TIME_BASED_AUTHENTICATED_WRITE_ACCESS.
const ATTR_AUTH: u32 = 0x27;
/// NV + BS.
const ATTR_PLAIN: u32 = 0x03;

// GUIDs in UEFI mixed-endian byte order.
const GUID_GLOBAL: [u8; 16] = [
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c,
]; // 8be4df61-93ca-11d2-aa0d-00e098032b8c
const GUID_SECURITY_DB: [u8; 16] = [
    0xcb, 0xb2, 0x19, 0xd7, 0x3a, 0x3d, 0x96, 0x45, 0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f,
]; // d719b2cb-3d3a-4596-a3bc-dad00e67656f
const GUID_CUSTOM_MODE: [u8; 16] = [
    0x0c, 0xec, 0x76, 0xc0, 0x28, 0x70, 0x99, 0x43, 0xa0, 0x72, 0x71, 0xee, 0x5c, 0x44, 0x8b, 0x9f,
]; // c076ec0c-7028-4399-a072-71ee5c448b9f
const GUID_SECURE_BOOT_ENABLE: [u8; 16] = [
    0xc7, 0x0b, 0xa3, 0xf0, 0x08, 0xaf, 0x56, 0x45, 0x99, 0xc4, 0x00, 0x10, 0x09, 0xc9, 0x3a, 0x44,
]; // f0a30bc7-af08-4556-99c4-001009c93a44
const GUID_CERT_X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
]; // a5c059a1-94e4-4aa7-87b5-ab155c2bf072
const GUID_CERT_SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
]; // c1c41626-504c-4092-aca9-41f936934328
/// Signature-owner GUID Microsoft uses for its db/KEK entries.
const GUID_MS_OWNER: [u8; 16] = [
    0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b,
]; // 77fa9abd-0359-4d32-bd60-28f4e78f784b
/// Owner GUID for the dummy dbx entry (same convention as
/// virt-fw-vars / EnrollDefaultKeys).
const GUID_DBX_DUMMY_OWNER: [u8; 16] = [
    0xa3, 0xa8, 0xba, 0xa0, 0x1d, 0x04, 0x48, 0xa8, 0xbc, 0x87, 0xc3, 0x6d, 0x12, 0x1b, 0x5e, 0x3d,
]; // a0baa8a3-041d-a848-bc87-c36d121b5e3d
/// Owner GUID for a user-supplied custom PK certificate.
const GUID_CUSTOM_OWNER: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
]; // 11111111-2222-3333-4444-555555555555

/// Fixed authenticated-variable timestamp (2023-10-26, the
/// newest enrolled certificate's issuance). Deterministic
/// output; later signed updates from the guest carry current
/// timestamps and therefore always compare newer.
const ENROLL_TIMESTAMP: [u8; 16] = [0xe7, 0x07, 10, 26, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn sig_list_x509(owner: &[u8; 16], cert_der: &[u8]) -> Vec<u8> {
    let sig_size = 16 + cert_der.len();
    let list_size = 28 + sig_size;
    let mut out = Vec::with_capacity(list_size);
    out.extend_from_slice(&GUID_CERT_X509);
    out.extend_from_slice(&(list_size as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // header size
    out.extend_from_slice(&(sig_size as u32).to_le_bytes());
    out.extend_from_slice(owner);
    out.extend_from_slice(cert_der);
    out
}

fn sig_db(certs: &[(&[u8; 16], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (owner, cert) in certs {
        out.extend_from_slice(&sig_list_x509(owner, cert));
    }
    out
}

/// Dummy dbx: one SHA-256 signature list holding the hash of
/// the empty string, so dbx exists but revokes nothing real.
fn dummy_dbx() -> Vec<u8> {
    let mut out = Vec::with_capacity(76);
    out.extend_from_slice(&GUID_CERT_SHA256);
    out.extend_from_slice(&76u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&48u32.to_le_bytes()); // 16 owner + 32 hash
    out.extend_from_slice(&GUID_DBX_DUMMY_OWNER);
    // SHA-256("")
    out.extend_from_slice(&[
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ]);
    out
}

struct VarRecord {
    name: &'static str,
    guid: [u8; 16],
    attributes: u32,
    data: Vec<u8>,
}

fn write_var(out: &mut Vec<u8>, var: &VarRecord) {
    let name_utf16: Vec<u8> = var
        .name
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let start = out.len();
    out.extend_from_slice(&VAR_START_ID.to_le_bytes());
    out.push(VAR_STATE_ADDED);
    out.push(0); // reserved
    out.extend_from_slice(&var.attributes.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // monotonic count
    if var.attributes & 0x20 != 0 {
        out.extend_from_slice(&ENROLL_TIMESTAMP);
    } else {
        out.extend_from_slice(&[0u8; 16]);
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // pubkey index
    out.extend_from_slice(&(name_utf16.len() as u32).to_le_bytes());
    out.extend_from_slice(&(var.data.len() as u32).to_le_bytes());
    out.extend_from_slice(&var.guid);
    debug_assert_eq!(out.len() - start, VAR_HEADER_SIZE);
    out.extend_from_slice(&name_utf16);
    out.extend_from_slice(&var.data);
    while out.len() % 4 != 0 {
        out.push(0xff);
    }
}

/// Offset of the first variable record in an edk2 variable
/// store: firmware-volume header (length at 0x30) followed by
/// the variable-store header (signature GUID + size + format
/// + state), 4-byte aligned. For the QEMU/Alpine template
/// this is 0x64.
fn var_store_offset(template: &[u8]) -> Result<usize, String> {
    if template.len() < 0x64 {
        return Err("UEFI変数テンプレートが小さすぎます".into());
    }
    if &template[0x28..0x2c] != b"_FVH" {
        return Err("UEFI変数テンプレートの形式が不明です（_FVH署名なし）".into());
    }
    let fv_header_len = u16::from_le_bytes([template[0x30], template[0x31]]) as usize;
    // Variable-store header: 16 GUID + 4 size + 1 format +
    // 1 state + 2 reserved + 4 reserved = 28 bytes.
    let off = fv_header_len + 28;
    let off = (off + 3) & !3;
    if off >= template.len() {
        return Err("UEFI変数テンプレートの形式が不明です（ヘッダ長異常）".into());
    }
    Ok(off)
}

/// Enroll keys into a copy of the empty variable-store
/// template. The template must be empty (no variables yet);
/// enrolling over a used NVRAM is refused so boot entries and
/// guest keys can never be silently destroyed - callers reset
/// by starting from the template again, explicitly.
pub fn enroll_vars(template: &[u8], policy: &EnrollPolicy) -> Result<Vec<u8>, String> {
    let info = inspect_vars(template)?;
    if info.var_count != 0 {
        return Err(format!(
            "UEFI変数ストアに既に{}件の変数があります（空のテンプレートから登録してください）",
            info.var_count
        ));
    }
    let off = var_store_offset(template)?;
    let ms_db: Vec<(&[u8; 16], Vec<u8>)> = [
        MS_WINDOWS_2011_B64,
        MS_WINDOWS_2023_B64,
        MS_UEFI_2011_B64,
        MS_UEFI_2023_B64,
        MS_UEFI_ROM_2023_B64,
    ]
    .iter()
    .map(|b64| (&GUID_MS_OWNER, b64_decode(b64)))
    .collect();
    let (pk, kek, db) = match policy {
        EnrollPolicy::Microsoft => {
            let pk = sig_db(&[(&GUID_MS_OWNER, &b64_decode(MS_OEM_PK_2023_B64))]);
            let kek = sig_db(&[
                (&GUID_MS_OWNER, &b64_decode(MS_KEK_2011_B64)),
                (&GUID_MS_OWNER, &b64_decode(MS_KEK_2023_B64)),
            ]);
            let db = sig_db(
                &ms_db
                    .iter()
                    .map(|(o, c)| (*o, c.as_slice()))
                    .collect::<Vec<_>>(),
            );
            (pk, kek, db)
        }
        EnrollPolicy::Custom {
            cert_der,
            include_microsoft_db,
        } => {
            if cert_der.len() < 100 || cert_der[0] != 0x30 {
                return Err("カスタムPK証明書がDER形式ではありません".into());
            }
            let pk = sig_db(&[(&GUID_CUSTOM_OWNER, cert_der)]);
            let kek = sig_db(&[
                (&GUID_CUSTOM_OWNER, cert_der),
                (&GUID_MS_OWNER, &b64_decode(MS_KEK_2011_B64)),
                (&GUID_MS_OWNER, &b64_decode(MS_KEK_2023_B64)),
            ]);
            let mut db_certs: Vec<(&[u8; 16], &[u8])> = vec![(&GUID_CUSTOM_OWNER, cert_der)];
            if *include_microsoft_db {
                db_certs.extend(ms_db.iter().map(|(o, c)| (*o, c.as_slice())));
            }
            (pk, kek, sig_db(&db_certs))
        }
    };
    let vars = [
        VarRecord {
            name: "CustomMode",
            guid: GUID_CUSTOM_MODE,
            attributes: ATTR_PLAIN,
            data: vec![0],
        },
        VarRecord {
            name: "KEK",
            guid: GUID_GLOBAL,
            attributes: ATTR_AUTH,
            data: kek,
        },
        VarRecord {
            name: "PK",
            guid: GUID_GLOBAL,
            attributes: ATTR_AUTH,
            data: pk,
        },
        VarRecord {
            name: "SecureBootEnable",
            guid: GUID_SECURE_BOOT_ENABLE,
            attributes: ATTR_PLAIN,
            data: vec![1],
        },
        VarRecord {
            name: "db",
            guid: GUID_SECURITY_DB,
            attributes: ATTR_AUTH,
            data: db,
        },
        VarRecord {
            name: "dbx",
            guid: GUID_SECURITY_DB,
            attributes: ATTR_AUTH,
            data: dummy_dbx(),
        },
    ];
    let mut out = Vec::with_capacity(template.len());
    out.extend_from_slice(&template[..off]);
    for var in &vars {
        write_var(&mut out, var);
    }
    if out.len() > template.len() {
        return Err("UEFI変数ストアにキーが収まりません".into());
    }
    out.resize(template.len(), 0xff);
    Ok(out)
}

/// Enroll the Microsoft OEM key set (see module docs).
pub fn enroll_microsoft_vars(template: &[u8]) -> Result<Vec<u8>, String> {
    enroll_vars(template, &EnrollPolicy::Microsoft)
}

/// Initial NVRAM contents for a new VM: enrolled when Secure
/// Boot is on, plain template copy otherwise.
pub fn initial_nvram_bytes(template: &[u8], cfg: &SecBootCfg) -> Result<Vec<u8>, String> {
    if cfg.secure_boot {
        enroll_microsoft_vars(template)
    } else {
        Ok(template.to_vec())
    }
}

/// Parse a variable store and summarize the Secure Boot
/// relevant variables. Tolerates trailing erased flash and
/// deleted (state != added) records.
pub fn inspect_vars(bytes: &[u8]) -> Result<VarsInfo, String> {
    let mut off = var_store_offset(bytes)?;
    let mut info = VarsInfo::default();
    loop {
        if off + VAR_HEADER_SIZE > bytes.len() {
            break;
        }
        let start_id = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        if start_id != VAR_START_ID {
            break; // erased flash / end of store
        }
        let state = bytes[off + 2];
        let name_size = u32::from_le_bytes(bytes[off + 36..off + 40].try_into().unwrap()) as usize;
        let data_size = u32::from_le_bytes(bytes[off + 40..off + 44].try_into().unwrap()) as usize;
        let guid = &bytes[off + 44..off + 60];
        let name_off = off + VAR_HEADER_SIZE;
        let data_off = name_off + name_size;
        let end = data_off + data_size;
        if end > bytes.len() || name_size % 2 != 0 {
            return Err("UEFI変数ストアが壊れています（レコード長異常）".into());
        }
        if state == VAR_STATE_ADDED {
            info.var_count += 1;
            let name: String = bytes[name_off..data_off]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .filter_map(|u| char::from_u32(u as u32))
                .collect();
            let data = &bytes[data_off..end];
            match (name.as_str(), guid) {
                ("PK", g) if g == GUID_GLOBAL => info.has_pk = true,
                ("KEK", g) if g == GUID_GLOBAL => info.has_kek = true,
                ("db", g) if g == GUID_SECURITY_DB => info.has_db = true,
                ("dbx", g) if g == GUID_SECURITY_DB => info.has_dbx = true,
                ("SecureBootEnable", g) if g == GUID_SECURE_BOOT_ENABLE => {
                    info.secure_boot_enable = data.first().map(|&b| b != 0)
                }
                ("CustomMode", g) if g == GUID_CUSTOM_MODE => {
                    info.custom_mode = data.first().map(|&b| b != 0)
                }
                _ => {}
            }
        }
        off = (end + 3) & !3;
    }
    Ok(info)
}

/// Minimal base64 decoder for the embedded certificates
/// (std-only crate; no base64 dependency for 12 KiB of DER).
fn b64_decode(s: &str) -> Vec<u8> {
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let n = (val(chunk[0]) << 18)
            | (val(chunk[1]) << 12)
            | (if chunk.len() > 2 && chunk[2] != b'=' {
                val(chunk[2]) << 6
            } else {
                0
            })
            | (if chunk.len() > 3 && chunk[3] != b'=' {
                val(chunk[3])
            } else {
                0
            });
        out.push((n >> 16) as u8);
        if chunk.len() > 2 && chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 && chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    out
}
const MS_OEM_PK_2023_B64: &str = concat!(
    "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",
);
const MS_KEK_2011_B64: &str = concat!(
    "MIIF6DCCA9CgAwIBAgIKYQrRiAAAAAAAAzANBgkqhkiG9w0BAQsFADCBkTELMAkGA1UEBhMCVVMx",
    "EzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29m",
    "dCBDb3Jwb3JhdGlvbjE7MDkGA1UEAxMyTWljcm9zb2Z0IENvcnBvcmF0aW9uIFRoaXJkIFBhcnR5",
    "IE1hcmtldHBsYWNlIFJvb3QwHhcNMTEwNjI0MjA0MTI5WhcNMjYwNjI0MjA1MTI5WjCBgDELMAkG",
    "A1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoT",
    "FU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEqMCgGA1UEAxMhTWljcm9zb2Z0IENvcnBvcmF0aW9uIEtF",
    "SyBDQSAyMDExMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxOi1ir+tVyawJsPq5/tX",
    "ekQCXQcN2krldCrmsA/sbevsf7njWmMyfBEXTw7jC6c4FZOOxvXghLGamyzn9beR1gnh4sAEqKww",
    "HN9I8wZQmmSnUX/IhU+PIIbO/i/hn/+CwO3pzc70U2piOgtDueIl/f4F+dTEFKsR4iOJjXC3pB1N",
    "7K7lnPoWwtfBy9ToxC/lme4kiwPsjfKL6sNK+0MREgt+tUeSbNzmBInr9TME6xABKnHl+YMTPP8l",
    "CS9odkb/uk++3K1xKliq+w7SeT3km2U7zCkqn/xyWaLrrpLv9jUTgMYC7ORfzJ12ze9jksGveUCE",
    "eYd/41Ko6J17B2mPFQIDAQABo4IBTzCCAUswEAYJKwYBBAGCNxUBBAMCAQAwHQYDVR0OBBYEFGL8",
    "Q82gPqTLZxLSW9lVrHvMtopfMBkGCSsGAQQBgjcUAgQMHgoAUwB1AGIAQwBBMAsGA1UdDwQEAwIB",
    "hjAPBgNVHRMBAf8EBTADAQH/MB8GA1UdIwQYMBaAFEVmUkPhflgRv9ZOniNVCDs6ImqoMFwGA1Ud",
    "HwRVMFMwUaBPoE2GS2h0dHA6Ly9jcmwubWljcm9zb2Z0LmNvbS9wa2kvY3JsL3Byb2R1Y3RzL01p",
    "Y0NvclRoaVBhck1hclJvb18yMDEwLTEwLTA1LmNybDBgBggrBgEFBQcBAQRUMFIwUAYIKwYBBQUH",
    "MAKGRGh0dHA6Ly93d3cubWljcm9zb2Z0LmNvbS9wa2kvY2VydHMvTWljQ29yVGhpUGFyTWFyUm9v",
    "XzIwMTAtMTAtMDUuY3J0MA0GCSqGSIb3DQEBCwUAA4ICAQDUhIj1FJQYAsoqPPsqkhwM16DR8ehS",
    "ZqjuorV1epAAqi2kdlrqebe5N2pRexBk9uFk8gJnvveoG3i9us6IWGQM1lfIGaNfBdbbxtBpzkhL",
    "MrfrXdIw9cD1uLp4B6Mr/pvbNFaE7ILKrkElcJxr6f6QD9eWH+XnlB+yKgyNS/8oKRB799d8pdF2",
    "uQXIee0PkJKcwv7fb35sD3vUwUXdNFGWOQ/lXlbYGAWW9AemQrOgd/0IGfJxVsyfhiOkh8um/Vh+",
    "1GlnFZF+gfJ/E+UNi4o8h4Tr4869Q+WtLYSTjmorWnxE+lKqgcgtHLvgUt8AEfiaPcFgsOEztaOI",
    "0WUZChrnrHykwYKHTjixLw3FFIdv/Y0uvDm25+bD4OTNJ4TvlELvKYuQRkE7gRtn2PlDWWXLDbz9",
    "AJJP9HU7p6kk/FBBQHngLU8Kaid2blLtlml7rw/3hwXQRcKtUxSBH/swBKo3NmHaSmkbNNho7dYC",
    "z2yUDNPPbCJ5rbHwvAOiRmCpxAfCIYLx/fLoeTJgv9ispSIUS8rB2EvrfT9XNbLmT3W0sGADIlOu",
    "kXkd1ptBHxWGVHCy3g01D3ywNHK6l2A78HnrorIcXaIWuIfF6Rv2tZclbzif45H6inmYw2kOt6Mc",
    "IAWX+MoUrgDXxPPAFBB1azSgG7WZYPNcsMVXTjbSMoS/ng==",
);
const MS_KEK_2023_B64: &str = concat!(
    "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",
);
const MS_WINDOWS_2011_B64: &str = concat!(
    "MIIF1zCCA7+gAwIBAgIKYQd2VgAAAAAACDANBgkqhkiG9w0BAQsFADCBiDELMAkGA1UEBhMCVVMx",
    "EzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29m",
    "dCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9y",
    "aXR5IDIwMTAwHhcNMTExMDE5MTg0MTQyWhcNMjYxMDE5MTg1MTQyWjCBhDELMAkGA1UEBhMCVVMx",
    "EzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29m",
    "dCBDb3Jwb3JhdGlvbjEuMCwGA1UEAxMlTWljcm9zb2Z0IFdpbmRvd3MgUHJvZHVjdGlvbiBQQ0Eg",
    "MjAxMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAN0Mu6LkLgnj58X3lmm8ACG9aTMz",
    "760Ey1SA7gaDu8UghNn30ovzOLCrpK0tfGJ5Bf/jSj8ENSBw48Tna+CcwDZ16Yox3Y1w5dw3tXRG",
    "lihbh2AjLL/cR6Vn91EnnnLrB6bJuR47UzV85dPsJ7mHHP65ySMJb6hGkcFuljxB08ujP10Cak3s",
    "aR8lKFw2//1DFQqU4Bm0z9/CEuLCWyfuJ3gwi1sqCWsiiVNgFizAaB1TuuxJ851hjIVoCXNEXX2i",
    "VCvdefcVzzVdbBwrXM68nCOLb261Jtk2E8NP1ieuuTI7QZIs4cfNd+iqVE73XAsEh2W0QxiosuBt",
    "GXfsWiT6SAMCAwEAAaOCAUMwggE/MBAGCSsGAQQBgjcVAQQDAgEAMB0GA1UdDgQWBBSpKQI5jhbE",
    "l3jNkPmeT5rhfFWvUzAZBgkrBgEEAYI3FAIEDB4KAFMAdQBiAEMAQTALBgNVHQ8EBAMCAYYwDwYD",
    "VR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBTV9lbLj+iiXGJo0T2UkFvXzpoYxDBWBgNVHR8ETzBN",
    "MEugSaBHhkVodHRwOi8vY3JsLm1pY3Jvc29mdC5jb20vcGtpL2NybC9wcm9kdWN0cy9NaWNSb29D",
    "ZXJBdXRfMjAxMC0wNi0yMy5jcmwwWgYIKwYBBQUHAQEETjBMMEoGCCsGAQUFBzAChj5odHRwOi8v",
    "d3d3Lm1pY3Jvc29mdC5jb20vcGtpL2NlcnRzL01pY1Jvb0NlckF1dF8yMDEwLTA2LTIzLmNydDAN",
    "BgkqhkiG9w0BAQsFAAOCAgEAFPx8cVGlecJusu85Prw8Ug9uKz8QE3P+qGjQSKY0TYqWBSbuMUaQ",
    "YXnW/zguRWv0wOUouNodj4rbCdcax0wKNmZqjOwb1wSQqBgXpJu54kAyNnbEwVrGv+QEwOoW06zD",
    "aO9irN1UbFAwWKbrfP6Up06O9Ox8hnNXwlIhczRa86OKVsgE2gcJ7fiL4870fo6u8PYLigj7P8kd",
    "cn9TuOu+Y+DjPTFlsIHl8qzNFqSfPaixm8JC0JCEX1Qd/4nquh1HkG+wc05Bn0CfX+WhKrIRkXOK",
    "ISjwzt5zOV8+q1xg7N8DEKjTCen09paFtn9RiGZHGY2isBI9gSpoBXe7kUxie7bBB8e6eoc0Aw5L",
    "YnqZ6cr8zko3yS2kV3wc/j3cuA9a+tbEswKFAjrqs9lu5GkhN96B0fZ1GQVn05NXXikbOcjuLeHN",
    "5EVzW9DSznqrFhmCRljQXp2Bs2evbDXyvOU/JOI1ogp1BvYYVpnUeCzRBRvr0IgBnaoQ8QXfun4s",
    "Y7cGmyMhxPl4bOJYFwY2K5ESA8yk2fItuvmUnUDtGEXxzopcaz6rA9NwGCoKauBfR9HVYwoy8q/X",
    "Nh8qcFrlQlkIcUtXun6DgfAhPPQcwcW5kJMOiEWThumxIJm+mMvFlaRdYtagYwggvXUQd30980W5",
    "n5efy1eAbzOpBM93pGIcWX4=",
);
const MS_WINDOWS_2023_B64: &str = concat!(
    "MIIFqjCCA5KgAwIBAgITMwAAABqIi5gAViKEwQAAAAAAGjANBgkqhkiG9w0BAQsFADCBiDELMAkG",
    "A1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoT",
    "FU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFJvb3QgQ2VydGlmaWNh",
    "dGUgQXV0aG9yaXR5IDIwMTAwHhcNMjMwNjEzMTg1ODI5WhcNMzUwNjEzMTkwODI5WjBMMQswCQYD",
    "VQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMR0wGwYDVQQDExRXaW5kb3dz",
    "IFVFRkkgQ0EgMjAyMzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALyyNdFUebSPzIEq",
    "brMS1pOXMHw4XL95khkKDy0K/r/gqNgyP9Krb2+BwU0XaUXPhYAno3yzMcylp035Q9BaL9cYG9JY",
    "lgU5o5W3vN15waDPj+JTHismYqgcrjYeT6HfuRO6DCW7JGVnAaodQRC3NsFrLrVsENNOltCfKqHx",
    "7aEVC4KVxf9jihO1kjQeMV5hEa5dzPEQ5kx5yXKyNIqCVi2rD3zAT5OOWXVBhqwJEAnyUWVQtfUh",
    "syY5jarEkbPcrGQjBs01Xw1CSZxPDc6Ag4JZ/t9LROFAyD1jts+0Qg05XNJCEAwIwnTrHNxuvAqs",
    "mLvM+h48p4MWxdsC2tmW32sCAwEAAaOCAUYwggFCMA4GA1UdDwEB/wQEAwIBhjAQBgkrBgEEAYI3",
    "FQEEAwIBADAdBgNVHQ4EFgQUrvxfu74FXY+NqlhUc0mUF6taUnIwGQYJKwYBBAGCNxQCBAweCgBT",
    "AHUAYgBDAEEwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBTV9lbLj+iiXGJo0T2UkFvXzpoY",
    "xDBWBgNVHR8ETzBNMEugSaBHhkVodHRwOi8vY3JsLm1pY3Jvc29mdC5jb20vcGtpL2NybC9wcm9k",
    "dWN0cy9NaWNSb29DZXJBdXRfMjAxMC0wNi0yMy5jcmwwWgYIKwYBBQUHAQEETjBMMEoGCCsGAQUF",
    "BzAChj5odHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20vcGtpL2NlcnRzL01pY1Jvb0NlckF1dF8yMDEw",
    "LTA2LTIzLmNydDANBgkqhkiG9w0BAQsFAAOCAgEAn8m2/27hnDtV9v6LOd1hBG/QrWPNF3ZKqEOJ",
    "jfjG8oxekOHkaKUV7LjTYAxAVx/7XjVyYd6XMWx5oPUWrksc7QEM7/dXD0IwGGn4oaMul5K4vhv+",
    "K4ZeQkIRj45wTZCn/QFj8mS/m+J7CIHPSfI3F9/x+XLTwx3DkEVN5oAGvf3lamnOs35OMVuEc6jo",
    "cj8nNcl8IM4Am0/gTLQ2acv3NBERdBJ6qIwugWymUK0Z+qhGRW+xZ3PDa+NA6CppjyQQ4SlujRaI",
    "7o5/ZpMCb1ueBIzMgRytl1TxGC5+UpC8Ud4qDq5m6rxkbqCRZOQvEqi852u6xxubeRpkZvFDtNHD",
    "RiE4gXlM+vAxDdN5/3oSpR3Z3ayiD3GC95P/XKFhrmXyFIHteVqah+pge8uzT3U0yrqh76L2ooBF",
    "oYsngc3Vdzg+yk7dKOpYusWgKd6GjIj8lSdR3avT0FsNd8dsj1XX1KIOW+Q0RhQWHeMc1m2ZrUzs",
    "cXMvq86ytCneVTBTOToyi/DqnIgSOwVoGb/Ph1IQ+9YTYPNBZPQIV4HLnRGljvTlJ/WjOuzkPUq3",
    "zvmIDZ+9ym3SSrxYdo4yBJRu3fTPbUdtwtdq3Idx6qS/72eXnLjHgDYqKlnJwAynRKBztYzPOFqu",
    "+LuGlfBErWZ6M+1x5EWHg+WnzqJA0HLSSAD6+Ro=",
);
const MS_UEFI_2011_B64: &str = concat!(
    "MIIGEDCCA/igAwIBAgIKYQjTxAAAAAAABDANBgkqhkiG9w0BAQsFADCBkTELMAkGA1UEBhMCVVMx",
    "EzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29m",
    "dCBDb3Jwb3JhdGlvbjE7MDkGA1UEAxMyTWljcm9zb2Z0IENvcnBvcmF0aW9uIFRoaXJkIFBhcnR5",
    "IE1hcmtldHBsYWNlIFJvb3QwHhcNMTEwNjI3MjEyMjQ1WhcNMjYwNjI3MjEzMjQ1WjCBgTELMAkG",
    "A1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoT",
    "FU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjErMCkGA1UEAxMiTWljcm9zb2Z0IENvcnBvcmF0aW9uIFVF",
    "RkkgQ0EgMjAxMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKUIbEzHRQlqSwykwId/",
    "BnUMQwFUZOAWfwftkn0LsnO/DArGSkVhoMUWLZbT9Sug+01Jm0GAkDy5VP3mvNGdxKQYin9BilxZ",
    "g2gyu4xHye5xvCFPmop8/0Q/jY8ysiZIrnW17slMHkoZfuSCmh14d00MsL32D9MW07z6K6VROF31",
    "+7rbeALb/+wKG5bVg7gZE+m2wHtAe+EfKCfJ+u9WXhzmfpR+wPBEsnk55dqyYotNvzhw4mgkFMkz",
    "pAg31VhpXtN87cEEUwjnTrAqh2MIYW9jFVnqsit51wxhZ4pb/V6th3+6hmdPcVgSIgQiIs6L71Rx",
    "AM5QNVh2lQjuarGiAdUCAwEAAaOCAXYwggFyMBIGCSsGAQQBgjcVAQQFAgMBAAEwIwYJKwYBBAGC",
    "NxUCBBYEFPjBa7d/d1NK8yU3HU6hJnsPIHCAMB0GA1UdDgQWBBQTrb9DCb2CcJyM1U8xbtUimIob",
    "1DAZBgkrBgEEAYI3FAIEDB4KAFMAdQBiAEMAQTALBgNVHQ8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB",
    "/zAfBgNVHSMEGDAWgBRFZlJD4X5YEb/WTp4jVQg7OiJqqDBcBgNVHR8EVTBTMFGgT6BNhktodHRw",
    "Oi8vY3JsLm1pY3Jvc29mdC5jb20vcGtpL2NybC9wcm9kdWN0cy9NaWNDb3JUaGlQYXJNYXJSb29f",
    "MjAxMC0xMC0wNS5jcmwwYAYIKwYBBQUHAQEEVDBSMFAGCCsGAQUFBzAChkRodHRwOi8vd3d3Lm1p",
    "Y3Jvc29mdC5jb20vcGtpL2NlcnRzL01pY0NvclRoaVBhck1hclJvb18yMDEwLTEwLTA1LmNydDAN",
    "BgkqhkiG9w0BAQsFAAOCAgEANQhC/zDMzvd2DK0QaFg1KUYydid87xJBJ0IbSqptgThIWRNV8+lY",
    "NKYWC4KqXa2C2oCDQQaPtB3yA7nzGl0b8VCQ+bNVhEIoHCC9sq5RFMXArJeVIRyQ2w/8d56Vc5GI",
    "yr29UrkFUA3fV56gYe0N5W0l2UAPF0DIzqNKwk2vmhIdCFSPvce8uSs9SSsfMvxqIWlPm8h+QjT8",
    "NgYXi48gQMCzmiV1J83JA6P2XdHnNlR6uVC10xLRB7+7dN/cHo+A1e0Y9C8UFmsv3maMsCPlx4TY",
    "7erBM4KtVksYLfFolQfNz/By8K673YaFmCwhTDMr8A9K8GiHtZJVMnWhaoJqPKMlEaTtrdcErsvY",
    "QFmghNGVTGKRIhp0HYw9Rw5EpuSwmzQ1sfq2U6gsgeykBXHInbi66BtEZuRHVA6OVn+znxaYsobQ",
    "aD6QI7UvXo9QhY3GjYJfQaH0Lg3gmdJsdeS2abUhhvoH0fbiTdHarSx3Ux4lMjfHbFJylYaw8TVh",
    "ahn1sjuBUFamMi3+oon5QoYnGFWhgspam/gwmFQUpkeWJS/IJuRBlBpcAj/lluOFWzw+P7tHFnJV",
    "4iUisdl75wMGKqP3HpBGwwAN1hmJ4w41J2IDcRWm79AnoKBZN2D4OJS44Hhw+LpMhoeU9uCuAkXu",
    "ZcK2o35pFnUHkpv1prxZg1g=",
);
const MS_UEFI_2023_B64: &str = concat!(
    "MIIFpDCCA4ygAwIBAgITMwAAABY2vzaJnxV1zAAAAAAAFjANBgkqhkiG9w0BAQsFADBaMQswCQYD",
    "VQQGEwJVUzEeMBwGA1UEChMVTWljcm9zb2Z0IENvcnBvcmF0aW9uMSswKQYDVQQDEyJNaWNyb3Nv",
    "ZnQgUlNBIERldmljZXMgUm9vdCBDQSAyMDIxMB4XDTIzMDYxMzE5MjE0N1oXDTM4MDYxMzE5MzE0",
    "N1owTjELMAkGA1UEBhMCVVMxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEfMB0GA1UE",
    "AxMWTWljcm9zb2Z0IFVFRkkgQ0EgMjAyMzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB",
    "AL0iKq7vGjGFE3hRp5v9/HjRY7gam2P1EgbbS0E1am+r9WoEzJfPu9QICRphOg3ms6BG/wmt3oAk",
    "3BKA8l/ZFu3iQp3NL01hAmGKHEsdGGI5hpdxrT5/XXETS+kqAMG+1bcAn15lsiwa/3Tt6oPSOYkz",
    "NXN9oKL6QORmUFiq/IfoXCCDNOyr4gvFXz7/SCsRkSbvGG5XxZ8Yc5nv4Wp0K7svf1COHdo9drYE",
    "5cwuEMeDG4Oj5KUTE3FuM3ijqDzsSCZex8ZeDYeaqsxVNIGtnZD15pZjpugHIBfIkx7SrqTcrn1Z",
    "v4heYgyuW/IpQFYdJkDehaatVtHPVUd2X5w52wMCAwEAAaOCAW0wggFpMA4GA1UdDwEB/wQEAwIB",
    "hjAQBgkrBgEEAYI3FQEEAwIBADAdBgNVHQ4EFgQUgaprMkTJNbzg1mKK85gnQh4ySX0wGQYJKwYB",
    "BAGCNxQCBAweCgBTAHUAYgBDAEEwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBSERIYGAJg/",
    "LKqzxYnzrC7J5p0JAzBlBgNVHR8EXjBcMFqgWKBWhlRodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v",
    "cGtpb3BzL2NybC9NaWNyb3NvZnQlMjBSU0ElMjBEZXZpY2VzJTIwUm9vdCUyMENBJTIwMjAyMS5j",
    "cmwwcgYIKwYBBQUHAQEEZjBkMGIGCCsGAQUFBzAChlZodHRwOi8vd3d3Lm1pY3Jvc29mdC5jb20v",
    "cGtpb3BzL2NlcnRzL01pY3Jvc29mdCUyMFJTQSUyMERldmljZXMlMjBSb290JTIwQ0ElMjAyMDIx",
    "LmNydDANBgkqhkiG9w0BAQsFAAOCAgEAB2ATKlOHEg8a81oUlRfl2NeVVJuLDt2Rpe3HXUdQk0W3",
    "lYhfFxlBY3a1grCoxZ2ZFTaJSb4Swmb7gwywgc7lpKvCoJrr9Qc8/iH4mtwZIQyeJCzRXKIWCkvr",
    "7EicsVt02wFkwuOAaqsazXcbajmat7pwRP9nlMWBBvDLgQSTJyGZvYeIFJwicQ4LL1y+uJBUfMAe",
    "vCubo1YXS5fn438TNPqwNGub9rIt99h72CDTXKeVTE8q+eceaK/8bI/Ihj2fyNHvTRrI0fb9LXzj",
    "6EHB6ifB+44lhlqJphC+zuOPpXvEGqDodZD9IbDBo8UWI148zi/+jJi/CFz2ucWyPLbMyOx/0nd0",
    "y+3zlsmLjRwqiQ+jj73OKoVGmiOij0LAmdbqhR9hGb4WNbd1oJWAZQaH1As1yMSqDs6iCmNgyksr",
    "XCcEgq8+WIN6WthnPxBT9QwW9yZLioC5xR+g3tjTYUQURaf1q5qIF/23lFQCi+S3U6E+jZ5QgqgA",
    "4HiUG76zxDAfsg7b8EaQweZX/nzBcLIcS2TZEAMbNPtmz4JunkCoETfyZYshCa88k2I987yD3T9V",
    "kBXSMa8R5/jKoILhuc+zV5PHVTesf0G/H5Y88yaU+djSVSSKirZB8OAWwCOSjHEKTGoNGVX3OpyS",
    "IZah1fgKjJ2/yevKiEL8S7Tv/ycwIWE=",
);
const MS_UEFI_ROM_2023_B64: &str = concat!(
    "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",
);

// -------------------------------------------------------------- tests ----

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal empty variable-store template with the same
    /// header shape as the QEMU/Alpine one (540672 bytes,
    /// first variable at 0x64).
    fn empty_template() -> Vec<u8> {
        let mut t = vec![0xffu8; 540672];
        // FV header: GUID + length + "_FVH" + header length.
        t[0x20..0x28].copy_from_slice(&540672u64.to_le_bytes());
        t[0x28..0x2c].copy_from_slice(b"_FVH");
        t[0x30..0x32].copy_from_slice(&0x48u16.to_le_bytes());
        // Variable-store header at 0x48, then 4 bytes padding
        // to the first record at 0x64.
        for b in &mut t[0x48..0x64] {
            *b = 0;
        }
        t
    }

    #[test]
    fn tpm_kind_roundtrip() {
        for kind in [TpmKind::None, TpmKind::Tis2, TpmKind::Crb2, TpmKind::Tis12] {
            assert_eq!(TpmKind::parse(kind.as_str()).unwrap(), kind);
        }
        assert_eq!(TpmKind::parse("").unwrap(), TpmKind::None);
        assert!(TpmKind::parse("tpm3").is_err());
    }

    #[test]
    fn validate_rules() {
        let win11 = SecBootCfg::windows11();
        assert!(win11.validate("x86_64", "uefi", "q35").is_ok());
        // i440fx hangs with the SMM firmware: refuse.
        assert!(win11.validate("x86_64", "uefi", "pc").is_err());
        assert!(win11.validate("x86_64", "bios", "q35").is_err());
        assert!(win11.validate("aarch64", "uefi", "virt").is_err());
        // TPM alone works with BIOS and on i386, not on ARM.
        let tpm_only = SecBootCfg::new(false, TpmKind::Tis2);
        assert!(tpm_only.validate("x86_64", "bios", "pc").is_ok());
        assert!(tpm_only.validate("i386", "bios", "pc").is_ok());
        assert!(tpm_only.validate("aarch64", "uefi", "virt").is_err());
        // Default config validates everywhere (existing VMs).
        assert!(SecBootCfg::default()
            .validate("sparc64", "bios", "sun4u")
            .is_ok());
        assert_eq!(win11.required_machine(), Some("q35"));
        assert_eq!(tpm_only.required_machine(), None);
    }

    #[test]
    fn qemu_args() {
        let win11 = SecBootCfg::windows11();
        assert_eq!(machine_suffix(&win11), ",smm=on");
        assert_eq!(machine_suffix(&SecBootCfg::default()), "");
        let globals = global_args(&win11).join(" ");
        assert!(globals.contains("driver=cfi.pflash01,property=secure,value=on"));
        assert!(globals.contains("ICH9-LPC.disable_s3=1"));
        assert!(global_args(&SecBootCfg::default()).is_empty());

        let pflash = pflash_args(Path::new("/fw/code.fd"), Path::new("/vm/nvram.fd")).join(" ");
        assert!(pflash.contains("if=pflash,unit=0,format=raw,readonly=on,file=/fw/code.fd"));
        assert!(pflash.contains("if=pflash,unit=1,format=raw,file=/vm/nvram.fd"));

        let tpm = tpm_qemu_args(&win11, Path::new("/vm/swtpm.sock")).join(" ");
        assert!(tpm.contains("socket,id=chrtpm,path=/vm/swtpm.sock"));
        assert!(tpm.contains("emulator,id=tpm0,chardev=chrtpm"));
        assert!(tpm.contains("tpm-tis,tpmdev=tpm0"));
        let crb = tpm_qemu_args(
            &SecBootCfg::new(true, TpmKind::Crb2),
            Path::new("/vm/swtpm.sock"),
        )
        .join(" ");
        assert!(crb.contains("tpm-crb,tpmdev=tpm0"));
        assert!(tpm_qemu_args(&SecBootCfg::default(), Path::new("/x")).is_empty());
    }

    #[test]
    fn firmware_candidates() {
        let cands = secure_code_candidates("x86_64");
        assert_eq!(
            cands[0],
            PathBuf::from("/usr/share/qemu/edk2-x86_64-secure-code.fd")
        );
        assert!(secure_code_candidates("aarch64").is_empty());
        assert_eq!(
            vars_template_candidates()[0],
            PathBuf::from("/usr/share/qemu/edk2-i386-vars.fd")
        );
    }

    #[test]
    fn enroll_microsoft_roundtrip() {
        let template = empty_template();
        assert_eq!(inspect_vars(&template).unwrap().var_count, 0);
        let enrolled = enroll_microsoft_vars(&template).unwrap();
        assert_eq!(enrolled.len(), template.len());
        let info = inspect_vars(&enrolled).unwrap();
        assert_eq!(info.var_count, 6);
        assert!(info.has_pk && info.has_kek && info.has_db && info.has_dbx);
        assert_eq!(info.secure_boot_enable, Some(true));
        assert_eq!(info.custom_mode, Some(false));
        assert!(info.secure_boot_ready());
        // Deterministic: same input, same bytes.
        assert_eq!(enrolled, enroll_microsoft_vars(&template).unwrap());
        // Refuses to enroll over a used store.
        assert!(enroll_microsoft_vars(&enrolled).is_err());
        // Plain initial NVRAM when Secure Boot is off.
        assert_eq!(
            initial_nvram_bytes(&template, &SecBootCfg::default()).unwrap(),
            template
        );
        assert_eq!(
            initial_nvram_bytes(&template, &SecBootCfg::windows11()).unwrap(),
            enrolled
        );
    }

    #[test]
    fn enroll_custom() {
        let template = empty_template();
        // Fake DER-ish certificate (only shape is checked here;
        // real enrollment is boot-verified with a real cert).
        let mut cert = vec![0x30u8; 200];
        cert[1] = 0x82;
        let enrolled = enroll_vars(
            &template,
            &EnrollPolicy::Custom {
                cert_der: &cert,
                include_microsoft_db: true,
            },
        )
        .unwrap();
        let info = inspect_vars(&enrolled).unwrap();
        assert!(info.secure_boot_ready());
        assert!(enroll_vars(
            &template,
            &EnrollPolicy::Custom {
                cert_der: b"not a cert",
                include_microsoft_db: false,
            },
        )
        .is_err());
    }

    #[test]
    fn embedded_certs_are_der() {
        // Each embedded blob must decode to a DER SEQUENCE of
        // the expected length (guards against transcription
        // damage in the base64 constants).
        for (b64, len) in [
            (MS_OEM_PK_2023_B64, 1531),
            (MS_KEK_2011_B64, 1516),
            (MS_KEK_2023_B64, 1462),
            (MS_WINDOWS_2011_B64, 1499),
            (MS_WINDOWS_2023_B64, 1454),
            (MS_UEFI_2011_B64, 1556),
            (MS_UEFI_2023_B64, 1448),
            (MS_UEFI_ROM_2023_B64, 1459),
        ] {
            let der = b64_decode(b64);
            assert_eq!(der.len(), len);
            assert_eq!(der[0], 0x30);
            assert_eq!(der[1], 0x82);
            let declared = u16::from_be_bytes([der[2], der[3]]) as usize + 4;
            assert_eq!(declared, len);
        }
    }

    #[test]
    fn inspect_rejects_garbage() {
        assert!(inspect_vars(&[]).is_err());
        assert!(inspect_vars(&vec![0u8; 1024]).is_err());
        let mut broken = enroll_microsoft_vars(&empty_template()).unwrap();
        // Corrupt the first record's data size.
        broken[0x64 + 40] = 0xff;
        broken[0x64 + 41] = 0xff;
        broken[0x64 + 42] = 0xff;
        broken[0x64 + 43] = 0x7f;
        assert!(inspect_vars(&broken).is_err());
    }

    #[test]
    fn swtpm_paths_and_no_tpm() {
        let vm_dir = Path::new("/data/vms/100");
        assert_eq!(tpm_state_dir(vm_dir), PathBuf::from("/data/vms/100/tpm"));
        assert_eq!(
            swtpm_sock_path(vm_dir),
            PathBuf::from("/data/vms/100/swtpm.sock")
        );
        // No TPM configured: start is a no-op, reset is a no-op.
        assert!(start_swtpm(vm_dir, &SecBootCfg::default())
            .unwrap()
            .is_none());
        let tmp = std::env::temp_dir().join(format!("yadoos-secboot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("tpm")).unwrap();
        std::fs::write(tmp.join("tpm/tpm2-00.permall"), b"x").unwrap();
        assert!(tpm_state_exists(&tmp, &SecBootCfg::windows11()));
        assert!(reset_tpm_state(&tmp).unwrap());
        assert!(!tpm_state_exists(&tmp, &SecBootCfg::windows11()));
        assert!(!reset_tpm_state(&tmp).unwrap());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
