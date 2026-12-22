//! VM manager: declarative config, QEMU process supervision and
//! direct QMP control. No libvirt, no systemd: this module is the
//! hypervisor control plane.
//!
//! On-disk layout under the data partition (/data):
//!   yadoos.conf              declarative config (host + VMs + templates)
//!   vms/<id>/disk.qcow2      guest disk 0 (internal snapshots inside)
//!   vms/<id>/disk2.qcow2 ..  guest disks 1..=7 (when configured)
//!   vms/<id>/nvram.fd        UEFI variables (UEFI VMs only)
//!   vms/<id>/qemu.log        QEMU stdout/stderr of the last run
//!   vms/<id>/serial.log      guest serial console output
//!   templates/<slug>.qcow2   template disk images (clone source)
//!   iso/<file>.iso           installer images (CD/DVD media)
//!   images/<file>.img etc.   disk images (.img/.qcow2/.vmdk/.raw),
//!                            attachable as hard disks or CD/DVD
//!   tmp/                     uploads in flight
//!
//! The OS itself lives on the ESP A/B slots; nothing in /data is
//! touched by an OS update. That separation is the product promise.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::json::{self, Json};
use crate::settings::Settings;

// ------------------------------------------------------------- config ----

#[derive(Clone, Debug, PartialEq)]
pub struct Forward {
    pub proto: String, // "tcp" | "udp"
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiskDef {
    pub size_gib: u32,
    pub bus: String,   // "virtio" | "ide" | "sata" | "scsi"
    pub cache: String, // "none" | "writeback" | "writethrough" | "unsafe"
    pub discard: bool,
    // Attached library image (v0.3.1): "" = the VM's own qcow2 under
    // vms/<id>/; otherwise a file name in the media library
    // (images/, or iso/ for older uploads) attached in place.
    pub source: String,
    pub format: String, // detected image format for source disks
    pub readonly: bool, // source disks only
    // Transient creation request: copy `source` into the VM's own
    // disk.qcow2 (library file preserved) instead of attaching it
    // in place. Cleared before the config is saved; never rendered.
    pub copy_source: bool,
}

impl DiskDef {
    pub fn own(size_gib: u32, bus: &str) -> DiskDef {
        DiskDef {
            size_gib,
            bus: bus.to_string(),
            cache: "writeback".into(),
            discard: true,
            source: String::new(),
            format: String::new(),
            readonly: false,
            copy_source: false,
        }
    }
    pub fn is_attached(&self) -> bool {
        !self.source.is_empty() && !self.copy_source
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NicDef {
    pub model: String, // "virtio" | "e1000" | "rtl8139"
    pub mac: String,   // "" = auto (see VmDef::mac_for)
    pub connected: bool,
    pub forwards: Vec<Forward>, // NAT mode only
    // v0.4.0 bridge networking.
    pub mode: String,   // "nat" | "bridge"
    pub bridge: String, // bridge name when mode=bridge (e.g. vmbr0)
    pub vlan: u16,      // 0 = untagged, 1..=4094 = 802.1Q tag
}

impl NicDef {
    pub fn nat(model: &str) -> NicDef {
        NicDef {
            model: model.to_string(),
            mac: String::new(),
            connected: true,
            forwards: Vec::new(),
            mode: "nat".into(),
            bridge: String::new(),
            vlan: 0,
        }
    }
}

/// One PCI device handed to a guest via VFIO (v0.4.0).
#[derive(Clone, Debug, PartialEq)]
pub struct PciDef {
    pub addr: String,    // "0000:01:00.0"
    pub romfile: String, // file name under roms/ ("" = none)
    pub x_vga: bool,     // legacy BIOS primary-VGA passthrough only
}

pub fn valid_pci_addr(a: &str) -> bool {
    // DDDD:BB:DD.F hex
    let b = a.as_bytes();
    a.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && a.chars()
            .enumerate()
            .all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_hexdigit())
        && a[11..].chars().all(|c| ('0'..='7').contains(&c))
}

/// Bridge / interface name: kernel IFNAMSIZ is 16 incl. NUL.
pub fn valid_iface_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 15
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !n.starts_with('.')
        && n != "lo"
}


// ------------------------------------------------- guest architecture ----
// v0.8.0: multi-architecture guests. x86_64 is the only KVM path;
// every other arch runs under TCG emulation (roughly 5-20x slower
// than native, fine for preservation / verification guests).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArchInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub machine: &'static str,
    pub cpu: &'static str, // "" = machine default
    pub firmware_label: &'static str,
    pub ram_mib: u32,
    pub vcpu: u32,
    pub max_ram_mib: u32,
    pub max_vcpu: u32,
    pub disk_bus: &'static str,
    pub nic_model: &'static str,
    pub video: &'static str,
    pub firmware: &'static str, // default firmware field
    pub usb: &'static str,
    pub pci: bool,
    pub note: &'static str,
}
pub const ARCHES: &[ArchInfo] = &[
    ArchInfo { id:"x86_64", label:"x86_64（PC、KVM可）", machine:"pc", cpu:"", firmware_label:"SeaBIOS / edk2 UEFI", ram_mib:2048, vcpu:2, max_ram_mib:262144, max_vcpu:64, disk_bus:"virtio", nic_model:"virtio", video:"std", firmware:"uefi", usb:"xhci", pci:true, note:"KVMで実機速度" },
    ArchInfo { id:"aarch64", label:"AArch64（ARM64 virt）", machine:"virt", cpu:"cortex-a72", firmware_label:"edk2 UEFI", ram_mib:2048, vcpu:2, max_ram_mib:65536, max_vcpu:16, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"uefi", usb:"xhci", pci:true, note:"TCGエミュレーション、CDはvirtio-scsi接続（edk2にAHCIドライバ無し、稼働中交換可）" },
    ArchInfo { id:"arm", label:"ARM 32bit（virt）", machine:"virt", cpu:"cortex-a15", firmware_label:"edk2 UEFI", ram_mib:1024, vcpu:1, max_ram_mib:4096, max_vcpu:4, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"uefi", usb:"none", pci:true, note:"TCG、RAM上限4GiB、全デバイスvirtio-mmio（Alpine armv7にPCIホスト無し）" },
    ArchInfo { id:"ppc64", label:"PowerPC64 BE/LE（POWER / pseries）", machine:"pseries", cpu:"POWER9", firmware_label:"SLOF", ram_mib:2048, vcpu:2, max_ram_mib:65536, max_vcpu:16, disk_bus:"scsi", nic_model:"virtio", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、IBM POWER系ゲスト用。qemu-system-ppc64はBEターゲットで、pseriesゲストはBE/LE両対応（ゲストOSがエンディアンを決める。Alpine ppc64le/Debian ppc64 BE両方実証）" },
    ArchInfo { id:"ppc", label:"PowerPC（Mac G3/G4 mac99）", machine:"mac99", cpu:"", firmware_label:"OpenBIOS", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:2, disk_bus:"ide", nic_model:"sungem", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、Mac OS 9/X・旧Linux用、USB既定なし（uhci+usb-kbdでキーボード死亡実証）" },
    ArchInfo { id:"sparc64", label:"SPARC64（sun4u / UltraSPARC）", machine:"sun4u", cpu:"", firmware_label:"OpenBIOS", ram_mib:512, vcpu:1, max_ram_mib:8192, max_vcpu:4, disk_bus:"ide", nic_model:"sunhme", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、NetBSD/OpenBSDインストーラ実証（CDブートはboot-device正式パス指定。Debian ISOはGRUB黒画面、sun4vは不可）" },
    ArchInfo { id:"sparc", label:"SPARC32（SS-5）", machine:"SS-5", cpu:"", firmware_label:"OpenBIOS", ram_mib:256, vcpu:1, max_ram_mib:256, max_vcpu:1, disk_bus:"scsi", nic_model:"lance", video:"std", firmware:"bios", usb:"none", pci:false, note:"TCG、SPARCstation 5" },
    ArchInfo { id:"riscv64", label:"RISC-V 64（virt）", machine:"virt", cpu:"", firmware_label:"edk2 UEFI（OpenSBI+edk2）", ram_mib:1024, vcpu:1, max_ram_mib:32768, max_vcpu:16, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"uefi", usb:"xhci", pci:true, note:"TCG、edk2 UEFI（acpi=off）" },
    ArchInfo { id:"mips64", label:"MIPS64（Malta）", machine:"malta", cpu:"", firmware_label:"YAMON互換BIOS", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:4, disk_bus:"ide", nic_model:"pcnet", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、カーネル直接起動が必要（-kernel）。既定CPUはNetBSD用（20Kc系）で、NetBSDではIDEディスク未認識（pciide相性、Linuxではsda認識）。MIPS64R2必須のLinux be64は既定CPUでは無出力" },
    ArchInfo { id:"mips", label:"MIPS32（Malta）", machine:"malta", cpu:"", firmware_label:"YAMON互換BIOS", ram_mib:256, vcpu:1, max_ram_mib:2048, max_vcpu:1, disk_bus:"ide", nic_model:"pcnet", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、カーネル直接起動が必要（-kernel）" },
    ArchInfo { id:"s390x", label:"s390x（IBM Z / CCW）", machine:"s390-ccw-virtio", cpu:"", firmware_label:"s390-ccw IPL", ram_mib:1024, vcpu:1, max_ram_mib:65536, max_vcpu:16, disk_bus:"virtio", nic_model:"virtio", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、画面なし（シリアルコンソール）" },
    ArchInfo { id:"alpha", label:"Alpha（DP264 clipper）", machine:"clipper", cpu:"", firmware_label:"PALcode", ram_mib:512, vcpu:1, max_ram_mib:4096, max_vcpu:1, disk_bus:"ide", nic_model:"e1000", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、Tru64・旧Linux用、カーネル直接起動が必要（-kernel、ISO単体ではSRM無く起動不可）" },
    ArchInfo { id:"m68k", label:"m68k（virt、QuadraはROM別途）", machine:"virt", cpu:"m68040", firmware_label:"カーネル直接起動等", ram_mib:256, vcpu:1, max_ram_mib:1024, max_vcpu:1, disk_bus:"virtio", nic_model:"virtio", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（-kernel/-initrd）。q800はMac ROM（著作権物）未同梱のためvirt" },
    ArchInfo { id:"loongarch64", label:"LoongArch64（virt）", machine:"virt", cpu:"", firmware_label:"edk2 UEFI", ram_mib:2048, vcpu:1, max_ram_mib:32768, max_vcpu:16, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"uefi", usb:"xhci", pci:true, note:"TCG、CDはvirtio-scsi接続（edk2にAHCIドライバ無し、稼働中交換可）" },
    ArchInfo { id:"i386", label:"i386（32bit PC）", machine:"pc", cpu:"", firmware_label:"SeaBIOS / edk2 UEFI32", ram_mib:1024, vcpu:1, max_ram_mib:4096, max_vcpu:8, disk_bus:"virtio", nic_model:"virtio", video:"std", firmware:"bios", usb:"uhci", pci:true, note:"32bit PC（KVM可、レガシーCPU/icount指定時はTCG）。DOS・旧Windows・Linux x86用。フロッピー/サウンド/パラレル可" },
    ArchInfo { id:"riscv32", label:"RISC-V 32（virt）", machine:"virt", cpu:"", firmware_label:"OpenSBI", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:8, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"bios", usb:"xhci", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、OpenSBIペイロード。32bit edk2は無い）" },
    ArchInfo { id:"mips64el", label:"MIPS64 LE（Malta）", machine:"malta", cpu:"MIPS64R2-generic", firmware_label:"YAMON互換BIOS", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:4, disk_bus:"ide", nic_model:"pcnet", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、リトルエンディアン。Malta既定CPUは32bitのためMIPS64R2-generic指定）" },
    ArchInfo { id:"mipsel", label:"MIPS32 LE（Malta）", machine:"malta", cpu:"", firmware_label:"YAMON互換BIOS", ram_mib:256, vcpu:1, max_ram_mib:2048, max_vcpu:1, disk_bus:"ide", nic_model:"pcnet", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、リトルエンディアン）" },
    ArchInfo { id:"hppa", label:"PA-RISC（HP C3700）", machine:"C3700", cpu:"", firmware_label:"SeaBIOS PA-RISC", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:4, disk_bus:"scsi", nic_model:"rtl8139", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、Debian hppa等。ディスク/CDはオンボードLSI SCSI（if=scsi）、画面は内蔵グラフィックス＋シリアル" },
    ArchInfo { id:"sh4", label:"SuperH SH-4（r2d-plus）", machine:"r2d", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:64, vcpu:1, max_ram_mib:64, max_vcpu:1, disk_bus:"ide", nic_model:"rtl8139", video:"std", firmware:"bios", usb:"none", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、ブートROM無し）。RAMは実機通り64MiB固定、画面は内蔵SM501" },
    ArchInfo { id:"microblaze", label:"MicroBlaze（PetaLogix ML605）", machine:"petalogix-ml605", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:256, vcpu:1, max_ram_mib:256, max_vcpu:1, disk_bus:"none", nic_model:"onboard", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（-kernel、リトルエンディアンのML605構成）。ディスク/画面なし、NICはオンボードAXI Ethernet、シリアルのみ" },
    ArchInfo { id:"xtensa", label:"Xtensa（virt）", machine:"virt", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:256, vcpu:1, max_ram_mib:1024, max_vcpu:4, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"bios", usb:"xhci", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、ブートファームウェア無し）" },
    ArchInfo { id:"rx", label:"Renesas RX（RX62N gdbsim）", machine:"gdbsim-r5f562n7", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:16, vcpu:1, max_ram_mib:16, max_vcpu:1, disk_bus:"none", nic_model:"none", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（-kernelにELF）。マイコン用シミュレータでディスク/NIC/画面なし、シリアルのみ。RAM指定は実機固定容量のため上限16MiB" },
    ArchInfo { id:"tricore", label:"Infineon TriCore（AURIX TC277）", machine:"KIT_AURIX_TC277_TRB", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:16, vcpu:1, max_ram_mib:16, max_vcpu:1, disk_bus:"none", nic_model:"none", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（-kernelにELF）。車載マイコン用でディスク/NIC/画面なし、シリアルのみ。RAM指定は実機固定容量のため上限16MiB" },
    ArchInfo { id:"avr", label:"AVR（Arduino Mega 2560）", machine:"mega2560", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:16, vcpu:1, max_ram_mib:16, max_vcpu:1, disk_bus:"none", nic_model:"none", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（カーネル欄のスケッチELFをフラッシュへ-biosとして載せる）。ディスク/NIC/画面なし、シリアル（USART）最大4ch。RAM指定は実機固定容量のため上限16MiB" },
    ArchInfo { id:"hexagon", label:"Qualcomm Hexagon（virt）", machine:"virt", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:4, disk_bus:"none", nic_model:"none", video:"none", firmware:"bios", usb:"none", pci:false, note:"TCG、カーネル直接起動が必要（-kernel）。QEMU virtにvirtioバスが無くディスク/NIC/画面なし、シリアルのみ" },
    ArchInfo { id:"or1k", label:"OpenRISC 1000（virt）", machine:"virt", cpu:"", firmware_label:"カーネル直接起動等", ram_mib:512, vcpu:1, max_ram_mib:2048, max_vcpu:4, disk_bus:"virtio", nic_model:"virtio", video:"virtio", firmware:"bios", usb:"xhci", pci:true, note:"TCG、カーネル直接起動が必要（-kernel、ブートファームウェア無し）" },
    ArchInfo { id:"fmtowns", label:"FM TOWNS（MAME fmtowns）", machine:"fmtowns", cpu:"80386DX", firmware_label:"システムROM（持ち込み）", ram_mib:4, vcpu:1, max_ram_mib:6, max_vcpu:1, disk_bus:"scsi", nic_model:"none", video:"std", firmware:"bios", usb:"none", pci:false, note:"QEMUに無いためMAME fmtownsで実行。システムROMは著作権物のため未同梱（持ち込み必須）。CD-ROM/フロッピー/SCSI HDD、FM音源はホスト音声へ" },
    // Retro machines (v0.12.0, retro.rs): PC-98 on DOSBox-X
    // (built-in BIOS, ROM optional), X68000/MSX2 on MAME.
    ArchInfo { id:"pc98", label:"PC-98（DOSBox-X pc98）", machine:"pc98", cpu:"80286/386（DOSBox-X）", firmware_label:"DOSBox-X内蔵BIOS（ROM任意）", ram_mib:16, vcpu:1, max_ram_mib:64, max_vcpu:1, disk_bus:"ide", nic_model:"none", video:"std", firmware:"bios", usb:"none", pci:false, note:"DOSBox-X machine=pc98。ROMなしで起動可（FONT.ROM/SOUND.ROMは任意）。HDI/NHD・FDI/D88・CD対応、FM音源はホスト音声へ" },
    ArchInfo { id:"x68000", label:"X68000（MAME x68kxvi/x68000）", machine:"x68000", cpu:"MC68000 16MHz（XVI）", firmware_label:"システムROM（持ち込み必須）", ram_mib:4, vcpu:1, max_ram_mib:12, max_vcpu:1, disk_bus:"scsi", nic_model:"none", video:"std", firmware:"bios", usb:"none", pci:false, note:"MAME x68kxvi優先、IPL V1.0のみなら初代機（SASI）。CG-ROMは著作権物のため未同梱（持ち込み必須）。フロッピー4基・SCSI HDD/CD、FM音源はホスト音声へ" },
    ArchInfo { id:"msx", label:"MSX2（MAME nms8250 / C-BIOS同梱）", machine:"msx", cpu:"Z80A 3.58MHz", firmware_label:"C-BIOS同梱（実機ROM任意）", ram_mib:1, vcpu:1, max_ram_mib:1, max_vcpu:1, disk_bus:"scsi", nic_model:"none", video:"std", firmware:"bios", usb:"none", pci:false, note:"同梱C-BIOSでROMなし起動可（カートリッジ専用）。MSX-BASIC/フロッピーソフトには実機BIOS ROMセットの持ち込みが必要。カートリッジ/カセット/フロッピー対応" },
];
pub fn arch_info(id: &str) -> Option<&'static ArchInfo> {
    ARCHES.iter().find(|a| a.id == id)
}
pub fn arch_label(id: &str) -> String {
    arch_info(id).map(|a| a.label.to_string()).unwrap_or_else(|| id.to_string())
}
/// x86-family guests share the PC device model (floppy, ISA
/// sound/parallel, legacy CPUs, SeaBIOS boot order). i386 also
/// runs under KVM on an x86_64 host.
pub fn is_x86_family(arch: &str) -> bool {
    matches!(arch, "x86_64" | "i386")
}

/// FM TOWNS runs on bundled MAME, not QEMU (v0.11.0).
pub fn is_fmtowns(arch: &str) -> bool {
    arch == "fmtowns"
}
/// Machines served by the MAME Lua bridge + RFB server:
/// FM TOWNS (v0.11.0) and X68000/MSX2 (v0.12.0). PC-98 is
/// DOSBox-X + Xvfb/x11vnc instead (retro.rs).
pub fn is_mame_bridge(arch: &str) -> bool {
    matches!(arch, "fmtowns" | "x68000" | "msx")
}
/// Retro machines (v0.12.0): PC-98 / X68000 / MSX2.
pub fn is_retro(arch: &str) -> bool {
    crate::retro::is_retro_arch(arch)
}
/// Machines whose own disk is a raw image the emulator mounts
/// directly (MAME SCSI HDD / DOSBox-X IMGMOUNT), not qcow2.
/// MSX has no own disk (placeholder only).
pub fn raw_own_disk(arch: &str) -> bool {
    matches!(arch, "fmtowns" | "pc98" | "x68000")
}
/// Arches with no boot firmware for ISO/disk: the guest only
/// starts from a directly loaded kernel (-kernel). Starting
/// without one is allowed (firmware prompt / empty flash) but
/// surfaced as a degradation so it never looks like a hang.
pub fn kernel_required(arch: &str) -> bool {
    matches!(arch, "alpha" | "mips" | "mips64" | "mipsel" | "mips64el"
        | "m68k" | "riscv32" | "sh4" | "microblaze" | "xtensa" | "rx"
        | "tricore" | "avr" | "hexagon" | "or1k")
}
/// OpenBIOS boot-device path for sparc64 (sun4u), from the first
/// boot_order entry. `-boot order=d` alone leaves OpenBIOS
/// evaluating the CD's FCode bootblock forever (Debian GRUB black
/// screen, NetBSD/OpenBSD ISO stall; real-OS verified
/// 2026-12-20), and the `cdrom` alias does not resolve to the IDE
/// CD. The explicit device path with the Sun boot partition
/// (`:f` for CD, `:a` for disk) boots OpenBSD 8.0 and NetBSD
/// 11.1 installers. IDE positions mirror the device emission
/// below: IDE disks first (in order), then CD 0.
pub fn sparc64_boot_device(def: &VmDef) -> Option<String> {
    let first = def.boot_order.split(',').next()?.trim();
    let ide_pos = |idx: usize| {
        format!(
            "/pci@1fe,0/pci@1,1/ide@3/ide@{}/{}@{}",
            idx / 2,
            if first == "cdrom" { "cdrom" } else { "disk" },
            idx % 2
        )
    };
    match first {
        "cdrom" => {
            let idx = def.disks.iter().filter(|d| d.bus == "ide").count();
            Some(format!("{}:f", ide_pos(idx)))
        }
        "disk" => {
            let boot = def.disks.get(def.boot_disk as usize)?;
            if boot.bus != "ide" {
                return None;
            }
            let idx = def.disks[..=def.boot_disk as usize]
                .iter()
                .filter(|d| d.bus == "ide")
                .count()
                - 1;
            Some(format!("{}:a", ide_pos(idx)))
        }
        "network" => Some("/pci@1fe,0/network@0".into()),
        _ => None,
    }
}
/// Serial ports the machine actually has. Configuring more
/// makes QEMU refuse to start, so validation refuses first
/// with a reason. Only single-UART boards are listed; the
/// rest keep the historical 4-port allowance.
pub fn arch_max_serials(arch: &str) -> usize {
    match arch {
        "fmtowns" | "pc98" | "x68000" | "msx" => 0,
        "sh4" | "microblaze" | "xtensa" | "rx" | "tricore" | "hexagon"
        | "or1k" | "hppa" => 1,
        _ => 4,
    }
}
/// How CD/DVD drives attach per guest arch (real-OS verified):
/// aarch64/loongarch64 edk2 builds have no AHCI driver, so an
/// AHCI CD is invisible and the guest drops to the UEFI Shell.
/// They use virtio-scsi-pci + scsi-cd instead: edk2's
/// VirtioScsiDxe boots from it, the guest kernel sees /dev/sr0,
/// and media is removable, so running swaps work (Alpine
/// 3.25.1 login + eject/change label flip verified 2026-12-20
/// on all three arches; docs/ARCH-VERIFY.md). arm has no PCI
/// host driver in the Alpine armv7 kernel, so its controller
/// is virtio-scsi-device (mmio) with the same scsi-cd. The
/// previous virtio-blk CD booted but its media is NOT
/// removable in QEMU ("not removable"), which is why it was
/// replaced. riscv64 edk2 does see AHCI, so it keeps ide-cd.
pub fn cd_bus_for_arch(arch: &str) -> &'static str {
    match arch {
        "x86_64" | "i386" | "riscv64" => "ahci",
        "aarch64" | "loongarch64" | "arm" => "scsi",
        "ppc" | "sparc64" | "alpha" | "mips" | "mips64" | "mipsel"
        | "mips64el" | "sh4" => "ide",
        // hppa's onboard LSI SCSI bus is not exposed for
        // -device scsi-cd; CD rides a legacy -drive if=scsi.
        "hppa" => "scsi-legacy",
        // Embedded boards with no block bus at all. MSX2 has
        // no CD drive either (cartridge/cassette/floppy only).
        "microblaze" | "rx" | "tricore" | "avr" | "hexagon" | "msx" => "none",
        _ => "scsi",
    }
}
/// Legacy x86 CPU models (DOS era). These only exist under TCG:
/// a VM using one is forced to TCG at start (logged + shown),
/// never silently run under KVM with a different CPU.
pub fn is_legacy_cpu_model(model: &str) -> bool {
    matches!(model, "486" | "pentium" | "pentium2" | "pentium3" | "qemu32")
}
/// icount field: "off" or a shift 0..=10 (-icount shift=N,
/// sleep=on; TCG only, forces TCG like legacy CPUs).
pub fn valid_icount(v: &str) -> bool {
    v == "off" || v.parse::<u32>().map(|n| n <= 10).unwrap_or(false)
}
/// Apply an architecture preset: machine-appropriate defaults for
/// CPU/RAM/disk bus/NIC/video/firmware/USB. Identity, media and
/// network mode choices are preserved; x86-only features are
/// cleared for other arches so validation does not dead-end.
pub fn apply_arch_preset(def: &mut VmDef, arch: &str) -> Result<(), String> {
    let info = arch_info(arch).ok_or_else(|| format!("不明なアーキテクチャです: {arch}"))?;
    def.arch = info.id.into();
    def.cpu_model = "auto".into();
    def.sockets = 1;
    def.cores = info.vcpu;
    def.threads = 1;
    def.ram_mib = info.ram_mib;
    def.firmware = info.firmware.into();
    def.video = info.video.into();
    def.usb = info.usb.into();
    // FM TOWNS / retro machines keep their FM sound (host
    // audio out); "sb16" is the config token for "sound on".
    def.sound = if is_fmtowns(&def.arch) || is_retro(&def.arch) {
        "sb16".into()
    } else {
        "none".into()
    };
    // Secure Boot / TPM are x86_64-only (secboot::validate);
    // an arch switch must not strand them on a retro/QEMU
    // machine that cannot honour them.
    if def.arch != "x86_64" {
        def.secure_boot = false;
        def.tpm = "none".into();
    }
    // ppc/sparc64 OpenBIOS chokes on the unknown virtio-balloon
    // PCI device (real-OS verified): never attach it there.
    def.balloon = info.pci
        && !matches!(info.id, "ppc" | "sparc64" | "hppa" | "sh4");
    if info.id == "i386" {
        // Same PC device model as x86_64: keep floppy/sound/
        // parallel/USB-passthrough choices, just fix machine.
        def.machine = "pc".into();
        def.hv_enlighten = "off".into();
        def.hpet = true;
        def.nested_virt = false;
        def.pci_passthrough.clear();
        def.low_latency = false;
    } else if info.id != "x86_64" {
        def.machine = info.machine.into();
        def.nested_virt = false;
        def.hv_enlighten = "off".into();
        def.pci_passthrough.clear();
        def.low_latency = false;
        def.hpet = false;
        def.parallel = "none".into(); // ISA parallel is x86-only
        if info.id != "fmtowns" && !is_retro(info.id) {
            def.floppies.clear();
        }
        def.usb_passthrough.clear();
    } else {
        def.machine = "pc".into();
        def.hv_enlighten = "auto".into();
        def.hpet = true;
    }
    if def.disks.is_empty() {
        // Disk-less embedded boards still carry one placeholder
        // disk definition (bus "none", never attached); keep it
        // small so it costs no real space.
        let gib = if info.disk_bus == "none" { 1 } else { 16 };
        def.disks.push(DiskDef::own(gib, info.disk_bus));
    }
    for d in &mut def.disks { d.bus = info.disk_bus.into(); }
    if def.nics.is_empty() { def.nics.push(NicDef::nat(info.nic_model)); }
    for n in &mut def.nics { n.model = info.nic_model.into(); }
    if info.id == "fmtowns" {
        // TOWNS standard shape: CD-ROM + 2 floppy drives ready,
        // FM sound to the host output, boot CD first (TOWNS OS
        // discs), then floppy, then SCSI HDD.
        if def.cdroms.is_empty() { def.cdroms.push(String::new()); }
        while def.floppies.len() < 2 {
            def.floppies.push(FloppyDef { image: String::new(), write_protect: false });
        }
        def.boot_order = "cdrom,floppy,disk".into();
        if def.audio_backend == "none" { def.audio_backend = "host".into(); }
        def.guest_os = "fmtowns".into();
    }
    if let Some(spec) = crate::retro::spec_for_arch(info.id) {
        // Retro standard shape (v0.12.0): media slots ready,
        // FM sound to the host output, small own disk.
        match info.id {
            "pc98" => {
                if def.cdroms.is_empty() { def.cdroms.push(String::new()); }
                while def.floppies.len() < 2 {
                    def.floppies.push(FloppyDef { image: String::new(), write_protect: false });
                }
                def.boot_order = "disk,cdrom,network".into();
            }
            "x68000" => {
                if def.cdroms.is_empty() { def.cdroms.push(String::new()); }
                while def.floppies.len() < 2 {
                    def.floppies.push(FloppyDef { image: String::new(), write_protect: false });
                }
                def.boot_order = "disk,cdrom,network".into();
            }
            _ => {
                // MSX2: cartridge/cassette/floppy, no CD, no
                // own disk (placeholder stays 1 GiB).
                def.cdroms.clear();
                while def.floppies.len() < 1 {
                    def.floppies.push(FloppyDef { image: String::new(), write_protect: false });
                }
                def.boot_order = "disk,cdrom,network".into();
            }
        }
        for d in &mut def.disks {
            if d.size_gib > 4 {
                d.size_gib = 1;
            }
        }
        if def.audio_backend == "none" { def.audio_backend = "host".into(); }
        def.guest_os = spec.arch.into();
    }
    def.normalize();
    Ok(())
}

/// One guest serial port (COM1..COM4, isa-serial). Backend:
/// "none" | "device" (host /dev/ttyS*, ttyUSB*, ttyACM*) |
/// "tcp-listen" / "tcp-connect" (target host:port) | "file"
/// (target = file name under vms/<id>/) | "pty" | "null".
/// NOTE: chardev passthrough of a tty does not reliably carry
/// modem status lines (DCD) or PPS timing into the guest 16550;
/// for GPS PPS (TokiOS) hand the FTDI adapter itself to the guest
/// via usb_passthrough instead.
#[derive(Clone, Debug, PartialEq)]
pub struct SerialDef {
    pub backend: String,
    pub target: String,
}

/// One guest floppy drive (A:/B:). image = file name under
/// floppy/ ("" = empty drive).
#[derive(Clone, Debug, PartialEq)]
pub struct FloppyDef {
    pub image: String,
    pub write_protect: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VmDef {
    pub id: u32, // VM id, 100..=999
    pub name: String,
    // Legacy mirrors (v0.1.0 fields). Kept in sync with the detailed
    // fields below by normalize(); the detailed fields are canonical.
    pub vcpu: u32, // == sockets * cores * threads
    pub ram_mib: u32,
    pub disk_gib: u32,     // mirrors disks[0].size_gib
    pub firmware: String,  // "bios" | "uefi"
    pub disk_bus: String,  // mirrors disks[0].bus
    pub nic_model: String, // mirrors nics[0].model
    pub iso: String,       // mirrors cdroms.first(), "" = none
    pub boot: String,      // "disk" | "cdrom", derived from boot_order
    pub autostart: bool,
    pub forwards: Vec<Forward>, // mirrors nics[0].forwards
    pub created: i64,
    // Detailed settings (v0.2.0, ESXi "Edit Settings" style).
    pub cpu_model: String, // x86: auto/host/qemu64/Nehalem/SandyBridge/Haswell + legacy 486/pentium/pentium2/pentium3/qemu32 (TCG)
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
    pub balloon: bool,
    pub disks: Vec<DiskDef>, // 1..=8
    pub boot_disk: u32,      // index into disks
    pub cdroms: Vec<String>, // 0..=2 ISO file names under iso/
    pub nics: Vec<NicDef>,   // 1..=4
    pub video: String,       // "std" | "virtio" | "cirrus" | "none"
    pub vram_mib: u32,       // 4..=256, applied where the device supports it
    pub vnc_enabled: bool,
    // External VNC (v0.5.5): opt-in LAN exposure of the QEMU VNC
    // server. Default off = 127.0.0.1 only, password = web PIN.
    // On = bind vnc_bind address, password = dedicated
    // vnc_password (never the PIN). QEMU needs the plaintext at
    // start (QMP set_password), so it is stored in yadoos.conf;
    // config export strips it (see export_config).
    pub vnc_external: bool,
    pub vnc_bind: String, // "host" (host LAN IP only) | "all" (0.0.0.0)
    /// Accounts allowed on external VNC (v0.5.6 proxy). Empty =
    /// legacy per-VM dedicated password only.
    pub vnc_accounts: Vec<String>,
    pub vnc_password: String, // 4..=8 printable ASCII (DES limit)
    pub sound: String,    // "none" | "hda" | "ac97" | "sb16" (sb16 = DOS, +PC speaker)
    pub usb: String,      // "none" | "uhci" | "ehci" | "xhci"
    pub rtc_base: String, // "utc" | "localtime"
    pub hpet: bool,
    pub boot_order: String, // comma list subset of disk,cdrom,network
    pub boot_menu: bool,
    pub boot_delay_secs: u32, // 0..=30, QEMU -boot splash-time
    pub autostart_order: u32,
    pub autostart_delay_secs: u32, // 0..=3600
    pub guest_os: String,          // free label, single line
    pub notes: String,             // single line, <=512 chars
    // Device settings (v0.3.0): serial / floppy / audio / USB host.
    pub serials: Vec<SerialDef>,  // 0..=4; empty = legacy COM1 file log
    pub floppies: Vec<FloppyDef>, // 0..=2
    pub audio_backend: String,    // "none" | "host" | "device"
    pub audio_device: String,     // ALSA device for backend=device
    pub usb_passthrough: Vec<String>, // "vvvv:pppp" or "@bus:addr"
    // Low-latency profile (v0.3.1): for time guests like TokiOS.
    pub low_latency: bool,
    pub cpu_pin: String,    // "" none | "auto" | "2,3" host core list
    pub sched: String,      // "normal" | "nice" | "fifo"
    pub mem_prealloc: bool, // -mem-prealloc + mem-lock
    pub hugepages: bool,
    pub iothread: bool,   // dedicated IOThread for virtio-blk
    pub vhost_net: bool,  // bridge+KVM: vhost-net data path
    pub disk_aio: String, // "threads" | "native" | "io_uring"
    // Hardware virtualization / passthrough (v0.4.0).
    pub machine: String,              // "pc" | "q35" (q35 for GPU passthrough)
    pub nested_virt: bool,            // expose vmx/svm to the guest (KVM only)
    pub hv_enlighten: String,         // "auto" | "on" | "off" (Hyper-V enlightenments)
    pub pci_passthrough: Vec<PciDef>, // 0..=4 VFIO devices
    pub pci_acs_ack: bool,            // user acknowledged incomplete IOMMU group risk
    // Watchdog + Wake-on-LAN (v0.5.0).
    pub watchdog: bool,               // auto-restart on QEMU crash
    pub watchdog_max_retries: u32,    // 0..=20, then give up
    pub watchdog_backoff_secs: u32,   // base delay, doubles per retry
    pub watchdog_health: String,      // "process" | "qmp" | "tcp"
    pub watchdog_health_port: u16,    // host-side TCP port for health=tcp
    pub wol: bool,                    // start on Wake-on-LAN magic packet
    pub arch: String,                 // guest architecture (v0.8.0), see ARCHES
    // Kernel direct boot (v0.9.0): media-library file names for
    // QEMU -kernel/-initrd plus -append. Required for
    // alpha/mips/mips64/m68k (no boot firmware for ISO/disk).
    pub kernel: String,
    pub initrd: String,
    pub kernel_append: String, // single line, <=512 chars
    // Legacy/DOS (v0.9.0): icount shift ("off" | "0".."10",
    // TCG only) and ISA parallel port ("none" | "file" ->
    // vms/<id>/parallel.log).
    pub icount: String,
    pub parallel: String,
    // FM TOWNS (v0.11.0): media-library file name of the ROM
    // zip (fmtowns.zip / ROMS.zip). The ROM itself is a
    // copyrighted Fujitsu work and is never bundled; empty
    // means "not brought in yet" and start refuses clearly.
    pub towns_rom: String,
    // Secure Boot / TPM (v0.12.0, secboot.rs): x86_64 UEFI
    // only. tpm: "none" | "tpm2-tis" | "tpm2-crb" | "tpm1.2-tis".
    pub secure_boot: bool,
    pub tpm: String,
    // Per-VM firewall rules (v0.12.0, ops2): default accept,
    // explicit rules only; empty = historical behaviour.
    pub fw_rules: Vec<crate::ops2::VmFwRule>,
    // MSX cartridge/cassette media file name (v0.12.0); the
    // ROM zip for retro machines reuses towns_rom above.
    pub retro_cart: String,
    // Storage pool placement (v0.13.0): "default" = data
    // partition; otherwise a btrfs pool id from [host] pools=.
    pub pool: String,
    // SPICE console (v0.13.0): localhost-only by default, web
    // GUI proxies spice-html5 over an authenticated WebSocket.
    // External exposure is explicit opt-in with a dedicated
    // password (never the PIN), like external VNC.
    pub spice_enabled: bool,
    pub spice_external: bool,
    pub spice_password: String,
    // Set after a successful live migration away: this host
    // keeps the definition (rollback copy) but must not start
    // it until the operator clears the mark.
    pub migrated_to: String,
}

/// A new VM with sensible defaults (2 vCPU, 2 GiB, one 16 GiB virtio
/// disk, one virtio NIC, std VGA, VNC on, xHCI USB).
pub fn new_default(id: u32, name: &str) -> VmDef {
    VmDef {
        id,
        name: name.to_string(),
        vcpu: 2,
        ram_mib: 2048,
        disk_gib: 16,
        firmware: "uefi".into(),
        disk_bus: "virtio".into(),
        nic_model: "virtio".into(),
        iso: String::new(),
        boot: "disk".into(),
        autostart: false,
        forwards: Vec::new(),
        created: 0,
        cpu_model: "auto".into(),
        sockets: 1,
        cores: 2,
        threads: 1,
        balloon: true,
        disks: vec![DiskDef {
            size_gib: 16,
            bus: "virtio".into(),
            cache: "writeback".into(),
            discard: true,
            source: String::new(),
            format: String::new(),
            readonly: false,
            copy_source: false,
        }],
        boot_disk: 0,
        cdroms: Vec::new(),
        nics: vec![NicDef::nat("virtio")],
        video: "std".into(),
        vram_mib: 16,
        vnc_enabled: true,
        vnc_external: false,
        vnc_bind: "host".into(),
        vnc_accounts: Vec::new(),
        vnc_password: String::new(),
        sound: "none".into(),
        usb: "xhci".into(),
        rtc_base: "utc".into(),
        hpet: true,
        boot_order: "disk,cdrom,network".into(),
        boot_menu: true,
        boot_delay_secs: 0,
        autostart_order: 0,
        autostart_delay_secs: 0,
        guest_os: "other".into(),
        notes: String::new(),
        serials: Vec::new(),
        floppies: Vec::new(),
        audio_backend: "none".into(),
        audio_device: String::new(),
        usb_passthrough: Vec::new(),
        low_latency: false,
        cpu_pin: String::new(),
        sched: "normal".into(),
        mem_prealloc: false,
        hugepages: false,
        iothread: false,
        vhost_net: false,
        disk_aio: "threads".into(),
        machine: "pc".into(),
        nested_virt: false,
        hv_enlighten: "auto".into(),
        pci_passthrough: Vec::new(),
        pci_acs_ack: false,
        watchdog: false,
        watchdog_max_retries: 3,
        watchdog_backoff_secs: 10,
        watchdog_health: "process".into(),
        watchdog_health_port: 0,
        wol: false,
        arch: "x86_64".into(),
        kernel: String::new(),
        initrd: String::new(),
        kernel_append: String::new(),
        icount: "off".into(),
        parallel: "none".into(),
        towns_rom: String::new(),
        secure_boot: false,
        tpm: "none".into(),
        fw_rules: Vec::new(),
        retro_cart: String::new(),
        pool: "default".into(),
        spice_enabled: false,
        spice_external: false,
        spice_password: String::new(),
        migrated_to: String::new(),
    }
}

impl VmDef {
    pub fn room_label(&self) -> String {
        format!("{}", self.id)
    }
    pub fn vnc_port(&self) -> u16 {
        // VM 101 -> VNC display 1 -> port 5901. This is the
        // external (proxy) port when external VNC is on, and the
        // loopback QEMU port when it is off.
        5900 + (self.id - 100) as u16
    }
    /// Loopback QEMU VNC port. With external VNC on, the proxy
    /// owns vnc_port() on the LAN and QEMU moves here so the PIN
    /// is never presented on a LAN-exposed socket.
    pub fn vnc_internal_port(&self) -> u16 {
        if self.vnc_external {
            self.vnc_port() + 1000
        } else {
            self.vnc_port()
        }
    }
    /// Address the QEMU VNC server binds at start. External off
    /// is always loopback; external on binds the host LAN IP
    /// ("host", default) or every interface ("all", explicit
    /// opt-in only). Err when bind=host but the host has no IP
    /// yet: refuse to start rather than silently widening.
    pub fn vnc_bind_addr(&self, host_ip: Option<&str>) -> Result<String, String> {
        if !self.vnc_external {
            return Ok("127.0.0.1".into());
        }
        match self.vnc_bind.as_str() {
            "all" => Ok("0.0.0.0".into()),
            _ => match host_ip {
                Some(ip) if !ip.is_empty() => Ok(ip.to_string()),
                _ => Err(
                    "外部VNC（ホストIPのみ）ですがホストIPがまだありません。ネットワーク接続後に起動するか、待ち受けを「全インターフェース」に変更してください"
                        .into(),
                ),
            },
        }
    }
    /// Password QEMU VNC must accept: the dedicated external
    /// password when external is on, else the web PIN (only the
    /// localhost Web/console proxies ever present it).
    pub fn vnc_effective_password(&self, pin: &str) -> String {
        // QEMU VNC is loopback-only since v0.5.6 (external access
        // goes through the account proxy), so it always uses the
        // PIN; account/legacy passwords live only in the proxy.
        let _ = self;
        pin.to_string()
    }
    /// Where the Web/console proxy connects for this VM given
    /// the bind address recorded at start.
    pub fn vnc_connect_addr(running_bind: &str) -> String {
        if running_bind.is_empty() || running_bind == "0.0.0.0" {
            "127.0.0.1".into()
        } else {
            running_bind.to_string()
        }
    }
    /// Effective MAC of NIC `nic_index`: the custom MAC if set,
    /// otherwise a locally administered address stable per VM/NIC.
    /// NIC 0 keeps the v0.1.0 formula 52:54:00:59:41:<id%256>;
    /// NIC i>0 varies the fifth octet (0x42, 0x43, 0x44).
    pub fn mac_for(&self, nic_index: usize) -> String {
        if let Some(nic) = self.nics.get(nic_index) {
            if !nic.mac.is_empty() {
                return nic.mac.to_lowercase();
            }
        }
        if nic_index == 0 {
            format!("52:54:00:59:41:{:02x}", (self.id % 256) as u8)
        } else {
            format!(
                "52:54:00:59:{:02x}:{:02x}",
                0x41 + nic_index as u8,
                (self.id % 256) as u8
            )
        }
    }
    pub fn mac(&self) -> String {
        self.mac_for(0)
    }

    /// Fill detailed fields from the legacy mirrors when they are
    /// empty (v0.1.0 configs), then sync the legacy mirrors back
    /// from the detailed fields. Idempotent.
    pub fn normalize(&mut self) {
        if self.vnc_bind.is_empty() {
            self.vnc_bind = "host".into();
        }
        if self.sched.is_empty() {
            self.sched = "normal".into();
        }
        if self.disk_aio.is_empty() {
            self.disk_aio = "threads".into();
        }
        if self.low_latency {
            // Balloon steals guest RAM at unpredictable moments.
            self.balloon = false;
        }
        if self.sockets == 0 || self.cores == 0 || self.threads == 0 {
            // No topology recorded (old config): all vCPUs as cores
            // of a single socket. parse_config leaves the topology
            // zeroed exactly so this branch can tell.
            self.sockets = 1;
            self.threads = 1;
            self.cores = if self.vcpu == 0 { 1 } else { self.vcpu };
        }
        self.vcpu = self
            .sockets
            .saturating_mul(self.cores)
            .saturating_mul(self.threads);
        if self.disks.is_empty() {
            self.disks.push(DiskDef {
                size_gib: self.disk_gib,
                bus: if self.disk_bus.is_empty() {
                    "virtio".into()
                } else {
                    self.disk_bus.clone()
                },
                cache: "writeback".into(),
                discard: true,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            });
        }
        self.disk_gib = self.disks[0].size_gib;
        self.disk_bus = self.disks[0].bus.clone();
        if self.cdroms.is_empty() && !self.iso.is_empty() {
            self.cdroms.push(self.iso.clone());
        }
        self.iso = self.cdroms.first().cloned().unwrap_or_default();
        if self.nics.is_empty() {
            let model = if self.nic_model.is_empty() {
                "virtio".to_string()
            } else {
                self.nic_model.clone()
            };
            let mut nic = NicDef::nat(&model);
            nic.forwards = self.forwards.clone();
            self.nics.push(nic);
        }
        for nic in &mut self.nics {
            nic.mac = nic.mac.to_lowercase();
            if nic.mode.is_empty() {
                nic.mode = "nat".into();
            }
            if nic.mode == "bridge" && nic.bridge.is_empty() {
                nic.bridge = "vmbr0".into();
            }
        }
        if self.arch.is_empty() { self.arch = "x86_64".into(); }
        if self.machine.is_empty() {
            self.machine = "pc".into();
        }
        if self.hv_enlighten.is_empty() {
            self.hv_enlighten = "auto".into();
        }
        if self.watchdog_health.is_empty() {
            self.watchdog_health = "process".into();
        }
        if self.watchdog && self.watchdog_backoff_secs == 0 {
            self.watchdog_backoff_secs = 10;
        }
        for pci in &mut self.pci_passthrough {
            pci.addr = pci.addr.to_lowercase();
        }
        self.nic_model = self.nics[0].model.clone();
        self.forwards = self.nics[0].forwards.clone();
        if self.boot_order.trim().is_empty() {
            self.boot_order = if self.boot == "cdrom" {
                "cdrom,disk,network".into()
            } else {
                "disk,cdrom,network".into()
            };
        }
        // Legacy boot mirror: whichever of disk/cdrom comes first.
        self.boot = "disk".into();
        for token in self.boot_order.split(',').map(|t| t.trim()) {
            if token == "cdrom" {
                self.boot = "cdrom".into();
                break;
            }
            if token == "disk" {
                break;
            }
        }
        if self.cpu_model.is_empty() {
            self.cpu_model = "auto".into();
        }
        if self.video.is_empty() {
            self.video = "std".into();
        }
        if self.pool.is_empty() {
            self.pool = "default".into();
        }
        if self.vram_mib == 0 {
            self.vram_mib = 16;
        }
        if self.sound.is_empty() {
            self.sound = "none".into();
        }
        if self.usb.is_empty() {
            self.usb = "xhci".into();
        }
        if self.rtc_base.is_empty() {
            self.rtc_base = "utc".into();
        }
        if self.guest_os.is_empty() {
            self.guest_os = "other".into();
        }
        if self.audio_backend.is_empty() {
            self.audio_backend = "none".into();
        }
        if self.icount.is_empty() {
            self.icount = "off".into();
        }
        if self.parallel.is_empty() {
            self.parallel = "none".into();
        }
        if self.tpm.trim().is_empty() {
            self.tpm = "none".into();
        }
        self.usb_passthrough = self
            .usb_passthrough
            .iter()
            .map(|u| u.trim().to_lowercase())
            .filter(|u| !u.is_empty())
            .collect();
    }
}

/// aa:bb:cc:dd:ee:ff hex, unicast, not all-zero/broadcast.
pub fn valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    let mut octets = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        octets[i] = u8::from_str_radix(part, 16).unwrap_or(0);
    }
    octets[0] & 1 == 0 && octets != [0; 6] && octets != [0xff; 6]
}

#[derive(Clone, Debug, PartialEq)]
pub struct TemplateDef {
    pub slug: String,
    pub name: String,
    pub file: String, // file name under templates/
    pub virtual_gib: u32,
    pub created: i64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub host: Settings,
    pub vms: Vec<VmDef>,
    pub templates: Vec<TemplateDef>,
}

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(crate::brand::CONFIG_FILE)
}

static CONFIG_DEGRADED: Mutex<Option<String>> = Mutex::new(None);

/// Non-empty when the on-disk config was unreadable/corrupt at
/// boot and a fallback (last-good .bak or defaults) is in use.
/// Surfaced as a banner in both GUIs; never silent.
pub fn config_degraded() -> Option<String> {
    CONFIG_DEGRADED.lock().unwrap().clone()
}

fn set_config_degraded(msg: Option<String>) {
    *CONFIG_DEGRADED.lock().unwrap() = msg;
}

pub fn config_bak_path(data_dir: &Path) -> PathBuf {
    data_dir.join(format!("{}.bak", crate::brand::CONFIG_FILE))
}

/// Load the declarative config. A missing file is a fresh host
/// (defaults, no degradation). A corrupt/unreadable file is NOT
/// treated as empty: the last-good .bak is used when it parses,
/// the original is preserved (save_config copies it aside before
/// any overwrite), and the degraded state is surfaced.
pub fn load_config(data_dir: &Path) -> Config {
    let path = config_path(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let report = parse_config_report(&text);
            for w in &report.warnings {
                crate::state::log_line(format!("[config] {w}"));
            }
            if report.errors.is_empty() {
                set_config_degraded(None);
                return report.config;
            }
            for e in &report.errors {
                crate::state::log_line(format!("[config] 破損: {e}"));
            }
            let bak = config_bak_path(data_dir);
            if let Ok(bak_text) = std::fs::read_to_string(&bak) {
                let bak_report = parse_config_report(&bak_text);
                if bak_report.errors.is_empty() {
                    let msg = format!(
                        "設定ファイルが破損しているため、最後に正常だった {} で起動しました（{}件のエラー。元のファイルは保全されます）",
                        bak.file_name().unwrap_or_default().to_string_lossy(),
                        report.errors.len()
                    );
                    crate::state::log_line(format!("[config] {msg}"));
                    set_config_degraded(Some(msg));
                    return bak_report.config;
                }
            }
            if let Some((hist_name, hist_cfg)) = crate::ops::latest_good_history(data_dir) {
                let msg = format!(
                    "設定ファイルが破損しているため、設定履歴 {} で起動しました（{}件のエラー。元のファイルは保全されます）",
                    hist_name,
                    report.errors.len()
                );
                crate::state::log_line(format!("[config] {msg}"));
                set_config_degraded(Some(msg));
                return hist_cfg;
            }
            let msg = format!(
                "設定ファイルが破損しており（{}件のエラー）、正常なバックアップもありません。VM定義なしで起動しました（元のファイルは保全されます。インポートで復旧してください）",
                report.errors.len()
            );
            crate::state::log_line(format!("[config] {msg}"));
            set_config_degraded(Some(msg));
            // Keep whatever parsed cleanly (host section etc.) but
            // no VM/template from a corrupt document is trusted
            // beyond what the strict parser accepted.
            report.config
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            set_config_degraded(None);
            Config::default()
        }
        Err(e) => {
            let bak = config_bak_path(data_dir);
            if let Ok(bak_text) = std::fs::read_to_string(&bak) {
                let bak_report = parse_config_report(&bak_text);
                if bak_report.errors.is_empty() {
                    let msg = format!(
                        "設定ファイルを読めないため（{e}）、最後に正常だったバックアップで起動しました"
                    );
                    crate::state::log_line(format!("[config] {msg}"));
                    set_config_degraded(Some(msg));
                    return bak_report.config;
                }
            }
            let msg = format!("設定ファイルを読めません（{e}）。VM定義なしで起動しました");
            crate::state::log_line(format!("[config] {msg}"));
            set_config_degraded(Some(msg));
            Config::default()
        }
    }
}

/// Unique temp path per call (pid + monotonic counter), so
/// concurrent writers never share a temp file.
pub fn unique_tmp_path(dir: &Path, prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{prefix}-{}-{n}.tmp", std::process::id()))
}

fn write_file_synced(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut f =
        std::fs::File::create(path).map_err(|e| format!("{} 作成失敗: {e}", path.display()))?;
    f.write_all(data)
        .map_err(|e| format!("{} 書き込み失敗: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("{} 同期失敗: {e}", path.display()))?;
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

fn bool01(b: bool) -> u32 {
    if b {
        1
    } else {
        0
    }
}

pub fn render_config(cfg: &Config) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# {} ({}) declarative config - host, VMs and templates in one file.\n",
        crate::brand::NAME,
        crate::brand::NAME_JP
    ));
    out.push_str("# Export/import this file from the web GUI to rebuild a host.\n");
    out.push_str("# VM disks live in vms/<id>/, templates in templates/, ISO in iso/, disk images in images/.\n\n");
    out.push_str("[host]\n");
    out.push_str(&format!("hostname={}\n", cfg.host.hostname));
    out.push_str(&format!("web_port={}\n", cfg.host.web_port));
    out.push_str(&format!("https_port={}\n", cfg.host.https_port));
    out.push_str(&format!("governor={}\n", cfg.host.governor));
    out.push_str(&format!("bridges={}\n", render_bridges(&cfg.host.bridges)));
    out.push_str(&format!("backup_keep={}\n", cfg.host.backup_keep));
    out.push_str(&format!("backup_schedule={}\n", cfg.host.backup_schedule));
    out.push_str(&format!("alert_disk_pct={}\n", cfg.host.alert_disk_pct));
    out.push_str(&format!("alert_temp_c={}\n", cfg.host.alert_temp_c));
    out.push_str(&format!("nic_roles={}\n", render_nic_roles(&cfg.host.nic_roles)));
    // Operations set (v0.12.0): notify / external backup /
    // history pairs render themselves (secrets percent-encoded;
    // export strips NOTIFY_SECRET_KEYS, see export_config).
    for (k, v) in cfg.host.notify.render_pairs() {
        out.push_str(&format!("{k}={v}\n"));
    }
    for (k, v) in cfg.host.ext_backup.render_pairs() {
        out.push_str(&format!("{k}={v}\n"));
    }
    for (k, v) in cfg.host.history.render_pairs() {
        out.push_str(&format!("{k}={v}\n"));
    }
    out.push_str(&format!(
        "setup_ack_kvm_tcg={}\n",
        bool01(cfg.host.setup_ack_kvm_tcg)
    ));
    out.push_str(&format!(
        "pools={}\n",
        crate::pool::render_pools(&cfg.host.pools)
    ));
    out.push_str(&format!(
        "peers={}\n",
        crate::migrate::render_peers(&cfg.host.peers)
    ));
    out.push_str(&format!(
        "replicas={}\n",
        crate::migrate::render_replicas(&cfg.host.replicas)
    ));
    let mut vms: Vec<VmDef> = cfg
        .vms
        .iter()
        .map(|v| {
            let mut v = v.clone();
            v.normalize();
            v
        })
        .collect();
    vms.sort_by_key(|v| v.id);
    for vm in &vms {
        out.push_str(&format!("\n[vm {}]\n", vm.id));
        // Legacy keys first (v0.1.0 readers still see a sane VM),
        // then the detailed v0.2.0 keys, which win on parse.
        out.push_str(&format!("name={}\n", vm.name));
        out.push_str(&format!("vcpu={}\n", vm.vcpu));
        out.push_str(&format!("ram_mib={}\n", vm.ram_mib));
        out.push_str(&format!("disk_gib={}\n", vm.disk_gib));
        out.push_str(&format!("firmware={}\n", vm.firmware));
        out.push_str(&format!("disk_bus={}\n", vm.disk_bus));
        out.push_str(&format!("nic_model={}\n", vm.nic_model));
        out.push_str(&format!("iso={}\n", vm.iso));
        out.push_str(&format!("boot={}\n", vm.boot));
        out.push_str(&format!("autostart={}\n", bool01(vm.autostart)));
        out.push_str(&format!("forwards={}\n", render_forwards(&vm.forwards)));
        out.push_str(&format!("created={}\n", vm.created));
        out.push_str(&format!("cpu_model={}\n", vm.cpu_model));
        out.push_str(&format!("sockets={}\n", vm.sockets));
        out.push_str(&format!("cores={}\n", vm.cores));
        out.push_str(&format!("threads={}\n", vm.threads));
        out.push_str(&format!("balloon={}\n", bool01(vm.balloon)));
        out.push_str(&format!("disks={}\n", render_disks(&vm.disks)));
        out.push_str(&format!("boot_disk={}\n", vm.boot_disk));
        out.push_str(&format!("cdroms={}\n", vm.cdroms.join(",")));
        out.push_str(&format!("nics={}\n", render_nics(&vm.nics)));
        out.push_str(&format!("video={}\n", vm.video));
        out.push_str(&format!("vram_mib={}\n", vm.vram_mib));
        out.push_str(&format!("vnc_enabled={}\n", bool01(vm.vnc_enabled)));
        out.push_str(&format!("vnc_external={}\n", bool01(vm.vnc_external)));
        out.push_str(&format!("vnc_bind={}\n", vm.vnc_bind));
        out.push_str(&format!("vnc_accounts={}\n", vm.vnc_accounts.join(",")));
        out.push_str(&format!("vnc_password={}\n", vm.vnc_password));
        out.push_str(&format!("sound={}\n", vm.sound));
        out.push_str(&format!("usb={}\n", vm.usb));
        out.push_str(&format!("rtc_base={}\n", vm.rtc_base));
        out.push_str(&format!("hpet={}\n", bool01(vm.hpet)));
        out.push_str(&format!("boot_order={}\n", vm.boot_order));
        out.push_str(&format!("boot_menu={}\n", bool01(vm.boot_menu)));
        out.push_str(&format!("boot_delay_secs={}\n", vm.boot_delay_secs));
        out.push_str(&format!("autostart_order={}\n", vm.autostart_order));
        out.push_str(&format!(
            "autostart_delay_secs={}\n",
            vm.autostart_delay_secs
        ));
        out.push_str(&format!("guest_os={}\n", vm.guest_os));
        out.push_str(&format!("notes={}\n", vm.notes));
        out.push_str(&format!("serials={}\n", render_serials(&vm.serials)));
        out.push_str(&format!("floppies={}\n", render_floppies(&vm.floppies)));
        out.push_str(&format!("audio_backend={}\n", vm.audio_backend));
        out.push_str(&format!("audio_device={}\n", vm.audio_device));
        out.push_str(&format!(
            "usb_passthrough={}\n",
            vm.usb_passthrough.join(",")
        ));
        out.push_str(&format!("low_latency={}\n", bool01(vm.low_latency)));
        out.push_str(&format!("cpu_pin={}\n", vm.cpu_pin));
        out.push_str(&format!("sched={}\n", vm.sched));
        out.push_str(&format!("mem_prealloc={}\n", bool01(vm.mem_prealloc)));
        out.push_str(&format!("hugepages={}\n", bool01(vm.hugepages)));
        out.push_str(&format!("iothread={}\n", bool01(vm.iothread)));
        out.push_str(&format!("vhost_net={}\n", bool01(vm.vhost_net)));
        out.push_str(&format!("disk_aio={}\n", vm.disk_aio));
        out.push_str(&format!("machine={}\n", vm.machine));
        out.push_str(&format!("arch={}\n", vm.arch));
        out.push_str(&format!("nested_virt={}\n", bool01(vm.nested_virt)));
        out.push_str(&format!("hv_enlighten={}\n", vm.hv_enlighten));
        out.push_str(&format!(
            "pci_passthrough={}\n",
            render_pci(&vm.pci_passthrough)
        ));
        out.push_str(&format!("pci_acs_ack={}\n", bool01(vm.pci_acs_ack)));
        out.push_str(&format!("watchdog={}\n", bool01(vm.watchdog)));
        out.push_str(&format!(
            "watchdog_max_retries={}\n",
            vm.watchdog_max_retries
        ));
        out.push_str(&format!(
            "watchdog_backoff_secs={}\n",
            vm.watchdog_backoff_secs
        ));
        out.push_str(&format!("watchdog_health={}\n", vm.watchdog_health));
        out.push_str(&format!(
            "watchdog_health_port={}\n",
            vm.watchdog_health_port
        ));
        out.push_str(&format!("wol={}\n", bool01(vm.wol)));
        out.push_str(&format!("kernel={}\n", vm.kernel));
        out.push_str(&format!("initrd={}\n", vm.initrd));
        out.push_str(&format!("kernel_append={}\n", vm.kernel_append));
        out.push_str(&format!("icount={}\n", vm.icount));
        out.push_str(&format!("parallel={}\n", vm.parallel));
        out.push_str(&format!("towns_rom={}\n", vm.towns_rom));
        out.push_str(&format!("secure_boot={}\n", bool01(vm.secure_boot)));
        out.push_str(&format!("tpm={}\n", vm.tpm));
        out.push_str(&format!(
            "fw_rules={}\n",
            crate::ops2::render_fw_rules(&vm.fw_rules)
        ));
        out.push_str(&format!("retro_cart={}\n", vm.retro_cart));
        out.push_str(&format!("pool={}\n", vm.pool));
        out.push_str(&format!("spice_enabled={}\n", bool01(vm.spice_enabled)));
        out.push_str(&format!("spice_external={}\n", bool01(vm.spice_external)));
        out.push_str(&format!("spice_password={}\n", vm.spice_password));
        out.push_str(&format!("migrated_to={}\n", vm.migrated_to));
    }
    let mut templates: Vec<&TemplateDef> = cfg.templates.iter().collect();
    templates.sort_by(|a, b| a.slug.cmp(&b.slug));
    for t in templates {
        out.push_str(&format!("\n[template {}]\n", t.slug));
        out.push_str(&format!("name={}\n", t.name));
        out.push_str(&format!("file={}\n", t.file));
        out.push_str(&format!("virtual_gib={}\n", t.virtual_gib));
        out.push_str(&format!("created={}\n", t.created));
    }
    out
}

pub fn render_forwards(forwards: &[Forward]) -> String {
    forwards
        .iter()
        .map(|f| format!("{}:{}:{}", f.proto, f.host_port, f.guest_port))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn parse_forwards(text: &str) -> Result<Vec<Forward>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        // Accept tcp:8080:80, 8080:80 (tcp implied), tcp:8080->80.
        let part = part.replace("->", ":");
        let fields: Vec<&str> = part.split(':').collect();
        let (proto, host, guest) = match fields.as_slice() {
            [proto, host, guest] => (*proto, *host, *guest),
            [host, guest] => ("tcp", *host, *guest),
            _ => {
                return Err(format!(
                    "ポート転送の書式が不正です: {part}（例 tcp:8080:80）"
                ))
            }
        };
        if proto != "tcp" && proto != "udp" {
            return Err(format!("プロトコルは tcp/udp のみです: {proto}"));
        }
        let host_port: u16 = host
            .parse()
            .map_err(|_| format!("ホスト側ポートが不正です: {host}"))?;
        let guest_port: u16 = guest
            .parse()
            .map_err(|_| format!("ゲスト側ポートが不正です: {guest}"))?;
        if host_port == 0 || guest_port == 0 {
            return Err("ポート0は使えません".into());
        }
        out.push(Forward {
            proto: proto.to_string(),
            host_port,
            guest_port,
        });
    }
    if out.len() > 16 {
        return Err("ポート転送は16個までです".into());
    }
    Ok(out)
}

/// disks=size:bus:cache:discard(0/1) joined by ';'. Attached
/// library disks (v0.3.1) append :source:format:readonly(0/1);
/// source file names may not contain ':', ';' or ',' (enforced by
/// valid_media_filename), so the encoding stays unambiguous.
/// copy_source is a transient creation request and is not rendered.
pub fn render_disks(disks: &[DiskDef]) -> String {
    disks
        .iter()
        .map(|d| {
            if d.source.is_empty() {
                format!("{}:{}:{}:{}", d.size_gib, d.bus, d.cache, bool01(d.discard))
            } else {
                format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    d.size_gib,
                    d.bus,
                    d.cache,
                    bool01(d.discard),
                    d.source,
                    d.format,
                    bool01(d.readonly)
                )
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_disks(text: &str) -> Result<Vec<DiskDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let fields: Vec<&str> = part.split(':').collect();
        let (size, bus, cache, discard, source, format, readonly) = match fields.as_slice() {
            [size, bus, cache, discard] => (*size, *bus, *cache, *discard, "", "", "0"),
            [size, bus, cache, discard, source, format, readonly] => {
                (*size, *bus, *cache, *discard, *source, *format, *readonly)
            }
            _ => {
                return Err(format!(
                    "ディスク定義の書式が不正です: {part}（例 16:virtio:writeback:1、接続イメージは 16:virtio:writeback:1:sabaos.img:raw:0）"
                ))
            }
        };
        out.push(DiskDef {
            size_gib: size
                .parse()
                .map_err(|_| format!("ディスク容量が不正です: {size}"))?,
            bus: bus.to_string(),
            cache: cache.to_string(),
            discard: parse_bool_token(discard)
                .ok_or_else(|| format!("ディスクのdiscard値が不正です: {discard}"))?,
            source: source.to_string(),
            format: format.to_string(),
            readonly: parse_bool_token(readonly)
                .ok_or_else(|| format!("ディスクのreadonly値が不正です: {readonly}"))?,
            copy_source: false,
        });
    }
    Ok(out)
}

/// nics=model|mac|connected(0/1)|fwd+fwd|mode|bridge|vlan joined
/// by ';', each fwd is proto:host:guest ('+' separated, empty
/// allowed). The mode/bridge/vlan tail is v0.4.0; old 4-field
/// entries parse as NAT.
pub fn render_nics(nics: &[NicDef]) -> String {
    nics.iter()
        .map(|n| {
            let fwds = n
                .forwards
                .iter()
                .map(|f| format!("{}:{}:{}", f.proto, f.host_port, f.guest_port))
                .collect::<Vec<_>>()
                .join("+");
            format!(
                "{}|{}|{}|{}|{}|{}|{}",
                n.model,
                n.mac,
                bool01(n.connected),
                fwds,
                if n.mode.is_empty() { "nat" } else { &n.mode },
                n.bridge,
                n.vlan
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// pci_passthrough=addr|romfile|x_vga(0/1) joined by ';'.
pub fn render_pci(list: &[PciDef]) -> String {
    list.iter()
        .map(|d| format!("{}|{}|{}", d.addr, d.romfile, bool01(d.x_vga)))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_pci(text: &str) -> Result<Vec<PciDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        let f: Vec<&str> = part.split('|').collect();
        let (addr, romfile, x_vga) = match f.as_slice() {
            [a] => (*a, "", false),
            [a, r] => (*a, *r, false),
            [a, r, x] => (
                *a,
                *r,
                parse_bool_token(x)
                    .ok_or_else(|| format!("PCIパススルーのx_vga値が不正です: {x}"))?,
            ),
            _ => return Err(format!("PCIパススルー定義が不正です: {part}")),
        };
        out.push(PciDef {
            addr: addr.trim().to_lowercase(),
            romfile: romfile.trim().to_string(),
            x_vga,
        });
    }
    Ok(out)
}

/// bridges=name|uplink|ip_mode|ip|mask|gateway|dns|dhcp_server(0/1)
/// joined by ';' (host section).
pub fn render_bridges(list: &[crate::settings::BridgeDef]) -> String {
    list.iter()
        .map(|b| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                b.name,
                b.uplink,
                b.ip_mode,
                b.ip,
                b.mask,
                b.gateway,
                b.dns,
                bool01(b.dhcp_server)
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_bridges(text: &str) -> Vec<crate::settings::BridgeDef> {
    parse_bridges_strict(text).unwrap_or_default()
}

pub fn parse_bridges_strict(text: &str) -> Result<Vec<crate::settings::BridgeDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        let f: Vec<&str> = part.split('|').collect();
        if f.len() != 8 {
            return Err(format!(
                "ブリッジ定義の書式が不正です: {part}（name|uplink|ip_mode|ip|mask|gateway|dns|dhcp_server）"
            ));
        }
        let get = |i: usize| f.get(i).map(|v| v.trim().to_string()).unwrap_or_default();
        out.push(crate::settings::BridgeDef {
            name: get(0),
            uplink: get(1),
            ip_mode: get(2),
            ip: get(3),
            mask: if get(4).is_empty() {
                "255.255.255.0".into()
            } else {
                get(4)
            },
            gateway: get(5),
            dns: get(6),
            dhcp_server: parse_bool_token(&get(7))
                .ok_or_else(|| format!("ブリッジのdhcp_server値が不正です: {}", get(7)))?,
        });
    }
    Ok(out)
}

/// nic_roles=mac|role;... (host section, v0.6.0). Role is
/// mgmt|vm|both|unused, keyed by MAC so it follows the NIC
/// across reboots/interface renames.
pub fn render_nic_roles(list: &[crate::settings::NicRoleDef]) -> String {
    list.iter()
        .map(|r| format!("{}|{}", r.mac.to_lowercase(), r.role))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_nic_roles_strict(
    text: &str,
) -> Result<Vec<crate::settings::NicRoleDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        let f: Vec<&str> = part.split('|').collect();
        if f.len() != 2 {
            return Err(format!(
                "NIC役割定義の書式が不正です: {part}（mac|role）"
            ));
        }
        let mac = f[0].trim().to_lowercase();
        let role = f[1].trim().to_string();
        if !crate::settings::valid_mac(&mac) {
            return Err(format!("NIC役割のMACアドレスが不正です: {mac}"));
        }
        if !matches!(role.as_str(), "mgmt" | "vm" | "both" | "unused") {
            return Err(format!("NIC役割が不正です: {role}"));
        }
        out.push(crate::settings::NicRoleDef { mac, role });
    }
    Ok(out)
}

/// Strict boolean token for config encodings: anything else is a
/// parse error, never a silent false.
pub fn parse_bool_token(v: &str) -> Option<bool> {
    match v.trim() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

pub fn parse_nics(text: &str) -> Result<Vec<NicDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let fields: Vec<&str> = part.split('|').collect();
        let (model, mac, connected, fwds, mode, bridge, vlan) = match fields.as_slice() {
            [model, mac, connected, fwds] => (*model, *mac, *connected, *fwds, "nat", "", "0"),
            [model, mac, connected, fwds, mode, bridge, vlan] => {
                (*model, *mac, *connected, *fwds, *mode, *bridge, *vlan)
            }
            _ => {
                return Err(format!(
                    "NIC定義の書式が不正です: {part}（例 virtio||1|tcp:8080:80）"
                ))
            }
        };
        out.push(NicDef {
            model: model.to_string(),
            mac: mac.to_string(),
            connected: parse_bool_token(connected)
                .ok_or_else(|| format!("NICのconnected値が不正です: {connected}"))?,
            forwards: parse_forwards(&fwds.replace('+', ","))?,
            mode: if mode.is_empty() {
                "nat".into()
            } else {
                mode.to_string()
            },
            bridge: bridge.to_string(),
            // A malformed VLAN must never silently become untagged.
            vlan: vlan
                .trim()
                .parse()
                .map_err(|_| format!("NICのVLAN IDが不正です: {vlan}"))?,
        });
    }
    Ok(out)
}

/// serials=backend|target joined by ';' (target may contain ':'
/// and '/' but never '|' or ';' - validation enforces that).
pub fn render_serials(serials: &[SerialDef]) -> String {
    serials
        .iter()
        .map(|s| format!("{}|{}", s.backend, s.target))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_serials(text: &str) -> Result<Vec<SerialDef>, String> {
    let mut out = Vec::new();
    for part in text.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (backend, target) = match part.split_once('|') {
            Some((b, t)) => (b.trim().to_string(), t.trim().to_string()),
            None => (part.to_string(), String::new()),
        };
        out.push(SerialDef { backend, target });
    }
    Ok(out)
}

/// floppies=image|write_protect(0/1) joined by ';'. An empty image
/// keeps the (empty) drive present.
pub fn render_floppies(floppies: &[FloppyDef]) -> String {
    floppies
        .iter()
        .map(|f| format!("{}|{}", f.image, bool01(f.write_protect)))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_floppies(text: &str) -> Result<Vec<FloppyDef>, String> {
    let mut out = Vec::new();
    if text.trim().is_empty() {
        return Ok(out);
    }
    for part in text.split(';') {
        let part = part.trim();
        if part.is_empty() {
            // An empty slot is an empty drive at this position;
            // dropping it would shift A:/B: identity.
            out.push(FloppyDef {
                image: String::new(),
                write_protect: false,
            });
            continue;
        }
        let (image, wp) = match part.split_once('|') {
            Some((i, w)) => (
                i.trim().to_string(),
                parse_bool_token(w)
                    .ok_or_else(|| format!("フロッピーのwrite_protect値が不正です: {w}"))?,
            ),
            None => (part.to_string(), false),
        };
        out.push(FloppyDef {
            image,
            write_protect: wp,
        });
    }
    Ok(out)
}

/// Result of a strict config parse: the config plus every problem
/// found (with line numbers) and every field that had to be
/// defaulted. Import rejects on any error; boot logs both lists
/// and falls back to the .bak last-good copy on errors.
pub struct ConfigReport {
    pub config: Config,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

const HOST_KEYS: &[&str] = &[
    "hostname",
    "web_port",
    "https_port",
    "governor",
    "bridges",
    "backup_keep",
    "backup_schedule",
    "alert_disk_pct",
    "alert_temp_c",
    "nic_roles",
    // Operations set (v0.12.0, ops2 render_pairs).
    "notify_enabled",
    "notify_webhook_url",
    "notify_webhook_format",
    "notify_webhook_auth",
    "notify_smtp_host",
    "notify_smtp_port",
    "notify_smtp_security",
    "notify_smtp_user",
    "notify_smtp_password",
    "notify_smtp_from",
    "notify_smtp_to",
    "notify_events",
    "notify_min_level",
    "notify_cooldown_secs",
    "extbackup_enabled",
    "extbackup_mode",
    "extbackup_device",
    "extbackup_dir",
    "extbackup_subdir",
    "extbackup_keep",
    "extbackup_after_backup",
    "extbackup_include_config",
    "history_enabled",
    "history_interval_secs",
    "history_keep_days",
    "setup_ack_kvm_tcg",
    "pools",
    "peers",
    "replicas",
];
const VM_KEYS: &[&str] = &[
    "name",
    "vcpu",
    "ram_mib",
    "disk_gib",
    "firmware",
    "disk_bus",
    "nic_model",
    "iso",
    "boot",
    "autostart",
    "forwards",
    "created",
    "cpu_model",
    "sockets",
    "cores",
    "threads",
    "balloon",
    "disks",
    "boot_disk",
    "cdroms",
    "nics",
    "video",
    "vram_mib",
    "vnc_enabled",
    "vnc_external",
    "vnc_bind",
    "vnc_accounts",
    "vnc_password",
    "sound",
    "usb",
    "rtc_base",
    "hpet",
    "boot_order",
    "boot_menu",
    "boot_delay_secs",
    "autostart_order",
    "autostart_delay_secs",
    "guest_os",
    "notes",
    "serials",
    "floppies",
    "audio_backend",
    "audio_device",
    "usb_passthrough",
    "low_latency",
    "cpu_pin",
    "sched",
    "mem_prealloc",
    "hugepages",
    "iothread",
    "vhost_net",
    "disk_aio",
    "machine",
    "arch",
    "nested_virt",
    "hv_enlighten",
    "pci_passthrough",
    "pci_acs_ack",
    "watchdog",
    "watchdog_max_retries",
    "watchdog_backoff_secs",
    "watchdog_health",
    "watchdog_health_port",
    "wol",
    "kernel",
    "initrd",
    "kernel_append",
    "icount",
    "parallel",
    "towns_rom",
    "secure_boot",
    "tpm",
    "fw_rules",
    "retro_cart",
    "pool",
    "spice_enabled",
    "spice_external",
    "spice_password",
    "migrated_to",
];
const TEMPLATE_KEYS: &[&str] = &["name", "file", "virtual_gib", "created"];
/// Detailed keys whose absence means a legacy (v0.1.0) definition
/// was rebuilt from mirrors/defaults; reported as warnings.
const VM_DETAILED_KEYS: &[&str] = &[
    "cpu_model",
    "sockets",
    "cores",
    "threads",
    "disks",
    "nics",
    "video",
    "machine",
];

pub fn parse_config(text: &str) -> Config {
    parse_config_report(text).config
}

pub fn parse_config_report(text: &str) -> ConfigReport {
    let mut cfg = Config::default();
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    enum Section {
        Host,
        Vm(usize),
        Template(usize),
        None,
    }
    let mut section = Section::None;
    let mut seen_host = false;
    let mut seen_keys: HashSet<String> = HashSet::new();
    // Per-VM keys present, for defaulted-field warnings.
    let mut vm_keys: Vec<HashSet<String>> = Vec::new();
    // [host] operations pairs (v0.12.0) are collected raw and
    // parsed as units after the loop (ops2::parse_pairs).
    let mut host_ops: HashMap<String, String> = HashMap::new();
    for (lineno, raw) in text.lines().enumerate() {
        let lineno = lineno + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                errors.push(format!("{lineno}行目: セクション見出しが不正です: {line}"));
                section = Section::None;
                continue;
            }
            let inner = line[1..line.len() - 1].trim();
            seen_keys.clear();
            if inner == "host" {
                if seen_host {
                    errors.push(format!("{lineno}行目: [host] セクションが重複しています"));
                }
                seen_host = true;
                section = Section::Host;
            } else if let Some(id_text) = inner.strip_prefix("vm ") {
                match id_text.trim().parse::<u32>() {
                    Ok(id) => {
                        if cfg.vms.iter().any(|v| v.id == id) {
                            errors.push(format!(
                                "{lineno}行目: VM {id} のセクションが重複しています"
                            ));
                            section = Section::None;
                            continue;
                        }
                        // Start from the v0.2.0 defaults, but clear the
                        // detailed vecs/topology so that a v0.1.0 config
                        // (legacy keys only) is rebuilt from its mirrors
                        // by normalize(); new keys below refill them.
                        let mut vm = new_default(id, &format!("vm{id}"));
                        vm.vcpu = 1;
                        vm.sockets = 0;
                        vm.cores = 0;
                        vm.threads = 0;
                        vm.ram_mib = 512;
                        vm.disk_gib = 8;
                        vm.disks.clear();
                        vm.cdroms.clear();
                        vm.nics.clear();
                        vm.boot_order.clear();
                        cfg.vms.push(vm);
                        vm_keys.push(HashSet::new());
                        section = Section::Vm(cfg.vms.len() - 1);
                    }
                    Err(_) => {
                        errors.push(format!("{lineno}行目: VM IDが不正です: [{inner}]"));
                        section = Section::None;
                    }
                }
            } else if let Some(slug) = inner.strip_prefix("template ") {
                let slug = slug.trim().to_string();
                if !valid_slug(&slug) {
                    errors.push(format!(
                        "{lineno}行目: テンプレートIDが不正です: {slug}（小文字英数字・-・_のみ48文字以内）"
                    ));
                    section = Section::None;
                    continue;
                }
                if cfg.templates.iter().any(|t| t.slug == slug) {
                    errors.push(format!(
                        "{lineno}行目: テンプレート {slug} のセクションが重複しています"
                    ));
                    section = Section::None;
                    continue;
                }
                cfg.templates.push(TemplateDef {
                    name: slug.clone(),
                    file: format!("{slug}.qcow2"),
                    slug,
                    virtual_gib: 0,
                    created: 0,
                });
                section = Section::Template(cfg.templates.len() - 1);
            } else {
                errors.push(format!("{lineno}行目: 不明なセクションです: [{inner}]"));
                section = Section::None;
            }
            continue;
        }
        let Some((key, raw_value)) = line.split_once('=') else {
            errors.push(format!(
                "{lineno}行目: key=value 形式ではありません: {line}"
            ));
            continue;
        };
        let (key, value) = (key.trim(), raw_value.trim());
        let known: &[&str] = match section {
            Section::Host => HOST_KEYS,
            Section::Vm(_) => VM_KEYS,
            Section::Template(_) => TEMPLATE_KEYS,
            Section::None => {
                errors.push(format!(
                    "{lineno}行目: セクションの外にキーがあります: {key}"
                ));
                continue;
            }
        };
        if !known.contains(&key) {
            errors.push(format!("{lineno}行目: 不明なキーです: {key}"));
            continue;
        }
        if !seen_keys.insert(key.to_string()) {
            errors.push(format!("{lineno}行目: キーが重複しています: {key}"));
            continue;
        }
        if let Section::Vm(i) = section {
            if let Some(set) = vm_keys.get_mut(i) {
                set.insert(key.to_string());
            }
        }
        // Typed field parsers: failures are errors with line
        // numbers, never silent defaults.
        macro_rules! num {
            ($ty:ty) => {
                match value.parse::<$ty>() {
                    Ok(v) => v,
                    Err(_) => {
                        errors.push(format!(
                            "{lineno}行目: {key} の値が不正です: {value}"
                        ));
                        continue;
                    }
                }
            };
        }
        macro_rules! boolean {
            () => {
                match parse_bool_token(value) {
                    Some(v) => v,
                    None => {
                        errors.push(format!(
                            "{lineno}行目: {key} の値が不正です: {value}（0/1）"
                        ));
                        continue;
                    }
                }
            };
        }
        macro_rules! parsed {
            ($expr:expr) => {
                match $expr {
                    Ok(v) => v,
                    Err(e) => {
                        errors.push(format!("{lineno}行目: {key}: {e}"));
                        continue;
                    }
                }
            };
        }
        match section {
            Section::Host => match key {
                "hostname" => cfg.host.hostname = value.to_string(),
                "web_port" => cfg.host.web_port = num!(u16),
                "https_port" => cfg.host.https_port = num!(u16),
                "governor" => cfg.host.governor = value.to_string(),
                "bridges" => cfg.host.bridges = parsed!(parse_bridges_strict(value)),
                "backup_keep" => cfg.host.backup_keep = num!(u32),
                "backup_schedule" => cfg.host.backup_schedule = value.to_string(),
                "alert_disk_pct" => cfg.host.alert_disk_pct = num!(u32),
                "alert_temp_c" => cfg.host.alert_temp_c = num!(u32),
                "nic_roles" => cfg.host.nic_roles = parsed!(parse_nic_roles_strict(value)),
                "setup_ack_kvm_tcg" => cfg.host.setup_ack_kvm_tcg = boolean!(),
                "pools" => cfg.host.pools = parsed!(crate::pool::parse_pools(value)),
                "peers" => cfg.host.peers = parsed!(crate::migrate::parse_peers(value)),
                "replicas" => {
                    cfg.host.replicas = parsed!(crate::migrate::parse_replicas(value))
                }
                k if k.starts_with("notify_")
                    || k.starts_with("extbackup_")
                    || k.starts_with("history_") =>
                {
                    host_ops.insert(k.to_string(), value.to_string());
                }
                _ => {}
            },
            Section::Vm(i) => {
                let vm = &mut cfg.vms[i];
                match key {
                    "name" => vm.name = value.to_string(),
                    "vcpu" => vm.vcpu = num!(u32),
                    "ram_mib" => vm.ram_mib = num!(u32),
                    "disk_gib" => vm.disk_gib = num!(u32),
                    "firmware" => vm.firmware = value.to_string(),
                    "disk_bus" => vm.disk_bus = value.to_string(),
                    "nic_model" => vm.nic_model = value.to_string(),
                    "iso" => vm.iso = value.to_string(),
                    "boot" => vm.boot = value.to_string(),
                    "autostart" => vm.autostart = boolean!(),
                    "forwards" => vm.forwards = parsed!(parse_forwards(value)),
                    "created" => vm.created = num!(i64),
                    "cpu_model" => vm.cpu_model = value.to_string(),
                    "sockets" => vm.sockets = num!(u32),
                    "cores" => vm.cores = num!(u32),
                    "threads" => vm.threads = num!(u32),
                    "balloon" => vm.balloon = boolean!(),
                    "disks" => vm.disks = parsed!(parse_disks(value)),
                    "boot_disk" => vm.boot_disk = num!(u32),
                    "cdroms" => {
                        // Preserve empty slots (audit C-M3):
                        // ",tools.iso" is unit0 empty + unit1
                        // tools.iso; dropping empties shifted the
                        // media to unit0 on reload.
                        vm.cdroms = if value.trim().is_empty() {
                            Vec::new()
                        } else {
                            value
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .collect()
                        }
                    }
                    "nics" => vm.nics = parsed!(parse_nics(value)),
                    "video" => vm.video = value.to_string(),
                    "vram_mib" => vm.vram_mib = num!(u32),
                    "vnc_enabled" => vm.vnc_enabled = boolean!(),
                    "vnc_external" => vm.vnc_external = boolean!(),
                    "vnc_bind" => vm.vnc_bind = value.to_string(),
                    "vnc_accounts" => {
                        vm.vnc_accounts = value
                            .split(',')
                            .map(|n| n.trim().to_string())
                            .filter(|n| !n.is_empty())
                            .collect()
                    }
                    "vnc_password" => vm.vnc_password = value.to_string(),
                    "sound" => vm.sound = value.to_string(),
                    "usb" => vm.usb = value.to_string(),
                    "rtc_base" => vm.rtc_base = value.to_string(),
                    "hpet" => vm.hpet = boolean!(),
                    "boot_order" => vm.boot_order = value.to_string(),
                    "boot_menu" => vm.boot_menu = boolean!(),
                    "boot_delay_secs" => vm.boot_delay_secs = num!(u32),
                    "autostart_order" => vm.autostart_order = num!(u32),
                    "autostart_delay_secs" => vm.autostart_delay_secs = num!(u32),
                    "guest_os" => vm.guest_os = value.to_string(),
                    // notes may contain '=' (split_once keeps it) and
                    // leading spaces; keep the raw value untrimmed.
                    "notes" => vm.notes = raw_value.to_string(),
                    "serials" => vm.serials = parsed!(parse_serials(value)),
                    "floppies" => vm.floppies = parsed!(parse_floppies(value)),
                    "audio_backend" => vm.audio_backend = value.to_string(),
                    "audio_device" => vm.audio_device = value.to_string(),
                    "usb_passthrough" => {
                        vm.usb_passthrough = value
                            .split(',')
                            .map(|u| u.trim().to_string())
                            .filter(|u| !u.is_empty())
                            .collect()
                    }
                    "low_latency" => vm.low_latency = boolean!(),
                    "cpu_pin" => vm.cpu_pin = value.to_string(),
                    "sched" => vm.sched = value.to_string(),
                    "mem_prealloc" => vm.mem_prealloc = boolean!(),
                    "hugepages" => vm.hugepages = boolean!(),
                    "iothread" => vm.iothread = boolean!(),
                    "vhost_net" => vm.vhost_net = boolean!(),
                    "disk_aio" => vm.disk_aio = value.to_string(),
                    "machine" => vm.machine = value.to_string(),
                    "arch" => vm.arch = value.to_string(),
                    "nested_virt" => vm.nested_virt = boolean!(),
                    "hv_enlighten" => vm.hv_enlighten = value.to_string(),
                    "pci_passthrough" => vm.pci_passthrough = parsed!(parse_pci(value)),
                    "pci_acs_ack" => vm.pci_acs_ack = boolean!(),
                    "watchdog" => vm.watchdog = boolean!(),
                    "watchdog_max_retries" => vm.watchdog_max_retries = num!(u32),
                    "watchdog_backoff_secs" => vm.watchdog_backoff_secs = num!(u32),
                    "watchdog_health" => vm.watchdog_health = value.to_string(),
                    "watchdog_health_port" => vm.watchdog_health_port = num!(u16),
                    "wol" => vm.wol = boolean!(),
                    "kernel" => vm.kernel = value.to_string(),
                    "initrd" => vm.initrd = value.to_string(),
                    // append may contain '=' and spaces; keep raw.
                    "kernel_append" => vm.kernel_append = raw_value.trim().to_string(),
                    "icount" => vm.icount = value.to_string(),
                    "parallel" => vm.parallel = value.to_string(),
                    "towns_rom" => vm.towns_rom = value.to_string(),
                    "secure_boot" => vm.secure_boot = boolean!(),
                    "tpm" => vm.tpm = value.to_string(),
                    "fw_rules" => {
                        vm.fw_rules = parsed!(crate::ops2::parse_fw_rules(value))
                    }
                    "retro_cart" => vm.retro_cart = value.to_string(),
                    "pool" => vm.pool = value.to_string(),
                    "spice_enabled" => vm.spice_enabled = boolean!(),
                    "spice_external" => vm.spice_external = boolean!(),
                    "spice_password" => vm.spice_password = value.to_string(),
                    "migrated_to" => vm.migrated_to = value.to_string(),
                    _ => {}
                }
            }
            Section::Template(i) => {
                let t = &mut cfg.templates[i];
                match key {
                    "name" => t.name = value.to_string(),
                    "file" => t.file = value.to_string(),
                    "virtual_gib" => t.virtual_gib = num!(u32),
                    "created" => t.created = num!(i64),
                    _ => {}
                }
            }
            Section::None => {}
        }
    }
    // Operations pairs parse as units; a bad value is a config
    // error (never a silent default), same as typed fields.
    {
        let get = |k: &str| host_ops.get(k).cloned();
        match crate::ops2::NotifyConfig::parse_pairs(&get) {
            Ok(v) => cfg.host.notify = v,
            Err(e) => errors.push(format!("[host] notify: {e}")),
        }
        match crate::ops2::ExtBackupConfig::parse_pairs(&get) {
            Ok(v) => cfg.host.ext_backup = v,
            Err(e) => errors.push(format!("[host] extbackup: {e}")),
        }
        match crate::ops2::HistoryConfig::parse_pairs(&get) {
            Ok(v) => cfg.host.history = v,
            Err(e) => errors.push(format!("[host] history: {e}")),
        }
    }
    for (i, vm) in cfg.vms.iter().enumerate() {
        let present = vm_keys.get(i).cloned().unwrap_or_default();
        let missing: Vec<&str> = VM_DETAILED_KEYS
            .iter()
            .copied()
            .filter(|k| !present.contains(*k))
            .collect();
        if !missing.is_empty() {
            warnings.push(format!(
                "VM {}: 詳細キーが無いためデフォルト/旧形式から補完しました: {}",
                vm.id,
                missing.join(", ")
            ));
        }
        if !present.contains("name") {
            warnings.push(format!(
                "VM {}: name が無いため vm{} としました",
                vm.id, vm.id
            ));
        }
    }
    // Template identity is canonical: file must be {slug}.qcow2
    // under templates/. Anything else (path traversal included)
    // is an error and the template is dropped, never followed.
    let mut kept_templates = Vec::new();
    for t in cfg.templates.drain(..) {
        let mut ok = true;
        if !valid_vm_name(&t.name) {
            errors.push(format!(
                "テンプレート {}: 名前が不正です: {:?}",
                t.slug, t.name
            ));
            ok = false;
        }
        if t.file != format!("{}.qcow2", t.slug) {
            errors.push(format!(
                "テンプレート {}: file は {}.qcow2 でなければなりません（現在: {}）",
                t.slug, t.slug, t.file
            ));
            ok = false;
        }
        if t.virtual_gib > 4096 {
            errors.push(format!(
                "テンプレート {}: virtual_gib が大きすぎます: {}",
                t.slug, t.virtual_gib
            ));
            ok = false;
        }
        if t.created < 0 {
            errors.push(format!("テンプレート {}: created が不正です", t.slug));
            ok = false;
        }
        if ok {
            kept_templates.push(t);
        }
    }
    cfg.templates = kept_templates;
    for vm in &mut cfg.vms {
        vm.normalize();
    }
    ConfigReport {
        config: cfg,
        errors,
        warnings,
    }
}
thread_local! {
    static CONFIG_SOURCE: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
}

/// Tag the next config saves on this thread with their origin
/// ("web" / "gui" / "import" / "restore" / "update") for the
/// config-history entries (v0.5.0).
pub fn set_config_source(source: &str) {
    CONFIG_SOURCE.with(|c| *c.borrow_mut() = source.to_string());
}

pub fn config_source() -> String {
    CONFIG_SOURCE.with(|c| {
        let v = c.borrow().clone();
        if v.is_empty() {
            "system".to_string()
        } else {
            v
        }
    })
}

/// Persist the config atomically. Before replacing, the current
/// file becomes the last-good .bak when it parses cleanly; a
/// corrupt current file is copied aside (.corrupt-<unix>) and
/// never silently destroyed, and .bak is left untouched.
fn save_config(data_dir: &Path, cfg: &Config) -> Result<(), String> {
    let path = config_path(data_dir);
    std::fs::create_dir_all(data_dir).map_err(|e| format!("dataフォルダ作成失敗: {e}"))?;
    // The actual previous content, captured before replacement:
    // history must record this, not whatever .bak happens to hold
    // (audit v0.5.3 A-M12: a corrupt current file left .bak stale
    // and history recorded the stale snapshot).
    let previous_content = std::fs::read_to_string(&path).ok();
    if let Some(existing) = &previous_content {
        let existing = existing.clone();
        let report = parse_config_report(&existing);
        if report.errors.is_empty() {
            let bak_tmp = unique_tmp_path(data_dir, "yadoos.conf.bak");
            write_file_synced(&bak_tmp, existing.as_bytes())?;
            std::fs::rename(&bak_tmp, config_bak_path(data_dir))
                .map_err(|e| format!("設定バックアップ置換失敗: {e}"))?;
        } else {
            let preserved = data_dir.join(format!(
                "{}.corrupt-{}",
                crate::brand::CONFIG_FILE,
                crate::state::unix_now()
            ));
            if !preserved.exists() {
                write_file_synced(&preserved, existing.as_bytes())?;
                crate::state::log_line(format!(
                    "[config] 破損した設定ファイルを {} に保全しました",
                    preserved.display()
                ));
            }
        }
    }
    let tmp = unique_tmp_path(data_dir, "yadoos.conf");
    let rendered = render_config(cfg);
    if let Err(e) = write_file_synced(&tmp, rendered.as_bytes()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("設定置換失敗: {e}"));
    }
    sync_dir(data_dir);
    crate::sys::sync_disks();
    set_config_degraded(None);
    // Config history (v0.5.0): snapshot the actual previous
    // content so any save can be rolled back. History failure
    // never fails the save itself.
    if let Some(prev) = &previous_content {
        if prev != &rendered {
            crate::ops::record_config_history(data_dir, prev, &rendered, &config_source());
        }
    }
    Ok(())
}

/// Clone-mutate-save-swap: run `mutate` on a clone of the live
/// config, save the clone, and only then swap it in. A save
/// failure leaves the live config exactly as it was.
/// Serializes every config mutation (clone-save-swap and the
/// create/edit final commit) so concurrent writers cannot lose
/// each other's changes. Lock order: this, then manager.
pub fn config_write_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn save_config_mutated<F>(mutate: F) -> Result<Config, String>
where
    F: FnOnce(&mut Config) -> Result<(), String>,
{
    let _write_guard = config_write_lock().lock().unwrap();
    let (data_dir, mut next) = {
        let mgr = manager().lock().unwrap();
        (mgr.data_dir.clone(), mgr.config.clone())
    };
    mutate(&mut next)?;
    save_config(&data_dir, &next)?;
    {
        let mut mgr = manager().lock().unwrap();
        mgr.config = next.clone();
    }
    // Per-VM firewall follows every config save (v0.12.0).
    apply_vm_firewall_async();
    Ok(next)
}

/// Apply the per-VM firewall (v0.12.0) from the live config.
/// Default-accept tables; empty rules = historical behaviour.
/// Never call with the manager lock held (config_snapshot
/// locks it). Failure is logged, never fatal to the caller:
/// the management-plane firewall is a separate table and is
/// unaffected either way.
pub fn apply_vm_firewall_all() -> Result<String, String> {
    let by_vm: HashMap<u32, Vec<crate::ops2::VmFwRule>> = config_snapshot()
        .vms
        .into_iter()
        .map(|v| (v.id, v.fw_rules))
        .collect();
    crate::ops2::apply_vm_firewall(&by_vm)
}

/// Fire-and-forget VM firewall apply (config save path: a
/// slow nft must not stall the save, and a failure must not
/// fail it — the config is already persisted).
pub fn apply_vm_firewall_async() {
    std::thread::spawn(|| match apply_vm_firewall_all() {
        // Reconcile/config-save paths call this often; an
        // unchanged ruleset must not spam the log.
        Ok(msg) if msg.contains("変更なし") => {}
        Ok(msg) => crate::state::log_line(format!("[vmfw] {msg}")),
        Err(e) => crate::state::log_line(format!("[vmfw] 適用失敗: {e}")),
    });
}

pub fn update_host_settings(_data_dir: &Path, host: Settings) -> Result<(), String> {
    save_config_mutated(|cfg| {
        cfg.host = host;
        Ok(())
    })?;
    Ok(())
}

// ------------------------------------------------------------ manager ----

pub struct Running {
    child: Child,
    qmp_path: PathBuf,
    pub started: i64,
    pub accel: String, // "kvm" | "tcg"
    pub pinned_cores: Vec<usize>,
    pub vcpu_tids: Vec<u32>,
    /// Actual VNC bind address chosen at start ("" = VNC off).
    pub vnc_bind: String,
    /// FM TOWNS RFB bridge stop flag (None for QEMU VMs).
    pub towns_stop: Option<Arc<AtomicBool>>,
    /// Helper processes supervised with the VM (v0.12.0:
    /// PC-98 Xvfb + x11vnc). Killed when the VM stops/reaps.
    pub extra_children: Vec<Child>,
    /// swtpm process for TPM VMs (v0.12.0); stopped on reap.
    pub swtpm: Option<crate::secboot::SwtpmHandle>,
}

pub struct Manager {
    pub data_dir: PathBuf,
    pub config: Config,
    running: HashMap<u32, Running>,
    /// Per-VM transitional operation in flight ("starting",
    /// "stopping", "editing", "deleting", "creating",
    /// "snapshot", ...). Claimed atomically before any work;
    /// a second operation on the same VM is rejected, so
    /// start/edit/delete/snapshot can never interleave. The
    /// creating/cloning claim also reserves the ID.
    transitional: HashMap<u32, String>,
    /// Named non-VM resources in flight ("template:<slug>",
    /// "media:<name>", "floppy:<name>", "host").
    busy: HashSet<String>,
    /// Global maintenance operation (installer / update /
    /// power / config import): single-flight, blocks VM start
    /// and creation, cancels autostart. (token, description)
    maintenance: Option<(u64, String)>,
    /// Operator acknowledged that /data is RAM-only this boot.
    ram_acknowledged: bool,
    /// Watchdog runtime state per VM (v0.5.0).
    watchdog: HashMap<u32, WatchdogState>,
    /// QEMU exits observed by reap_locked, consumed by the
    /// watchdog monitor thread: (id, status text, clean exit).
    exited: Vec<(u32, String, bool)>,
    /// Runtime CD media per running VM (hot-swap state; index =
    /// drive unit, "" = empty). Seeded from def.cdroms at start.
    cd_media: HashMap<u32, Vec<String>>,
}

/// Watchdog runtime state (not persisted; policy is in VmDef).
#[derive(Clone, Debug, Default)]
pub struct WatchdogState {
    pub intentional_stop: bool,
    pub retries: u32,
    pub total_restarts: u32,
    pub next_retry_unix: i64,
    pub last_crash_unix: i64,
    pub last_exit: String,
    pub given_up: bool,
    pub health_fails: u32,
    pub running_since: i64,
}

// ---------------------------------------------------- operation guards ----

/// RAII claim on one VM's transitional state; released on drop
/// (including panic unwind).
pub struct VmOpGuard {
    id: u32,
}
impl Drop for VmOpGuard {
    fn drop(&mut self) {
        if let Ok(mut mgr) = manager().lock() {
            mgr.transitional.remove(&self.id);
        }
    }
}

/// RAII claim on a named resource.
pub struct KeyGuard {
    key: String,
}
impl Drop for KeyGuard {
    fn drop(&mut self) {
        if let Ok(mut mgr) = manager().lock() {
            mgr.busy.remove(&self.key);
        }
    }
}

/// RAII global maintenance claim.
pub struct MaintenanceGuard {
    token: u64,
}
impl Drop for MaintenanceGuard {
    fn drop(&mut self) {
        if let Ok(mut mgr) = manager().lock() {
            if mgr.maintenance.as_ref().map(|(t, _)| *t) == Some(self.token) {
                mgr.maintenance = None;
            }
        }
    }
}

const STOP_OPS: &[&str] = &["stopping", "shutdown", "reboot", "pause", "resume"];

/// Claim VM `id` for operation `op` atomically. Conflicting
/// in-flight operations and (for non-stop ops) an active
/// maintenance operation are rejected with the reason.
pub fn claim_vm(id: u32, op: &str) -> Result<VmOpGuard, String> {
    let mut mgr = manager().lock().unwrap();
    if let Some(current) = mgr.transitional.get(&id) {
        return Err(format!(
            "VM {id} は現在「{current}」の処理中です（完了を待ってください）"
        ));
    }
    if !STOP_OPS.contains(&op) {
        if let Some((_, what)) = &mgr.maintenance {
            return Err(format!(
                "現在「{what}」の処理中のため、VM {id} の操作はできません"
            ));
        }
    }
    mgr.transitional.insert(id, op.to_string());
    Ok(VmOpGuard { id })
}

pub fn claim_key(key: &str) -> Result<KeyGuard, String> {
    let mut mgr = manager().lock().unwrap();
    if let Some((_, what)) = &mgr.maintenance {
        return Err(format!("現在「{what}」の処理中のため操作できません"));
    }
    if !mgr.busy.insert(key.to_string()) {
        return Err(format!("{key} は現在処理中です（完了を待ってください）"));
    }
    Ok(KeyGuard {
        key: key.to_string(),
    })
}

/// Claim the global maintenance slot. Fails when another
/// maintenance operation is active, any VM operation is in
/// flight, or a named resource (backup/template/media/...) is
/// busy (audit v0.5.3 A-H1: backup was invisible here, so an
/// update/install/power action could run over a live backup).
pub fn claim_maintenance(what: &str) -> Result<MaintenanceGuard, String> {
    claim_maintenance_except(what, None)
}

/// As claim_maintenance, but one busy key held by the caller
/// itself does not block (config-backup restore holds "backup"
/// while importing the config under maintenance).
pub fn claim_maintenance_except(
    what: &str,
    exempt_busy: Option<&str>,
) -> Result<MaintenanceGuard, String> {
    static TOKEN: AtomicU64 = AtomicU64::new(1);
    let mut mgr = manager().lock().unwrap();
    if let Some((_, current)) = &mgr.maintenance {
        return Err(format!(
            "現在「{current}」の処理中です（同時に実行できません）"
        ));
    }
    if !mgr.transitional.is_empty() {
        let list: Vec<String> = mgr
            .transitional
            .iter()
            .map(|(id, op)| format!("VM {id}:{op}"))
            .collect();
        return Err(format!(
            "VM操作が処理中のため開始できません: {}",
            list.join(", ")
        ));
    }
    let busy: Vec<&String> = mgr
        .busy
        .iter()
        .filter(|k| Some(k.as_str()) != exempt_busy)
        .collect();
    if !busy.is_empty() {
        let list: Vec<String> = busy.iter().map(|k| k.to_string()).collect();
        return Err(format!(
            "処理中の作業があるため開始できません: {}（完了を待ってください）",
            list.join(", ")
        ));
    }
    let token = TOKEN.fetch_add(1, Ordering::Relaxed);
    mgr.maintenance = Some((token, what.to_string()));
    Ok(MaintenanceGuard { token })
}

/// Claim every media file a VM definition references (attached
/// disk sources + CD images) so delete_media cannot remove an
/// image out from under an in-flight create/edit/clone/backup
/// (audit v0.5.3 C-M4). Deduped; non-blocking.
pub fn claim_def_media(def: &VmDef) -> Result<Vec<KeyGuard>, String> {
    let mut names: Vec<String> = Vec::new();
    for disk in &def.disks {
        if disk.is_attached() && !names.contains(&disk.source) {
            names.push(disk.source.clone());
        }
    }
    for iso in &def.cdroms {
        if !iso.is_empty() && !names.contains(iso) {
            names.push(iso.clone());
        }
    }
    if !def.iso.is_empty() && !names.contains(&def.iso) {
        names.push(def.iso.clone());
    }
    if !def.towns_rom.is_empty() && !names.contains(&def.towns_rom) {
        names.push(def.towns_rom.clone());
    }
    if !def.retro_cart.is_empty() && !names.contains(&def.retro_cart) {
        names.push(def.retro_cart.clone());
    }
    for floppy in &def.floppies {
        if !floppy.image.is_empty() && !names.contains(&floppy.image) {
            names.push(floppy.image.clone());
        }
    }
    for name in [&def.kernel, &def.initrd] {
        if !name.is_empty() && !names.contains(name) {
            names.push(name.clone());
        }
    }
    let mut guards = Vec::new();
    for name in names {
        guards.push(claim_key(&format!("media:{name}"))?);
    }
    Ok(guards)
}

pub fn maintenance_active() -> Option<String> {
    manager()
        .lock()
        .unwrap()
        .maintenance
        .as_ref()
        .map(|(_, w)| w.clone())
}

/// Transitional operation currently claimed for a VM, if any.
pub fn transitional_op(id: u32) -> Option<String> {
    manager().lock().unwrap().transitional.get(&id).cloned()
}

/// RAM-fallback acknowledgement (A14): when /data is tmpfs,
/// creating a VM requires the operator to have acknowledged
/// that everything vanishes on reboot.
pub fn persistence_is_persistent() -> bool {
    *crate::state::shared().persistence_data.lock().unwrap()
}

pub fn live_mode() -> bool {
    *crate::state::shared().live_mode.lock().unwrap()
}

pub fn ram_fallback_acknowledged() -> bool {
    manager().lock().unwrap().ram_acknowledged
}

pub fn acknowledge_ram_fallback() {
    manager().lock().unwrap().ram_acknowledged = true;
    crate::state::log_line("[vm] RAMフォールバック（再起動で消える）を確認済みとして記録しました");
}

pub fn check_ram_ack() -> Result<(), String> {
    let persistent = *crate::state::shared().persistence_data.lock().unwrap();
    if persistent || ram_fallback_acknowledged() {
        return Ok(());
    }
    Err(
        "データパーティションが見つからずRAMで動作中です（作成したVM・設定は再起動で消えます）。警告を確認してから作成してください"
            .into(),
    )
}

static MANAGER: OnceLock<Mutex<Manager>> = OnceLock::new();

pub fn init(data_dir: PathBuf) {
    let config = load_config(&data_dir);
    for d in [
        "vms",
        "templates",
        "iso",
        "images",
        "floppy",
        "tmp",
        "roms",
        "backups",
        "config-history",
    ] {
        let _ = std::fs::create_dir_all(data_dir.join(d));
    }
    // Uploads in flight at shutdown are garbage; clear tmp/ so a
    // crashed upload never accumulates on the data partition.
    if let Ok(entries) = std::fs::read_dir(data_dir.join("tmp")) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let _ = MANAGER.set(Mutex::new(Manager {
        data_dir,
        config,
        running: HashMap::new(),
        transitional: HashMap::new(),
        busy: HashSet::new(),
        maintenance: None,
        ram_acknowledged: false,
        watchdog: HashMap::new(),
        exited: Vec::new(),
        cd_media: HashMap::new(),
    }));
    crate::ops::spawn_background();
}

pub fn manager() -> &'static Mutex<Manager> {
    MANAGER.get_or_init(|| {
        Mutex::new(Manager {
            data_dir: PathBuf::from("/data"),
            config: Config::default(),
            running: HashMap::new(),
            transitional: HashMap::new(),
            busy: HashSet::new(),
            maintenance: None,
            ram_acknowledged: false,
            watchdog: HashMap::new(),
            exited: Vec::new(),
            cd_media: HashMap::new(),
        })
    })
}

pub fn data_dir() -> PathBuf {
    manager().lock().unwrap().data_dir.clone()
}

pub fn config_snapshot() -> Config {
    let mut cfg = manager().lock().unwrap().config.clone();
    for vm in &mut cfg.vms {
        vm.normalize();
    }
    cfg
}

pub fn vm_dir(data_dir: &Path, id: u32) -> PathBuf {
    data_dir.join("vms").join(id.to_string())
}

pub fn disk_path(data_dir: &Path, id: u32) -> PathBuf {
    disk_path_for(data_dir, id, 0)
}

/// Disk 0 is disk.qcow2 (v0.1.0 name), disk 1 is disk2.qcow2, ...
pub fn disk_path_for(data_dir: &Path, id: u32, index: usize) -> PathBuf {
    disk_path_for_arch(data_dir, id, index, "x86_64")
}

/// FM TOWNS/X68000 own disks are raw .hd images (MAME cannot
/// open qcow2); PC-98 own disks are raw .img (DOSBox-X
/// IMGMOUNT rejects the .hd extension and expects an HDI
/// header in .hdi, while .img mounts as a plain raw HDD);
/// every other arch keeps qcow2.
pub fn disk_path_for_arch(data_dir: &Path, id: u32, index: usize, arch: &str) -> PathBuf {
    let ext = match arch {
        "pc98" => "img",
        _ if raw_own_disk(arch) => "hd",
        _ => "qcow2",
    };
    if index == 0 {
        vm_dir(data_dir, id).join(format!("disk.{ext}"))
    } else {
        vm_dir(data_dir, id).join(format!("disk{}.{ext}", index + 1))
    }
}

/// Why KVM is/isn't usable, specific enough to act on (v0.5.3:
/// real hardware showed VT-x/EPT + nested有効 yet KVM無効 with no
/// reason; /sys/module/kvm_intel exists from the kernel-cmdline
/// nested=1 parameter even when the module never loaded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvmProbe {
    Ready,
    NoVirtFlag,          // no vmx/svm in cpuinfo: BIOS disabled or old CPU
    ModuleNotLoaded(String), // vendor module load failed; detail = errno + kernel log
    DevKvmMissing,       // module loaded but /dev/kvm absent
    OpenFailed(i32),     // errno opening /dev/kvm
    ApiMismatch(i32, i32), // KVM_GET_API_VERSION value + errno (0 if none)
    CreateVmFailed(i32), // errno from KVM_CREATE_VM
}

impl KvmProbe {
    pub fn reason(&self) -> String {
        match self {
            KvmProbe::Ready => "有効".into(),
            KvmProbe::NoVirtFlag => {
                "無効（TCG）: CPUにVT-x/AMD-Vが見えません（BIOSで仮想化支援を有効化）".into()
            }
            KvmProbe::ModuleNotLoaded(detail) => {
                if detail.is_empty() {
                    "無効（TCG）: kvm_intel/kvm_amdモジュール未ロード（BIOSのVT-x設定を確認）"
                        .into()
                } else {
                    format!("無効（TCG）: KVMモジュール読み込み失敗: {detail}")
                }
            }
            KvmProbe::DevKvmMissing => "無効（TCG）: /dev/kvmがありません".into(),
            KvmProbe::OpenFailed(e) => format!("無効（TCG）: /dev/kvmを開けません（errno {e}）"),
            KvmProbe::ApiMismatch(v, e) => {
                if *e != 0 {
                    format!("無効（TCG）: KVM_GET_API_VERSION失敗 errno {e}（戻り値 {v}、12が必要）")
                } else {
                    format!("無効（TCG）: KVM API版 {v}（12が必要）")
                }
            }
            KvmProbe::CreateVmFailed(e) => {
                format!("無効（TCG）: KVM_CREATE_VM失敗（errno {e}。BIOS/他ハイパーバイザ占有を確認）")
            }
        }
    }
}

/// Pure classification from observed facts (unit-tested).
pub fn classify_kvm(
    virt_flag: bool,
    module_loaded: bool,
    dev_exists: bool,
    open_errno: Option<i32>,
    api: Option<i32>,
    create_errno: Option<i32>,
) -> KvmProbe {
    if !virt_flag {
        return KvmProbe::NoVirtFlag;
    }
    if !module_loaded {
        return KvmProbe::ModuleNotLoaded(String::new());
    }
    if !dev_exists {
        return KvmProbe::DevKvmMissing;
    }
    if let Some(e) = open_errno {
        return KvmProbe::OpenFailed(e);
    }
    match api {
        Some(12) => {}
        Some(v) => return KvmProbe::ApiMismatch(v, 0),
        None => return KvmProbe::ApiMismatch(-1, 0),
    }
    if let Some(e) = create_errno {
        return KvmProbe::CreateVmFailed(e);
    }
    KvmProbe::Ready
}

/// One row of the KVM condition checklist shown in host summary.
#[derive(Clone, Debug)]
pub struct KvmCheckRow {
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct KvmCheck {
    pub probe: KvmProbe,
    pub rows: Vec<KvmCheckRow>,
}


/// ioctl via the raw syscall instruction, bypassing the musl
/// variadic wrapper. v0.5.6 on real hardware (NS100Ti, vmx +
/// kvm_intel loaded + /dev/kvm present) reported API version -1
/// from `ioctl(fd, 0xAE00)` declared as (i32, u64, ...) with no
/// variadic argument: musl's ioctl is (int, int, ...) and reads
/// a va_arg the caller never passed, so the kernel got a garbage
/// third argument. KVM_GET_API_VERSION should ignore it, but the
/// probe must not depend on that. Returns (value, errno).
fn raw_ioctl(fd: i32, request: u64, arg: u64) -> (i32, i32) {
    let ret: i64;
    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") 16i64 => ret, // SYS_ioctl
            in("rdi") fd as i64,
            in("rsi") request,
            in("rdx") arg,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    if ret < 0 && ret >= -4095 {
        (-1, (-ret) as i32)
    } else {
        (ret as i32, 0)
    }
}

/// Full KVM condition check: vmx/svm flag -> vendor module load
/// (errno + kernel-log line on failure) -> /dev/kvm -> API ->
/// KVM_CREATE_VM. Live mode is identical to installed mode here:
/// same kernel, same modules in initramfs, devtmpfs /dev/kvm.
pub fn kvm_check() -> KvmCheck {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn close(fd: i32) -> i32;
    }
    let mut rows: Vec<KvmCheckRow> = Vec::new();
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let flag = |name: &str| {
        cpuinfo.lines().any(|l| {
            l.starts_with("flags") && l.split_whitespace().any(|f| f == name)
        })
    };
    let (vmx, svm) = (flag("vmx"), flag("svm"));
    let virt_flag = vmx || svm;
    rows.push(KvmCheckRow {
        label: "CPU仮想化フラグ (vmx/svm)".into(),
        ok: virt_flag,
        detail: if vmx {
            "vmx あり".into()
        } else if svm {
            "svm あり".into()
        } else {
            "なし（BIOSでVT-x/AMD-Vを有効化。フラグ自体はBIOS無効でも出る場合あり）".into()
        },
    });
    if !virt_flag {
        return KvmCheck {
            probe: KvmProbe::NoVirtFlag,
            rows,
        };
    }
    // Load only the matching vendor module (loading kvm_amd on
    // Intel just adds a confusing ENODEV to the log). Retry a
    // few times: early boot may race module autoload.
    let vendor_mod = if vmx { "kvm_intel" } else { "kvm_amd" };
    let module_loaded_now = || {
        std::fs::read_to_string("/proc/modules")
            .unwrap_or_default()
            .lines()
            .any(|l| l.starts_with(&format!("{vendor_mod} ")))
    };
    let mut load_detail = String::new();
    let mut module_loaded = module_loaded_now();
    for attempt in 0..3 {
        if module_loaded {
            break;
        }
        match crate::sys::load_module_named_result(vendor_mod) {
            Ok(()) => {}
            Err(e) => load_detail = e,
        }
        module_loaded = module_loaded_now();
        if !module_loaded && attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }
    if !module_loaded {
        let log_lines = crate::sys::kernel_log_kvm_lines();
        if !log_lines.is_empty() {
            if !load_detail.is_empty() {
                load_detail.push_str(" / ");
            }
            load_detail.push_str(&format!("カーネルログ: {}", log_lines.join(" | ")));
        }
        if load_detail.contains("disabled by bios") {
            load_detail.push_str(
                "（BIOSでVT-xが無効化/ロックされています。有効化して再起動してください）",
            );
        }
    }
    rows.push(KvmCheckRow {
        label: format!("{vendor_mod} モジュール"),
        ok: module_loaded,
        detail: if module_loaded {
            "ロード済み（依存 irqbypass 等も同梱）".into()
        } else {
            load_detail.clone()
        },
    });
    if !module_loaded {
        return KvmCheck {
            probe: KvmProbe::ModuleNotLoaded(load_detail),
            rows,
        };
    }
    // devtmpfs node may appear a beat after module init.
    let mut dev_exists = Path::new("/dev/kvm").exists();
    for _ in 0..10 {
        if dev_exists {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        dev_exists = Path::new("/dev/kvm").exists();
    }
    let dev_detail = match std::fs::metadata("/dev/kvm") {
        Ok(md) => {
            let rdev = md.rdev();
            // Linux dev_t encoding: major = (rdev>>8)&0xfff | (rdev>>32)&~0xfff
            let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
            let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
            format!(
                "あり（{} {major}:{minor} mode {:04o}{}）",
                if md.file_type().is_char_device() {
                    "char"
                } else {
                    "charデバイスではない!"
                },
                md.mode() & 0o7777,
                if major == 10 && minor == 232 {
                    ""
                } else {
                    "、10:232のはず"
                }
            )
        }
        Err(_) => "ありません（devtmpfs未作成）".into(),
    };
    rows.push(KvmCheckRow {
        label: "/dev/kvm".into(),
        ok: dev_exists,
        detail: dev_detail,
    });
    if !dev_exists {
        return KvmCheck {
            probe: KvmProbe::DevKvmMissing,
            rows,
        };
    }
    let file = match std::fs::OpenOptions::new().read(true).write(true).custom_flags(0o2000000 /* O_CLOEXEC */).open("/dev/kvm") {
        Ok(f) => f,
        Err(e) => {
            let errno = e.raw_os_error().unwrap_or(-1);
            rows.push(KvmCheckRow {
                label: "KVM_CREATE_VM".into(),
                ok: false,
                detail: format!("/dev/kvm open失敗 errno {errno}"),
            });
            return KvmCheck {
                probe: KvmProbe::OpenFailed(errno),
                rows,
            };
        }
    };
    let fd = file.as_raw_fd();
    // Explicit arg 0 via raw syscall (see raw_ioctl): never the
    // musl variadic wrapper with a missing argument.
    let (api, api_errno) = raw_ioctl(fd, 0xAE00, 0); // KVM_GET_API_VERSION
    if api != 12 {
        rows.push(KvmCheckRow {
            label: "KVM_CREATE_VM".into(),
            ok: false,
            detail: if api_errno != 0 {
                format!("KVM_GET_API_VERSION errno {api_errno}（戻り値 {api}、12が必要）。VM起動時はQEMUのaccel=kvm:tcgで実試行します")
            } else {
                format!("KVM API版 {api}（12が必要）")
            },
        });
        return KvmCheck {
            probe: KvmProbe::ApiMismatch(api, api_errno),
            rows,
        };
    }
    let (vm_fd, create_errno) = raw_ioctl(fd, 0xAE01, 0); // KVM_CREATE_VM
    if vm_fd < 0 {
        let e = create_errno;
        let log_lines = crate::sys::kernel_log_kvm_lines();
        rows.push(KvmCheckRow {
            label: "KVM_CREATE_VM".into(),
            ok: false,
            detail: format!(
                "errno {e}{}",
                if log_lines.is_empty() {
                    String::new()
                } else {
                    format!(" / カーネルログ: {}", log_lines.join(" | "))
                }
            ),
        });
        return KvmCheck {
            probe: KvmProbe::CreateVmFailed(e),
            rows,
        };
    }
    unsafe { close(vm_fd) };
    rows.push(KvmCheckRow {
        label: "KVM_CREATE_VM".into(),
        ok: true,
        detail: "成功（API 12）".into(),
    });
    KvmCheck {
        probe: KvmProbe::Ready,
        rows,
    }
}

pub fn kvm_probe() -> KvmProbe {
    kvm_check().probe
}

/// KVM is used only when the probe passes; otherwise TCG,
/// always labeled as such (never silently "KVM").
pub fn accel_available() -> &'static str {
    if kvm_probe() == KvmProbe::Ready {
        "kvm"
    } else {
        "tcg"
    }
}

/// Probe failed after vmx + module + /dev/kvm all checked out:
/// the probe itself may be lying (v0.5.6 real-hardware case), so
/// QEMU gets accel=kvm:tcg and decides for real, falling back to
/// TCG by itself. Feature gates (cpu=host, nested, hv_*) still
/// use the conservative TCG rules in that case.
pub fn kvm_maybe() -> bool {
    matches!(
        kvm_probe(),
        KvmProbe::ApiMismatch(..) | KvmProbe::CreateVmFailed(_) | KvmProbe::OpenFailed(_)
    )
}

/// QEMU -machine accel= value for a start attempt.
pub fn machine_accel() -> &'static str {
    if accel_available() == "kvm" {
        "kvm"
    } else if kvm_maybe() {
        "kvm:tcg"
    } else {
        "tcg"
    }
}

#[cfg(test)]
mod kvm_probe_tests {
    use super::*;
    #[test]
    fn classify_reasons() {
        assert_eq!(classify_kvm(false, false, false, None, None, None), KvmProbe::NoVirtFlag);
        assert_eq!(classify_kvm(true, false, false, None, None, None), KvmProbe::ModuleNotLoaded(String::new()));
        assert_eq!(classify_kvm(true, true, false, None, None, None), KvmProbe::DevKvmMissing);
        assert_eq!(classify_kvm(true, true, true, Some(13), None, None), KvmProbe::OpenFailed(13));
        assert_eq!(classify_kvm(true, true, true, None, Some(11), None), KvmProbe::ApiMismatch(11, 0));
        assert_eq!(classify_kvm(true, true, true, None, Some(12), Some(16)), KvmProbe::CreateVmFailed(16));
        assert_eq!(classify_kvm(true, true, true, None, Some(12), None), KvmProbe::Ready);
        assert!(KvmProbe::ModuleNotLoaded(String::new()).reason().contains("モジュール未ロード"));
        assert!(KvmProbe::ModuleNotLoaded("kvm_intel: errno 95 / カーネルログ: kvm: disabled by bios".into())
            .reason().contains("disabled by bios"));
        let lines = crate::sys::parse_kvm_log_lines(
            "[    1.2] kvm: disabled by bios\n[    2.0] unrelated\n[    3.0] kvm_intel: VMX not supported\n");
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("disabled by bios"));
        // raw_ioctl: errno is captured, not swallowed as "-1".
        // KVM_GET_API_VERSION on /dev/null must be ENOTTY (25).
        use std::os::unix::io::AsRawFd;
        let null = std::fs::File::open("/dev/null").unwrap();
        let (v, e) = raw_ioctl(null.as_raw_fd(), 0xAE00, 0);
        assert_eq!((v, e), (-1, 25));
        assert!(KvmProbe::ApiMismatch(-1, 25).reason().contains("errno 25"));
    }
}

pub fn vnc_external_port(id: u32) -> u16 {
    5900 + (id - 100) as u16
}

pub fn vnc_internal_port(id: u32) -> u16 {
    vnc_external_port(id) + 1000
}

pub fn qemu_binary() -> PathBuf { qemu_binary_for("x86_64") }
pub fn qemu_binary_for(arch: &str) -> PathBuf {
    if let Ok(v) = std::env::var("YADOOS_QEMU") {
        // Test override: a directory containing qemu-system-* or a
        // single binary (x86 tests).
        let p = PathBuf::from(&v);
        if p.is_dir() { return p.join(format!("qemu-system-{arch}")); }
        if arch == "x86_64" { return p; }
    }
    PathBuf::from(format!("/usr/bin/qemu-system-{arch}"))
}

pub fn qemu_img_binary() -> PathBuf {
    std::env::var("YADOOS_QEMU_IMG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/bin/qemu-img"))
}

pub fn ovmf_code() -> Option<PathBuf> {
    // QEMU's bundled edk2 first: Alpine's ovmf package build
    // (0.0.202611) never initializes the display under TCG on the
    // pc machine ("Guest has not initialized the display" forever,
    // reproduced 2026-12-17 with a real TokiOS image), while the
    // edk2 build shipped with QEMU boots it in ~60s nested.
    for cand in [
        "/usr/share/qemu/edk2-x86_64-code.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd",
    ] {
        if Path::new(cand).exists() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

pub fn ovmf_vars_template() -> Option<PathBuf> {
    for cand in [
        "/usr/share/qemu/edk2-i386-vars.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
        "/usr/share/edk2/x64/OVMF_VARS.fd",
    ] {
        if Path::new(cand).exists() {
            return Some(PathBuf::from(cand));
        }
    }
    None
}

// ------------------------------------------------------------ helpers ----

/// Run a tool capturing stdout+stderr. PID 1's reaper may collect
/// the child before wait() sees it; recover the exit code from the
/// reaper's record (same pattern as the installer).
pub fn run_tool(program: &Path, args: &[String]) -> Result<String, String> {
    run_tool_timeout(program, args, Duration::from_secs(900))
}

/// Run a tool with a unique log file per call and a hard timeout:
/// a hung qemu-img must never wedge a management operation (or
/// share a log with a concurrent call) forever.
pub fn run_tool_timeout(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<String, String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let log_path = format!("/tmp/yadoos-tool-{}-{n}.log", std::process::id());
    let result = run_tool_inner(program, args, timeout, &log_path);
    let _ = std::fs::remove_file(&log_path);
    match result {
        Ok((0, output)) => Ok(output),
        Ok((code, output)) => Err(format!(
            "{} {} が失敗しました (exit {}): {}",
            program.display(),
            args.join(" "),
            code,
            output.trim().chars().take(400).collect::<String>()
        )),
        Err(e) => Err(e),
    }
}

/// Like run_tool_timeout but returns (exit code, output) even on
/// non-zero exit. smartctl encodes disk health in its exit
/// bitmask (bit3 = DISK FAILING) while printing the report;
/// discarding that output hid FAILED disks (audit A-H6).
pub fn run_tool_timeout_output(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<(i32, String), String> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let log_path = format!("/tmp/yadoos-tool-out-{}-{n}.log", std::process::id());
    let result = run_tool_inner(program, args, timeout, &log_path);
    let _ = std::fs::remove_file(&log_path);
    result
}

fn run_tool_inner(
    program: &Path,
    args: &[String],
    timeout: Duration,
    log_path: &str,
) -> Result<(i32, String), String> {
    let log_file = std::fs::File::create(log_path)
        .map_err(|e| format!("{} のログを作れません: {e}", program.display()))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("{} のログを作れません: {e}", program.display()))?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
        .map_err(|e| format!("{} を実行できません: {e}", program.display()))?;
    let pid = child.id() as i32;
    let deadline = std::time::Instant::now() + timeout;
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    crate::sys::kill_pid(pid as u32, 9);
                    return Err(format!(
                        "{} {} がタイムアウトしました（{}秒）",
                        program.display(),
                        args.join(" "),
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let mut found = None;
                for _ in 0..100 {
                    if let Some(raw) = crate::sys::reaped_status(pid) {
                        found = Some(raw);
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        crate::sys::kill_pid(pid as u32, 9);
                        return Err(format!(
                            "{} がタイムアウトしました（{}秒）",
                            program.display(),
                            timeout.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                match found {
                    Some(raw) if raw & 0x7f == 0 => break (raw >> 8) & 0xff,
                    Some(raw) => break -(raw & 0x7f),
                    None => {
                        return Err(format!(
                            "{} の終了状態を確認できませんでした",
                            program.display()
                        ))
                    }
                }
            }
        }
    };
    let output = std::fs::read_to_string(log_path).unwrap_or_default();
    Ok((exit_code, output))
}

pub fn qemu_img(args: &[String]) -> Result<String, String> {
    run_tool(&qemu_img_binary(), args)
}

/// Image info via qemu-img: (format, virtual size bytes).
/// Virtual size in whole GiB (ceil), rejecting >4TiB instead of
/// truncating through u32 (audit low C).
pub fn virtual_gib_ceil(virtual_bytes: u64) -> Result<u32, String> {
    let gib = ((virtual_bytes + (1 << 30) - 1) >> 30).max(1);
    if gib > 4096 {
        return Err(format!(
            "イメージの仮想容量が大きすぎます（{}、上限4096GiB）",
            fmt_bytes(virtual_bytes)
        ));
    }
    Ok(gib as u32)
}

pub fn image_info(path: &Path) -> Result<(String, u64), String> {
    let (format, size, _backing) = image_info_full(path)?;
    Ok((format, size))
}

/// (format, virtual size, backing file if any). A backing file
/// ties the image to another file that may vanish or be shared;
/// uploads/templates with one are refused.
pub fn image_info_full(path: &Path) -> Result<(String, u64, Option<String>), String> {
    let out = run_tool_timeout(
        &qemu_img_binary(),
        &[
            "info".into(),
            "--output=json".into(),
            path.to_string_lossy().into_owned(),
        ],
        Duration::from_secs(60),
    )?;
    let v = json::parse(&out)?;
    let format = v
        .get("format")
        .and_then(|f| f.as_str())
        .unwrap_or("raw")
        .to_string();
    let size = v
        .get("virtual-size")
        .and_then(|s| s.as_f64())
        .unwrap_or(0.0) as u64;
    let backing = v
        .get("backing-filename")
        .and_then(|b| b.as_str())
        .map(|b| b.to_string())
        .filter(|b| !b.is_empty());
    Ok((format, size, backing))
}

/// Validate an uploaded disk/ISO image before it enters the
/// library: non-empty, real format matches the extension (a
/// qcow2 named .img would be opened raw from a CD drive), no
/// backing file, and qcow2 passes `qemu-img check`.
pub fn validate_uploaded_image(path: &Path, filename: &str) -> Result<(String, u64), String> {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        return Err(format!(
            "{filename} は0バイトです（空のファイルは受け付けません）"
        ));
    }
    // Kernel/initrd files (ELF, .gz, .fs, extensionless) are not
    // disk images: qemu-img would misread or reject them. The
    // guest kernel loader is the real validator at start time.
    if media_kind(filename) == "kernel" {
        return Ok(("kernel".into(), size));
    }
    // FM TOWNS / retro media (ROM zip, CD cue/chd/bin, floppy
    // d88, HDD hd/hdi/nhd/hdf, MSX cartridge/cassette):
    // qemu-img cannot read these; MAME/DOSBox-X is the
    // validator at start. ROM zips are checked for the
    // required ROM names here so a wrong zip fails at upload;
    // a zip is accepted when any one machine recognises it.
    {
        let lower = filename.to_lowercase();
        if media_kind(filename) == "rom" {
            let mut errors = Vec::new();
            match crate::towns::check_rom_zip(path) {
                Ok(()) => return Ok(("rom".into(), size)),
                Err(e) => errors.push(format!("FM TOWNS: {e}")),
            }
            for spec in crate::retro::MACHINES {
                match crate::retro::check_rom_zip(spec, path) {
                    Ok(()) => return Ok(("rom".into(), size)),
                    Err(e) => errors.push(format!("{}: {e}", spec.label)),
                }
            }
            return Err(format!(
                "{filename} はどの機種のROM zipとしても認識できません。{}",
                errors.join(" / ")
            ));
        }
        if media_kind(filename) == "cart" {
            return Ok(("cart".into(), size));
        }
        if [
            ".cue", ".chd", ".toc", ".nrg", ".cdr", ".bin", ".hd", ".hdi", ".hdv",
            ".2mg", ".nhd", ".hdd", ".hdf",
        ]
        .iter()
        .any(|e| lower.ends_with(e))
        {
            return Ok(("raw".into(), size));
        }
    }
    let (format, virtual_bytes, backing) =
        image_info_full(path).map_err(|e| format!("{filename} をイメージとして読めません: {e}"))?;
    if let Some(backing) = backing {
        return Err(format!(
            "{filename} はバッキングファイル（{backing}）に依存しています。単体で完結するイメージに変換してからアップロードしてください"
        ));
    }
    let lower = filename.to_lowercase();
    let expected: &[&str] =
        if lower.ends_with(".iso") || lower.ends_with(".raw") || lower.ends_with(".img") {
            &["raw"]
        } else if lower.ends_with(".qcow2") {
            &["qcow2"]
        } else if lower.ends_with(".vmdk") {
            &["vmdk"]
        } else {
            &[]
        };
    if !expected.is_empty() && !expected.contains(&format.as_str()) {
        return Err(format!(
            "{filename} の中身は {format} 形式で、拡張子と一致しません（{format} として使える名前に変更してください）"
        ));
    }
    if virtual_bytes == 0 {
        return Err(format!("{filename} の仮想サイズが0です"));
    }
    if format == "qcow2" {
        run_tool_timeout(
            &qemu_img_binary(),
            &["check".into(), path.to_string_lossy().into_owned()],
            Duration::from_secs(300),
        )
        .map_err(|e| format!("{filename} の qemu-img check に失敗しました: {e}"))?;
    }
    Ok((format, virtual_bytes))
}

pub fn valid_vm_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= 48
        && !name
            .chars()
            .any(|c| c == '\n' || c == '\r' || c == '=' || c == '[' || c == ']')
}

pub fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 48
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn valid_snapshot_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// File names accepted for ISO/template uploads (no path traversal).
pub fn valid_upload_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.starts_with('.')
        && name.chars().all(|c| !c.is_control())
}

/// Media library file names: stricter than upload names because
/// they are embedded in the declarative config encoding
/// (disks=/cdroms=), where ':', ';' and ',' are separators, and in
/// QEMU -drive/-blockdev option strings, where ',' separates
/// options. Spaces and Japanese are fine.
pub fn valid_media_filename(name: &str) -> bool {
    valid_upload_filename(name)
        && !name.contains(':')
        && !name.contains(';')
        && !name.contains(',')
        && !name.contains('|')
        && !name.contains('"')
}

/// Floppy image names travel through HMP `change fd<n> <path>`,
/// where whitespace separates arguments, and through the config
/// encoding where ';'/'|' separate fields: reject all of those
/// (plus ',' for QEMU option strings) consistently everywhere.
pub fn valid_floppy_filename(name: &str) -> bool {
    valid_upload_filename(name)
        && !name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '"' | '\''))
        && [
            ".img", ".ima", ".vfd", ".d88", ".d77", ".hdm", ".xdf", ".tfd", ".fdi",
            ".dsk", ".bin", ".dim", ".2hd", ".mfi", ".dfi", ".mfm", ".td0", ".imd",
            ".86f", ".1dd", ".dmk", ".nfd", ".fdd", ".dcp", ".dcu", ".dip", ".ufi",
            ".360",
        ]
        .iter()
        .any(|e| name.to_lowercase().ends_with(e))
}

/// Standard floppy geometries only (720K / 1.2M / 1.44M / 2.88M).
/// 1.2M (1,228,800B, 5.25" HD) is what FreeDOS/MS-DOS era
/// installers also shipped (verified in the DOS checks).
/// Raw floppy images must match a standard geometry; container
/// formats (.d88/.hdm/.xdf etc., FM TOWNS) carry their own
/// geometry, so only a sane size cap applies.
pub fn valid_floppy_image(name: &str, bytes: u64) -> bool {
    let lower = name.to_lowercase();
    if [
        ".d88", ".d77", ".hdm", ".xdf", ".tfd", ".fdi", ".dsk", ".dim", ".2hd",
        ".mfi", ".dfi", ".mfm", ".td0", ".imd", ".86f", ".1dd", ".dmk", ".nfd",
        ".fdd", ".dcp", ".dcu", ".dip", ".ufi", ".360",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
    {
        return bytes > 0 && bytes <= 8 * 1024 * 1024;
    }
    valid_floppy_size(bytes)
}

pub fn valid_floppy_size(bytes: u64) -> bool {
    matches!(bytes, 737_280 | 1_228_800 | 1_261_568 | 1_474_560 | 2_949_120)
}

/// ROM file names are embedded in a QEMU -device option string
/// (comma-separated) and the config encoding (';'/'|' separated):
/// reject every separator, whitespace and path traversal.
pub fn valid_rom_filename(name: &str) -> bool {
    valid_upload_filename(name)
        && !name
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '=' | '"' | '\''))
}

/// Image kind by extension: "iso" (CD/DVD media), "disk"
/// (.img/.qcow2/.vmdk/.raw hard-disk images), "floppy",
/// "kernel" (direct-boot kernel/initrd: .elf/.fs/.gz/.kernel/
/// .initrd or an extensionless ELF such as netbsd-GENERIC /
/// vmlinux / bzImage), or "".
pub fn media_kind(name: &str) -> &'static str {
    let lower = name.to_lowercase();
    if [".iso", ".cue", ".chd", ".toc", ".nrg", ".cdr", ".bin"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        // .cue/.bin pairs and .chd are the usual FM TOWNS CD
        // dumps; MAME reads them directly.
        "iso"
    } else if [
        ".img", ".qcow2", ".vmdk", ".raw", ".hd", ".hdi", ".hdv", ".2mg", ".nhd",
        ".hdd", ".hdf",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
    {
        // .hd/.hdi FM TOWNS, .nhd/.hdd PC-98, .hdf X68000 SASI.
        "disk"
    } else if [
        ".ima", ".vfd", ".d88", ".d77", ".hdm", ".xdf", ".tfd", ".fdi", ".dsk",
        ".dim", ".2hd", ".mfi", ".dfi", ".mfm", ".td0", ".imd", ".86f", ".1dd",
        ".dmk", ".nfd", ".fdd", ".dcp", ".dcu", ".dip", ".ufi", ".360",
    ]
    .iter()
    .any(|e| lower.ends_with(e))
    {
        "floppy"
    } else if [".rom", ".mx1", ".cas", ".tap", ".tsx", ".wav", ".flac"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        // MSX cartridge / cassette images (v0.12.0).
        "cart"
    } else if lower.ends_with(".zip") {
        // ROM zip (FM TOWNS system ROM, bring-your-own).
        "rom"
    } else if [".img.gz", ".iso.gz", ".qcow2.gz", ".vmdk.gz", ".raw.gz"]
        .iter()
        .any(|e| lower.ends_with(e))
    {
        // Compressed disk/ISO archives are not kernels; refuse
        // rather than misclassify (extract first, then upload).
        ""
    } else if [".elf", ".fs", ".gz", ".kernel", ".initrd", ".uimage"]
        .iter()
        .any(|e| lower.ends_with(e))
        || !lower.contains('.')
    {
        "kernel"
    } else {
        ""
    }
}

/// Library sub-directory a media file lives in. Disk images go to
/// images/, ISO media to iso/ (the v0.1.0 layout, kept so existing
/// libraries keep working).
pub fn media_subdir(name: &str) -> &'static str {
    match media_kind(name) {
        "iso" => "iso",
        "rom" => "roms",
        _ => "images",
    }
}

/// Resolve a media file name to its path, searching images/ then
/// iso/ (a .img uploaded by an older build may sit in iso/).
pub fn media_path(data_dir: &Path, name: &str) -> Option<PathBuf> {
    for sub in ["images", "iso", "roms"] {
        let path = data_dir.join(sub).join(name);
        if path.exists() {
            return Some(path);
        }
    }
    None
}

/// Detected format + virtual size of a library image, via
/// qemu-img info. .iso is always raw (qemu-img agrees, but asking
/// it about a multi-GB ISO is pointless).
pub fn media_image_info(data_dir: &Path, name: &str) -> Result<(String, u64), String> {
    let path = media_path(data_dir, name).ok_or_else(|| {
        format!("イメージ {name} がありません（ストレージからアップロードしてください）")
    })?;
    if media_kind(name) == "iso"
        || [".hd", ".hdi", ".hdv", ".2mg", ".chd", ".nhd", ".hdd", ".hdf"]
            .iter()
            .any(|e| name.to_lowercase().ends_with(e))
    {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        return Ok(("raw".into(), size));
    }
    image_info(&path).map_err(|e| format!("イメージ {name} を読めません（raw/qcow2/vmdk等）: {e}"))
}

/// Host RAM total in MiB from /proc/meminfo (0 = unknown). Read
/// directly instead of via host_info(): validate_vm is called with
/// the manager lock held, and host_info() locks it again via
/// data_dir() - that would deadlock.
fn host_mem_total_mib() -> u64 {
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines() {
            let mut parts = line.split_whitespace();
            if let (Some("MemTotal:"), Some(v)) = (parts.next(), parts.next()) {
                return v.parse::<u64>().unwrap_or(0) / 1024;
            }
        }
    }
    0
}

/// Host serial device paths we are willing to hand to QEMU:
/// /dev/ttyS<n> (onboard RS-232C), /dev/ttyUSB<n> (FTDI etc.),
/// /dev/ttyACM<n> (CDC-ACM).
pub fn valid_serial_device(path: &str) -> bool {
    for prefix in ["/dev/ttyS", "/dev/ttyUSB", "/dev/ttyACM"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
        }
    }
    false
}

/// "host:port" with a plausible host and a non-privileged port.
pub fn parse_host_port(text: &str) -> Option<u16> {
    let (host, port) = text.rsplit_once(':')?;
    if host.is_empty()
        || host.len() > 64
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return None;
    }
    let port: u16 = port.trim().parse().ok()?;
    if port < 1024 {
        return None;
    }
    Some(port)
}

/// USB passthrough entry: "vvvv:pppp" (vendor:product hex) or
/// "@bus:addr" (host bus/address, decimal).
/// Returns ("vendor", v, p) or ("bus", bus, addr) as numbers.
pub fn parse_usb_passthrough(entry: &str) -> Option<(&'static str, u32, u32)> {
    let entry = entry.trim().to_lowercase();
    if let Some(rest) = entry.strip_prefix('@') {
        let (bus, addr) = rest.split_once(':')?;
        let bus: u32 = bus.parse().ok()?;
        let addr: u32 = addr.parse().ok()?;
        if (1..=255).contains(&bus) && (1..=255).contains(&addr) {
            return Some(("bus", bus, addr));
        }
        return None;
    }
    let (vendor, product) = entry.split_once(':')?;
    if vendor.len() != 4 || product.len() != 4 {
        return None;
    }
    let vendor = u32::from_str_radix(vendor, 16).ok()?;
    let product = u32::from_str_radix(product, 16).ok()?;
    if vendor == 0 {
        return None;
    }
    Some(("vendor", vendor, product))
}

// ------------------------------------------- low-latency profile ----

pub fn host_cpu_count() -> usize {
    std::fs::read_to_string("/proc/stat")
        .map(|t| {
            t.lines()
                .filter(|l| {
                    l.starts_with("cpu") && l[3..].starts_with(|c: char| c.is_ascii_digit())
                })
                .count()
        })
        .unwrap_or(0)
        .max(1)
}

/// Parse "2,3" pin list. "" and "auto" yield None (no explicit list).
pub fn parse_cpu_pin(text: &str) -> Result<Option<Vec<usize>>, String> {
    let text = text.trim();
    if text.is_empty() || text == "auto" {
        return Ok(None);
    }
    let mut cores = Vec::new();
    for part in text.split(',') {
        let core: usize = part
            .trim()
            .parse()
            .map_err(|_| format!("CPUピン留めの書式が不正です: {text}（例 auto / 2,3）"))?;
        if !cores.contains(&core) {
            cores.push(core);
        }
    }
    if cores.is_empty() {
        return Err("CPUピン留めコアが空です".into());
    }
    Ok(Some(cores))
}

/// Resolve the host cores a VM's vCPUs pin to. Explicit list wins;
/// "auto" takes the highest-numbered cores not used by other
/// low-latency VMs, always leaving core 0 (and at least one core)
/// to the host/GUI. Errors when no core can be spared.
pub fn resolve_pin_cores(
    def: &VmDef,
    others: &[VmDef],
    host_cores: usize,
) -> Result<Vec<usize>, String> {
    let mut used: Vec<usize> = Vec::new();
    for other in others {
        if let Ok(Some(cores)) = parse_cpu_pin(&other.cpu_pin) {
            used.extend(cores);
        }
    }
    resolve_pin_cores_excluding(def, &used, host_cores)
}

/// Like resolve_pin_cores but the excluded set is explicit
/// (running VMs' actual allocations at start time).
pub fn resolve_pin_cores_excluding(
    def: &VmDef,
    used: &[usize],
    host_cores: usize,
) -> Result<Vec<usize>, String> {
    if let Some(cores) = parse_cpu_pin(&def.cpu_pin)? {
        return Ok(cores);
    }
    if def.cpu_pin.trim() != "auto" {
        return Ok(Vec::new());
    }
    let used: Vec<usize> = used.to_vec();
    let want = (def.vcpu as usize).max(1);
    let mut picked: Vec<usize> = Vec::new();
    for core in (1..host_cores).rev() {
        if picked.len() >= want {
            break;
        }
        if !used.contains(&core) {
            picked.push(core);
        }
    }
    if picked.len() < want {
        // Pinning e.g. 2 vCPUs onto the single spare core of a
        // 2-core host (the Windows starter default) starves the
        // guest: measured TokiOS GUI boot 1106s vs 796s unpinned
        // 1-vCPU in nested TCG. Refuse with guidance instead.
        return Err(format!(
            "ピン留めできる空きコアが足りません（ホスト{host_cores}コア、core0はホスト用、{}vCPUに{}コア必要）。vCPUを減らすか、ピン留めを切るか、ホストのコア数を増やしてください",
            want, want
        ));
    }
    picked.sort_unstable();
    Ok(picked)
}

/// Guest-OS presets for the Proxmox-style creation wizard (Web and
/// console GUI share these). A preset only sets sensible defaults
/// (firmware / topology / RAM / disk+NIC bus / video / RTC); the
/// user can change every value afterwards in the wizard or in the
/// detailed settings. Identity and media choices are preserved.
pub fn apply_guest_preset(def: &mut VmDef, preset: &str) -> Result<(), String> {
    let (guest, firmware, cores, ram, disk_bus, nic, video, rtc, usb, sound, balloon) = match preset
    {
        // Time guest: small, UEFI, virtio everything. The
        // low-latency profile itself is a separate opt-in.
        "tokios" => (
            "tokios", "uefi", 2, 512, "virtio", "virtio", "std", "utc", "xhci", "none", false,
        ),
        "sabaos" => (
            "sabaos", "uefi", 2, 1024, "virtio", "virtio", "std", "utc", "xhci", "none", true,
        ),
        "linux" => (
            "linux", "uefi", 2, 2048, "virtio", "virtio", "std", "utc", "xhci", "none", true,
        ),
        // Windows has no virtio drivers on install media:
        // SATA disk + e1000 NIC boot out of the box.
        "windows" => (
            "windows",
            "uefi",
            2,
            4096,
            "sata",
            "e1000",
            "std",
            "localtime",
            "xhci",
            "hda",
            true,
        ),
        "freebsd" => (
            "freebsd", "uefi", 2, 2048, "virtio", "virtio", "std", "utc", "ehci", "none", true,
        ),
        "rust-os" => (
            "rust-os", "uefi", 1, 512, "virtio", "e1000", "std", "utc", "xhci", "none", false,
        ),
        // Legacy BIOS guests (old OSes / boot-sector images).
        "legacy" => (
            "other",
            "bios",
            1,
            512,
            "ide",
            "rtl8139",
            "cirrus",
            "localtime",
            "uhci",
            "ac97",
            false,
        ),
        "other" => (
            "other", "uefi", 2, 2048, "virtio", "virtio", "std", "utc", "xhci", "none", true,
        ),
        // Legacy DOS (v0.9.0, real-OS verified with FreeDOS):
        // BIOS, 1 core, 64MiB, IDE, NE2000 ISA (packet driver),
        // Cirrus, Sound Blaster 16 + PC speaker, no USB, RTC
        // localtime, HPET off, balloon off, Pentium II (TCG).
        // MS-DOS itself is never bundled; bring your own media
        // or use FreeDOS (see README).
        "dos" => (
            "dos", "bios", 1, 64, "ide", "ne2k_isa", "cirrus", "localtime", "none", "sb16",
            false,
        ),
        // FM TOWNS (v0.11.0): MAME fmtowns, ROM bring-your-own.
        "fmtowns" => (
            "fmtowns", "bios", 1, 4, "scsi", "none", "std", "localtime", "none", "sb16",
            false,
        ),
        // Retro machines (v0.12.0): PC-98 DOSBox-X (ROM
        // optional), X68000 MAME (ROM required), MSX2 MAME
        // with bundled C-BIOS.
        "pc98" => (
            "pc98", "bios", 1, 16, "ide", "none", "std", "localtime", "none", "sb16",
            false,
        ),
        "x68000" => (
            "x68000", "bios", 1, 4, "scsi", "none", "std", "localtime", "none", "sb16",
            false,
        ),
        "msx" => (
            "msx", "bios", 1, 1, "scsi", "none", "std", "localtime", "none", "sb16",
            false,
        ),
        other => return Err(format!("不明なゲストOSプリセットです: {other}")),
    };
    if preset == "dos" {
        def.cpu_model = "pentium2".into();
        def.machine = "pc".into();
        def.hpet = false;
        def.icount = "off".into();
        def.parallel = "none".into();
        // A floppy drive ready for boot/install media.
        if def.floppies.is_empty() {
            def.floppies.push(FloppyDef {
                image: String::new(),
                write_protect: false,
            });
        }
        def.boot_order = "floppy,cdrom,disk".into();
    }
    if preset == "fmtowns" || is_retro(preset) {
        // Arch first (sets machine/floppies/CD/boot order/audio),
        // then the generic fields below re-apply the same values.
        apply_arch_preset(def, preset)?;
    }
    if preset == "windows" {
        // Windows 11 shape (v0.12.0): Secure Boot + TPM 2.0 on
        // q35/SMM with Microsoft keys enrolled in fresh NVRAM.
        def.machine = "q35".into();
        def.secure_boot = true;
        def.tpm = "tpm2-tis".into();
    }
    if matches!(preset, "tokios" | "sabaos") {
        // Always-on own-OS guests: watchdog on by default
        // (user can turn it off in settings).
        def.watchdog = true;
    }
    def.guest_os = guest.into();
    def.firmware = firmware.into();
    def.sockets = 1;
    def.cores = cores;
    def.threads = 1;
    def.ram_mib = ram;
    def.balloon = balloon && !def.low_latency;
    def.video = video.into();
    def.rtc_base = rtc.into();
    def.usb = usb.into();
    def.sound = sound.into();
    if def.disks.is_empty() {
        def.disks.push(DiskDef {
            size_gib: 16,
            bus: disk_bus.into(),
            cache: "writeback".into(),
            discard: true,
            source: String::new(),
            format: String::new(),
            readonly: false,
            copy_source: false,
        });
    }
    for disk in &mut def.disks {
        disk.bus = disk_bus.into();
    }
    if def.nics.is_empty() {
        def.nics.push(NicDef {
            model: nic.into(),
            mac: String::new(),
            connected: true,
            forwards: Vec::new(),
            ..NicDef::nat("virtio")
        });
    }
    for n in &mut def.nics {
        n.model = nic.into();
    }
    def.normalize();
    Ok(())
}

/// Quick-create size presets （小/中/大）: cores / RAM / disk.
pub fn apply_quick_size(def: &mut VmDef, size: &str) -> Result<(), String> {
    let (cores, ram, disk) = match size {
        "small" => (1, 512, 8),
        "medium" => (2, 2048, 16),
        "large" => (4, 4096, 32),
        other => return Err(format!("不明なサイズプリセットです: {other}")),
    };
    def.sockets = 1;
    def.cores = cores;
    def.threads = 1;
    def.ram_mib = ram;
    if let Some(d0) = def.disks.first_mut() {
        // Never shrink below an attached/copied image's size.
        if d0.source.is_empty() {
            d0.size_gib = disk;
        }
    }
    def.normalize();
    Ok(())
}

/// Guess the guest preset from a media file name (own-OS images).
pub fn infer_guest_preset(media_name: &str) -> Option<&'static str> {
    let lower = media_name.to_lowercase();
    if lower.contains("fmtowns") || lower.contains("towns") {
        Some("fmtowns")
    } else if lower.contains("x68000") || lower.contains("x68k") {
        Some("x68000")
    } else if lower.contains("pc98") || lower.contains("pc-98") || lower.contains("pc9801")
        || lower.contains("pc9821")
    {
        Some("pc98")
    } else if lower.contains("msx") {
        Some("msx")
    } else if lower.contains("freedos") || lower.contains("msdos") || lower.contains("ms-dos")
        || lower.contains("dos")
    {
        Some("dos")
    } else if lower.contains("tokios") {
        Some("tokios")
    } else if lower.contains("sabaos") {
        Some("sabaos")
    } else if lower.contains("windows") || lower.contains("win11") || lower.contains("win10") {
        Some("windows")
    } else if lower.contains("freebsd") {
        Some("freebsd")
    } else if lower.contains("ubuntu")
        || lower.contains("debian")
        || lower.contains("alpine")
        || lower.contains("fedora")
        || lower.contains("archlinux")
        || lower.contains("linux")
    {
        Some("linux")
    } else {
        None
    }
}

/// Per-step validation for the creation wizard. Steps:
/// 0 一般 / 1 OS・メディア / 2 ディスク / 3 CPU / 4 メモリ /
/// 5 ネットワーク / 6 確認 (full validate_vm against `cfg`).
/// The Web wizard mirrors these checks in JS for inline errors;
/// this is the authoritative server/console version.
pub fn wizard_validate_step(
    step: usize,
    def: &VmDef,
    cfg: &Config,
    media_kind_sel: &str,
    media_name: &str,
) -> Result<(), String> {
    let mut d = def.clone();
    d.normalize();
    match step {
        0 => {
            if !(100..=999).contains(&d.id) {
                return Err("VM IDは100〜999にしてください".into());
            }
            if cfg.vms.iter().any(|v| v.id == d.id) {
                return Err(format!(
                    "VM {}は既に使われています（別のIDにしてください）",
                    d.id
                ));
            }
            if !valid_vm_name(&d.name) {
                return Err("VM名を入力してください（48文字以内、改行・=・[]不可）".into());
            }
            Ok(())
        }
        1 => match media_kind_sel {
            "none" => Ok(()),
            "iso" => {
                if media_name.is_empty() || media_kind(media_name) != "iso" {
                    Err("ISOイメージを選択してください（アップロードは「イメージ」から）".into())
                } else {
                    Ok(())
                }
            }
            "img" => {
                if media_name.is_empty() || media_kind(media_name) != "disk" {
                    Err("ディスクイメージ（.img等）を選択してください".into())
                } else {
                    Ok(())
                }
            }
            "template" => {
                if media_name.is_empty() {
                    Err("テンプレートを選択してください".into())
                } else if !cfg.templates.iter().any(|t| t.slug == media_name) {
                    Err(format!("テンプレート {media_name} がありません"))
                } else {
                    Ok(())
                }
            }
            other => Err(format!("不明なメディア種別です: {other}")),
        },
        2 => {
            let disk = d.disks.first().ok_or("ディスクがありません")?;
            if !(1..=4096).contains(&disk.size_gib) {
                return Err("ディスク容量は1〜4096GiBにしてください".into());
            }
            if !matches!(disk.bus.as_str(), "virtio" | "ide" | "sata" | "scsi") {
                return Err("ディスクバスは virtio/ide/sata/scsi のどれかです".into());
            }
            if !matches!(
                disk.cache.as_str(),
                "none" | "writeback" | "writethrough" | "unsafe"
            ) {
                return Err("キャッシュは none/writeback/writethrough/unsafe のどれかです".into());
            }
            Ok(())
        }
        3 => {
            if d.sockets == 0 || d.cores == 0 || d.threads == 0 || !(1..=64).contains(&d.vcpu) {
                return Err(format!("vCPUは合計1〜64にしてください（現在{}）", d.vcpu));
            }
            Ok(())
        }
        4 => {
            if !(16..=262144).contains(&d.ram_mib) {
                return Err("メモリは16MiB〜256GiBにしてください".into());
            }
            let host_total = host_mem_total_mib();
            if host_total > 0 && d.ram_mib as u64 > host_total {
                return Err(format!(
                    "メモリ{}MiBはホストの搭載メモリ{}MiBを超えています",
                    d.ram_mib, host_total
                ));
            }
            Ok(())
        }
        5 => {
            let nic = d.nics.first().ok_or("ネットワークアダプタがありません")?;
            if !matches!(nic.model.as_str(),
                "virtio" | "e1000" | "rtl8139" | "ne2k_isa" | "ne2k_pci" | "sungem" | "sunhme" | "lance" | "pcnet")
            {
                return Err("NICモデルが不正です".into());
            }
            if !nic.mac.is_empty() && !valid_mac(&nic.mac) {
                return Err("MACアドレスが不正です（空欄で自動生成）".into());
            }
            if nic.mode == "bridge" && !valid_iface_name(&nic.bridge) {
                return Err("ブリッジ名を入力してください（例 vmbr0）".into());
            }
            Ok(())
        }
        6 => validate_vm(&d, cfg, None),
        _ => Err("不明なステップです".into()),
    }
}

/// 「TokiOS向け低遅延」preset: 1-2 vCPU pinned, balloon off,
/// mem-prealloc, IOThread, cache=none, virtio NIC, autostart first.
/// USB passthrough is left to the user (device-specific) - the
/// latency check prompts for it.
pub fn apply_low_latency_preset(def: &mut VmDef) {
    def.low_latency = true;
    // TokiOS is UEFI-only (GPT/ESP); BIOS would never boot it.
    def.firmware = "uefi".into();
    if def.guest_os == "other" {
        def.guest_os = "tokios".into();
    }
    def.sockets = 1;
    def.threads = 1;
    def.cores = def.cores.clamp(1, 2);
    def.balloon = false;
    def.cpu_pin = "auto".into();
    if def.sched == "normal" {
        def.sched = "nice".into();
    }
    def.mem_prealloc = true;
    def.iothread = true;
    def.vhost_net = true;
    if def.disk_aio == "threads" {
        def.disk_aio = "io_uring".into();
    }
    for disk in &mut def.disks {
        disk.cache = "none".into();
    }
    for nic in &mut def.nics {
        nic.model = "virtio".into();
    }
    def.rtc_base = "utc".into();
    def.hpet = true;
    def.autostart = true;
    def.watchdog = true;
    def.autostart_order = 1;
    def.autostart_delay_secs = 0;
    def.normalize();
}

/// Free 2MiB hugepages right now.
pub fn hugepages_free() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .map(|t| {
            t.lines()
                .find_map(|l| {
                    l.strip_prefix("HugePages_Free:")
                        .and_then(|v| v.split_whitespace().next())
                        .and_then(|n| n.parse::<u64>().ok())
                })
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

/// Enough free hugepages for `ram_mib` of guest RAM?
pub fn hugepages_sufficient(ram_mib: u32) -> bool {
    hugepages_available() && hugepages_free() >= (ram_mib as u64).div_ceil(2)
}

pub fn hugepages_available() -> bool {
    std::fs::read_to_string("/proc/meminfo")
        .map(|t| {
            t.lines().any(|l| {
                l.starts_with("HugePages_Total:")
                    && l.split_whitespace()
                        .nth(1)
                        .and_then(|n| n.parse::<u64>().ok())
                        .map(|n| n > 0)
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// PSI "some avg10" for cpu/io/memory, when the kernel exposes it.
pub fn psi_avg10(kind: &str) -> Option<f32> {
    let text = std::fs::read_to_string(format!("/proc/pressure/{kind}")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("some ") {
            for field in rest.split_whitespace() {
                if let Some(v) = field.strip_prefix("avg10=") {
                    return v.parse().ok();
                }
            }
        }
    }
    None
}

pub fn cpu_governor() -> Option<String> {
    std::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .ok()
        .map(|s| s.trim().to_string())
}

/// Set the governor on every core. Err when cpufreq is not writable
/// (common in VMs / fixed-frequency hosts) - reported honestly.
pub fn set_cpu_governor(governor: &str) -> Result<String, String> {
    if !matches!(
        governor,
        "performance" | "powersave" | "ondemand" | "schedutil"
    ) {
        return Err(format!("ガバナが不正です: {governor}"));
    }
    let mut done = 0usize;
    let mut last_err = String::new();
    for core in 0..host_cpu_count() {
        let path = format!("/sys/devices/system/cpu/cpu{core}/cpufreq/scaling_governor");
        match std::fs::write(&path, governor) {
            Ok(()) => done += 1,
            Err(e) => last_err = e.to_string(),
        }
    }
    if done == 0 {
        return Err(format!(
            "CPUガバナを変更できません（cpufreq非対応/書込不可: {last_err}）"
        ));
    }
    Ok(format!(
        "CPUガバナを {governor} に設定しました（{done}コア）"
    ))
}

/// 「遅延チェック」: (pass?, message) list for a VM definition.
pub fn latency_check(def: &VmDef) -> Vec<(bool, String)> {
    let mut out: Vec<(bool, String)> = Vec::new();
    let cfg = config_snapshot();
    let others: Vec<VmDef> = cfg.vms.iter().filter(|v| v.id != def.id).cloned().collect();
    let host_cores = host_cpu_count();
    out.push((
        def.low_latency,
        if def.low_latency {
            "低遅延プロファイル有効".into()
        } else {
            "低遅延プロファイル無効（プリセット適用を推奨）".into()
        },
    ));
    if accel_available() != "kvm" {
        out.push((
            false,
            "加速なし（TCGエミュレーション）: 低遅延設定の効果はなく、ゲスト起動は10分以上かかることがあります（quiet起動のゲストはGUI表示まで真っ黒です）。実機/KVMか、WindowsスターターのWHPX有効化を推奨".into(),
        ));
    }
    let running_used: Vec<usize> = statuses()
        .iter()
        .filter(|st| st.running && st.def.id != def.id)
        .flat_map(|st| st.pinned_cores.iter().copied())
        .collect();
    let _ = &others;
    match resolve_pin_cores_excluding(def, &running_used, host_cores) {
        Ok(cores) if !cores.is_empty() => out.push((
            true,
            format!(
                "vCPUピン留め: コア{}（ホスト{host_cores}コア、core0はホスト用）",
                cores
                    .iter()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        )),
        Ok(_) => out.push((
            false,
            "vCPUピン留めなし（auto またはコア指定を推奨）".into(),
        )),
        Err(e) => out.push((false, format!("vCPUピン留め不可: {e}"))),
    }
    out.push((
        def.sched != "normal",
        match def.sched.as_str() {
            "fifo" => "スケジューリング: SCHED_FIFO prio10（上限付き）".into(),
            "nice" => "スケジューリング: nice -5".into(),
            _ => "スケジューリング: 通常（nice/FIFO推奨）".into(),
        },
    ));
    out.push((
        !def.balloon,
        if def.balloon {
            "バルーン有効（低遅延では無効化推奨）".into()
        } else {
            "バルーン無効".into()
        },
    ));
    out.push((
        def.mem_prealloc,
        if def.mem_prealloc {
            "メモリ事前確保+ロック（mem-prealloc/mem-lock）".into()
        } else {
            "メモリ事前確保なし".into()
        },
    ));
    if def.hugepages {
        out.push((
            hugepages_available(),
            if hugepages_available() {
                "Hugepages使用".into()
            } else {
                "Hugepages希望だがホストに確保なし（通常メモリで起動）".into()
            },
        ));
    }
    out.push((
        def.iothread,
        if def.iothread {
            "専用IOThread（virtio-blk）".into()
        } else {
            "IOThreadなし".into()
        },
    ));
    let cache_ok = def.disks.iter().all(|d| d.cache == "none");
    out.push((
        cache_ok,
        if cache_ok {
            "ディスクキャッシュ none（O_DIRECT）".into()
        } else {
            "ディスクキャッシュが none 以外（none推奨）".into()
        },
    ));
    if def.nics.iter().any(|n| n.mode == "bridge") {
        let kvm = accel_available() == "kvm";
        out.push((
            kvm && def.vhost_net,
            if kvm && def.vhost_net {
                "ネットワーク: ブリッジ＋vhost-net（カーネル内データパス）".into()
            } else if kvm {
                "ネットワーク: ブリッジ（vhost-net希望を有効にすると低遅延）".into()
            } else {
                "ネットワーク: ブリッジ（TCGではvhost-net不可）".into()
            },
        ));
    } else {
        out.push((
            false,
            "ネットワークはuser-mode NAT（遅延/ジッタ追加、vhost-net不可）。ブリッジ接続を推奨"
                .into(),
        ));
    }
    match cpu_governor() {
        Some(g) => out.push((
            g == "performance",
            format!(
                "CPUガバナ: {g}{}",
                if g == "performance" {
                    ""
                } else {
                    "（performance推奨）"
                }
            ),
        )),
        None => out.push((false, "CPUガバナ: 取得不可（cpufreqなし）".into())),
    }
    // Overcommit view.
    let host = host_info();
    let committed_ram: u64 = cfg
        .vms
        .iter()
        .filter(|v| v.id != def.id)
        .map(|v| v.ram_mib as u64)
        .sum::<u64>()
        + def.ram_mib as u64;
    out.push((
        committed_ram <= host.mem_total_mib,
        format!(
            "メモリ割当合計 {} / ホスト {} MiB{}",
            committed_ram,
            host.mem_total_mib,
            if committed_ram > host.mem_total_mib {
                "（オーバーコミット）"
            } else {
                ""
            }
        ),
    ));
    let committed_vcpu: u32 = cfg.vms.iter().map(|v| v.vcpu).sum();
    out.push((
        committed_vcpu as usize <= host_cores,
        format!("vCPU合計 {committed_vcpu} / ホスト{host_cores}コア"),
    ));
    // PPS path guidance.
    if !def.usb_passthrough.is_empty() {
        out.push((true, "USBパススルー設定あり（FTDI/PPS向け）".into()));
    } else if def.serials.iter().any(|s| s.backend == "device") {
        out.push((
            false,
            "シリアルchardev接続中: DCD/PPSは正確に伝わりません。FTDI自体のUSBパススルーを推奨"
                .into(),
        ));
    } else {
        out.push((
            false,
            "GPS/PPS用USBパススルー未設定（TokiOSではFTDIをパススルー推奨）".into(),
        ));
    }
    out
}

/// VNC password rule: RFB auth is DES with an 8-byte key, so
/// longer passwords are silently truncated by clients; we cap
/// at 8 and require 4+ printable ASCII (config-safe charset).
pub fn valid_vnc_password(pw: &str) -> bool {
    (4..=8).contains(&pw.len())
        && pw.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'=' && b != b',' && b != b';')
}

/// Generate an 8-char external-VNC password from /dev/urandom.
/// Empty string if randomness is unavailable (fail closed).
pub fn generate_vnc_password() -> String {
    use std::io::Read as _;
    const CHARS: &[u8] = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 8];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)) {
        Ok(()) => buf
            .iter()
            .map(|b| CHARS[(*b as usize) % CHARS.len()] as char)
            .collect(),
        Err(_) => String::new(),
    }
}

pub fn validate_vm(vm_in: &VmDef, cfg: &Config, self_id: Option<u32>) -> Result<(), String> {
    // A partially-zero topology is a user error; all-zero means a
    // legacy definition whose topology normalize() derives from vcpu.
    let zeros = [vm_in.sockets, vm_in.cores, vm_in.threads]
        .iter()
        .filter(|&&n| n == 0)
        .count();
    if zeros != 0 && zeros != 3 {
        return Err("CPUトポロジ（ソケット/コア/スレッド）は全て1以上にしてください".into());
    }
    let mut vm = vm_in.clone();
    vm.normalize();
    if !(100..=999).contains(&vm.id) {
        return Err("VM IDは100〜999にしてください".into());
    }
    // Count-based duplicate check: also catches duplicate ids inside
    // an imported config, where self_id == vm.id for every entry.
    let allowed = if self_id == Some(vm.id) { 1 } else { 0 };
    if cfg.vms.iter().filter(|v| v.id == vm.id).count() > allowed {
        return Err(format!("VM {}は既に使われています", vm.id));
    }
    if !valid_vm_name(&vm.name) {
        return Err("VM名が不正です（48文字以内、改行・=・[]不可）".into());
    }
    let arch = arch_info(&vm.arch)
        .ok_or_else(|| format!("不明なアーキテクチャです: {}（対応: {}）", vm.arch,
            ARCHES.iter().map(|a| a.id).collect::<Vec<_>>().join("/")))?;
    if is_x86_family(&vm.arch) {
        if !matches!(vm.cpu_model.as_str(),
            "auto" | "host" | "qemu64" | "Nehalem" | "SandyBridge" | "Haswell"
            | "486" | "pentium" | "pentium2" | "pentium3" | "qemu32") {
            return Err("CPUモデルは auto/host/qemu64/Nehalem/SandyBridge/Haswell/486/pentium/pentium2/pentium3/qemu32 のどれかです（レガシー系はTCGで起動します）".into());
        }
    } else if vm.cpu_model != "auto" {
        return Err(format!("{}ではCPUモデルは auto（{}）のみです。x86用CPUモデルは使えません",
            arch.label, if arch.cpu.is_empty() { "マシン既定" } else { arch.cpu }));
    }
    if vm.vcpu > arch.max_vcpu {
        return Err(format!("{}のvCPUは最大{}です（現在{}）。TCGエミュレーションのため増やしても速くなりません",
            arch.label, arch.max_vcpu, vm.vcpu));
    }
    if vm.ram_mib > arch.max_ram_mib {
        return Err(format!("{}のメモリ上限は{}MiBです（現在{}MiB）",
            arch.label, arch.max_ram_mib, vm.ram_mib));
    }
    if vm.arch != "x86_64" {
        // TCG guests: x86/KVM-only features refused with reasons.
        if !vm.pci_passthrough.is_empty() {
            return Err("PCIパススルーはx86_64ゲストのみです（他アーキはTCGでVFIO不可）".into());
        }
        if vm.nested_virt {
            return Err("ゲスト内仮想化はx86_64+KVMのみです".into());
        }
        if vm.hv_enlighten == "on" {
            return Err("Hyper-V拡張はx86_64+KVMのみです（offにしてください）".into());
        }
        if vm.low_latency {
            return Err("低遅延プロファイルはx86_64ゲスト用です（他アーキはTCGで遅延保証不可）".into());
        }
        if !vm.floppies.is_empty()
            && !matches!(vm.arch.as_str(), "i386" | "fmtowns" | "pc98" | "x68000" | "msx")
        {
            return Err(format!("{}ではフロッピーは使えません", arch.label));
        }
        if vm.sound != "none"
            && !matches!(vm.arch.as_str(), "i386" | "fmtowns" | "pc98" | "x68000" | "msx")
        {
            return Err(format!("{}ではサウンドデバイス（hda/ac97/sb16）は使えません（noneにしてください。sb16はx86系のDOS用です）", arch.label));
        }
        if vm.firmware == "uefi" && !matches!(vm.arch.as_str(), "aarch64" | "arm" | "loongarch64" | "riscv64" | "i386") {
            return Err(format!("{}のファームウェアは{}です（UEFI設定は使えません。biosにしてください）",
                arch.label, arch.firmware_label));
        }
        if vm.video == "cirrus" && !matches!(vm.arch.as_str(), "ppc" | "sparc64" | "alpha" | "mips" | "mips64" | "mipsel" | "mips64el" | "i386") {
            return Err(format!("{}ではcirrusビデオは使えません（std/virtio/none）", arch.label));
        }
        if vm.video == "virtio" && !matches!(vm.arch.as_str(), "aarch64" | "arm" | "riscv64" | "riscv32" | "loongarch64" | "ppc" | "ppc64" | "i386" | "xtensa" | "or1k") {
            return Err(format!("{}ではvirtioビデオは使えません（std/none）", arch.label));
        }
        if vm.usb != "none" && !arch.pci {
            return Err(format!("{}ではUSBコントローラは使えません（noneにしてください）", arch.label));
        }
        if !vm.usb_passthrough.is_empty() && vm.usb == "none" {
            return Err("USBパススルーにはUSBコントローラが必要です".into());
        }
        if vm.arch == "arm" && !vm.usb_passthrough.is_empty() {
            return Err("arm（virtio-mmio構成）ではUSBパススルーは使えません（Alpine armv7カーネルにPCI/USBホストがありません）".into());
        }
        if vm.parallel != "none" && vm.arch != "i386" {
            return Err(format!("{}ではパラレルポート（ISA）は使えません（x86_64のみ。noneにしてください）", arch.label));
        }
        for (i, d) in vm.disks.iter().enumerate() {
            let ok = match vm.arch.as_str() {
                // Disk-less embedded boards: placeholder only.
                "microblaze" | "rx" | "tricore" | "avr" | "hexagon" => d.bus == "none",
                "sparc" | "m68k" => matches!(d.bus.as_str(), "scsi" | "virtio"),
                "s390x" => matches!(d.bus.as_str(), "virtio" | "scsi"),
                "ppc64" => matches!(d.bus.as_str(), "scsi" | "virtio"),
                // hppa boots only from the onboard LSI SCSI;
                // sh4 r2d only has the onboard IDE (CF) bus.
                "hppa" => d.bus == "scsi",
                // FM TOWNS HDD is the FMT-121 SCSI card only.
                "fmtowns" => d.bus == "scsi",
                // Retro (v0.12.0): PC-98 HDD is IMGMOUNTed
                // (ide token), X68000 SCSI/SASI, MSX placeholder.
                "pc98" => d.bus == "ide",
                "x68000" | "msx" => d.bus == "scsi",
                "sh4" => d.bus == "ide",
                "aarch64" | "arm" | "riscv64" | "riscv32" | "loongarch64"
                | "xtensa" | "or1k" => matches!(d.bus.as_str(), "virtio" | "sata" | "scsi"),
                _ => matches!(d.bus.as_str(), "ide" | "scsi" | "virtio" | "sata"),
            };
            if !ok {
                return Err(format!("{}ではディスク{}のバス {} は使えません（推奨: {}）",
                    arch.label, i + 1, d.bus, arch.disk_bus));
            }
        }
    }
    if vm.sockets > 64 || vm.cores > 64 || vm.threads > 64 || !(1..=64).contains(&vm.vcpu) {
        return Err(format!(
            "vCPUは合計1〜64にしてください（現在 {}ソケット×{}コア×{}スレッド={}）",
            vm.sockets, vm.cores, vm.threads, vm.vcpu
        ));
    }
    if vm.arch == "fmtowns" {
        if !(1..=6).contains(&vm.ram_mib) {
            return Err("FM TOWNSのメモリは1〜6MiBです（MAME fmtownsのRAMオプション。実機の増設上限相当）".into());
        }
    } else if vm.arch == "pc98" {
        if !(4..=64).contains(&vm.ram_mib) {
            return Err("PC-98のメモリは4〜64MiBです（DOSBox-X memsize）".into());
        }
    } else if vm.arch == "x68000" {
        if !(1..=12).contains(&vm.ram_mib) {
            return Err("X68000のメモリは1〜12MiBです（MAME ramsize）".into());
        }
    } else if vm.arch == "msx" {
        if vm.ram_mib != 1 {
            return Err("MSX2のメモリは1MiB固定です".into());
        }
    } else if !(16..=262144).contains(&vm.ram_mib) {
        return Err("メモリは16MiB〜256GiBにしてください（DOS等レガシーゲスト向けに下限16MiB）".into());
    }
    let host_total = host_mem_total_mib();
    if host_total > 0 && vm.ram_mib as u64 > host_total {
        return Err(format!(
            "メモリ{}MiBはホストの搭載メモリ{}MiBを超えています",
            vm.ram_mib, host_total
        ));
    }
    if vm.firmware != "bios" && vm.firmware != "uefi" {
        return Err("ファームウェアは bios/uefi のどちらかです".into());
    }
    if !vm.towns_rom.is_empty()
        && (!valid_media_filename(&vm.towns_rom) || media_kind(&vm.towns_rom) != "rom")
    {
        return Err("ROMはメディアライブラリの .zip ファイル名で指定してください（fmtowns.zip等。PC-98/X68000/MSXも同じ欄を使います）".into());
    }
    if vm.arch == "fmtowns" {
        if vm.disks.len() > 5 {
            return Err("FM TOWNSのSCSI HDDは最大5台です".into());
        }
        if vm.cdroms.len() > 1 {
            return Err("FM TOWNSのCD-ROMドライブは1台です".into());
        }
        if !vm.serials.is_empty() {
            return Err("FM TOWNSではシリアルポート設定は使えません（MAME側RS-232Cは未接続）".into());
        }
        if !vm.kernel.is_empty() || !vm.initrd.is_empty() {
            return Err("FM TOWNSではカーネル直接起動は使えません".into());
        }
    }
    if is_retro(&vm.arch) {
        // Retro machine shapes (v0.12.0, retro.rs media slots).
        let (max_disks, max_cd, max_floppy) = match vm.arch.as_str() {
            "x68000" => (1, 1, 4),
            "msx" => (1, 0, 1),
            _ => (1, 1, 2), // pc98
        };
        if vm.disks.len() > max_disks {
            return Err(format!("{}のHDDは最大{max_disks}台です", arch.label));
        }
        if vm.cdroms.iter().filter(|c| !c.is_empty()).count() > max_cd
            || (max_cd == 0 && !vm.cdroms.is_empty() && vm.cdroms.iter().any(|c| !c.is_empty()))
        {
            return Err(format!("{}のCD-ROMドライブは{max_cd}台です", arch.label));
        }
        if vm.floppies.len() > max_floppy {
            return Err(format!("{}のフロッピードライブは最大{max_floppy}台です", arch.label));
        }
        if !vm.serials.is_empty() {
            return Err(format!("{}ではシリアルポート設定は使えません", arch.label));
        }
        if !vm.kernel.is_empty() || !vm.initrd.is_empty() {
            return Err(format!("{}ではカーネル直接起動は使えません", arch.label));
        }
    }
    // MSX cartridge/cassette (v0.12.0).
    if !vm.retro_cart.is_empty() {
        if vm.arch != "msx" {
            return Err("カートリッジ/カセット指定はMSX2のみです".into());
        }
        let lower = vm.retro_cart.to_lowercase();
        if !valid_media_filename(&vm.retro_cart)
            || !(media_kind(&vm.retro_cart) == "cart" || lower.ends_with(".bin"))
        {
            return Err(format!(
                "MSXカートリッジ/カセット名が不正です: {}（.rom/.mx1/.bin/.cas/.wav/.flac/.tap/.tsx、: ; , は不可）",
                vm.retro_cart
            ));
        }
    }
    // Secure Boot / TPM (v0.12.0, secboot.rs): arch/firmware/
    // machine combination is the module's verdict.
    {
        let cfg = crate::secboot::SecBootCfg::new(
            vm.secure_boot,
            crate::secboot::TpmKind::parse(&vm.tpm)?,
        );
        cfg.validate(&vm.arch, &vm.firmware, &vm.machine)?;
    }
    // Per-VM firewall rules (v0.12.0, ops2).
    if vm.fw_rules.len() > 64 {
        return Err("VMファイアウォールルールは64件までです".into());
    }
    for rule in &vm.fw_rules {
        rule.validate()?;
    }
    // Storage pool / SPICE (v0.13.0).
    if vm.pool != "default" && !cfg.host.pools.iter().any(|p| p.id == vm.pool) {
        return Err(format!(
            "ストレージプール {} がありません（ホスト設定でプールを作成してください）",
            vm.pool
        ));
    }
    if vm.video == "qxl" && !matches!(vm.arch.as_str(), "x86_64" | "i386") {
        return Err("QXLビデオはx86_64/i386ゲストのみです".into());
    }
    if vm.spice_enabled && !matches!(vm.arch.as_str(), "x86_64" | "i386") {
        return Err("SPICEコンソールはx86_64/i386ゲストのみです".into());
    }
    if vm.spice_external && !vm.spice_enabled {
        return Err("外部SPICEを許可するにはSPICEコンソール自体を有効にしてください".into());
    }
    if vm.spice_enabled && !crate::spice::valid_spice_password(&vm.spice_password) {
        return Err("SPICEパスワードは英数字8〜32文字です（保存時に自動生成されます）".into());
    }
    // Listener port collisions (v0.13.0): SPICE external
    // 6100+(id-100) overlaps other VMs' VNC ports
    // (5900+(id-100), +1000 internal when external VNC is on),
    // and vice versa. Loopback-only SPICE uses 16100+ and never
    // collides; only enabled listeners are checked.
    {
        let mut listeners: Vec<(u16, String)> = Vec::new();
        let mut push_listener = |port: u16, what: String| -> Result<(), String> {
            if let Some((_, other)) = listeners.iter().find(|(p, _)| *p == port) {
                return Err(format!(
                    "ポート{port}が競合します: {what} と {other}（SPICE外部公開/VNCの組み合わせを見直してください）"
                ));
            }
            listeners.push((port, what));
            Ok(())
        };
        for other in cfg.vms.iter().filter(|v| Some(v.id) != self_id) {
            if other.vnc_enabled {
                push_listener(other.vnc_internal_port(), format!("VM{}のVNC", other.id))?;
                if other.vnc_external {
                    push_listener(other.vnc_port(), format!("VM{}の外部VNC", other.id))?;
                }
            }
            if other.spice_enabled && other.spice_external {
                push_listener(
                    crate::spice::spice_port(other.id),
                    format!("VM{}の外部SPICE", other.id),
                )?;
            }
        }
        if vm.vnc_enabled {
            push_listener(vm.vnc_internal_port(), format!("VM{}のVNC", vm.id))?;
            if vm.vnc_external {
                push_listener(vm.vnc_port(), format!("VM{}の外部VNC", vm.id))?;
            }
        }
        if vm.spice_enabled && vm.spice_external {
            push_listener(
                crate::spice::spice_port(vm.id),
                format!("VM{}の外部SPICE", vm.id),
            )?;
        }
    }
    if vm.vnc_external && !vm.vnc_enabled {
        return Err("外部VNCを許可するにはVNCコンソール自体を有効にしてください".into());
    }
    if !matches!(vm.vnc_bind.as_str(), "host" | "all") {
        return Err("外部VNCの待ち受けは host（ホストIPのみ）/all（全インターフェース）のどちらかです".into());
    }
    if vm.vnc_external
        && vm.vnc_accounts.is_empty()
        && !valid_vnc_password(&vm.vnc_password)
    {
        return Err(
            "外部VNCには許可アカウントを選ぶか、VM専用パスワード（4〜8文字）を設定してください。VNC認証はDESで8文字までしか効きません"
                .into(),
        );
    }
    for name in &vm.vnc_accounts {
        if !crate::accounts::valid_name(name) {
            return Err(format!("VNC許可アカウント名が不正です: {name}"));
        }
    }
    if !vm.vnc_external && !vm.vnc_password.is_empty() && !valid_vnc_password(&vm.vnc_password) {
        return Err("外部VNCパスワードの形式が不正です（4〜8文字の半角英数記号）".into());
    }
    // Other VMs, compared normalized, skipping exactly one entry
    // for self (the stored old version). Used by the disk-source,
    // MAC, forward, serial and USB uniqueness checks below.
    let mut others: Vec<VmDef> = Vec::new();
    let mut skipped_self = false;
    for other in &cfg.vms {
        if self_id == Some(other.id) && !skipped_self {
            skipped_self = true;
            continue;
        }
        let mut other = other.clone();
        other.normalize();
        others.push(other);
    }
    // Disks.
    if vm.disks.is_empty() || vm.disks.len() > 8 {
        return Err("ディスクは1〜8台にしてください".into());
    }
    for (i, disk) in vm.disks.iter().enumerate() {
        if !(1..=4096).contains(&disk.size_gib) {
            return Err(format!("ディスク{}の容量は1〜4096GiBにしてください", i + 1));
        }
        if !matches!(disk.bus.as_str(), "virtio" | "ide" | "sata" | "scsi" | "none") {
            return Err(format!(
                "ディスク{}のバスは virtio/ide/sata/scsi/none のどれかです（noneはディスク無し組み込みアーキ用）",
                i + 1
            ));
        }
        if !matches!(
            disk.cache.as_str(),
            "none" | "writeback" | "writethrough" | "unsafe"
        ) {
            return Err(format!(
                "ディスク{}のキャッシュは none/writeback/writethrough/unsafe のどれかです",
                i + 1
            ));
        }
        if disk.bus == "none" && !disk.source.is_empty() {
            return Err(format!(
                "ディスク{}はバスnone（未接続）のため接続イメージは使えません",
                i + 1
            ));
        }
        if !disk.source.is_empty() {
            if !valid_media_filename(&disk.source) || media_kind(&disk.source) != "disk" {
                return Err(format!(
                    "ディスク{}の接続イメージが不正です: {}（.img/.qcow2/.vmdk/.raw、: ; , は不可）",
                    i + 1,
                    disk.source
                ));
            }
            if !disk.format.is_empty()
                && !matches!(
                    disk.format.as_str(),
                    "raw" | "qcow2" | "vmdk" | "vdi" | "vhdx" | "vpc"
                )
            {
                return Err(format!(
                    "ディスク{}のイメージ形式が不正です: {}",
                    i + 1,
                    disk.format
                ));
            }
            // The same library image must never be attached
            // read-write while anyone else (another disk in this
            // VM, another VM, a CD/DVD slot) also has it open:
            // a read-only viewer of a disk being written sees
            // torn state, and two writers corrupt it. Read-only
            // + read-only sharing is fine. Copy-source is
            // transient: the copy is private, never conflicts.
            if !disk.copy_source {
                if vm.disks.iter().enumerate().any(|(j, d)| {
                    j != i
                        && d.source == disk.source
                        && !d.copy_source
                        && !(disk.readonly && d.readonly)
                }) {
                    return Err(format!(
                        "イメージ {} がこのVM内で二重接続されています（読み書きと読み取り専用の併用も不可）",
                        disk.source
                    ));
                }
                if let Some(other) = others.iter().find(|v| {
                    v.disks.iter().any(|d| {
                        d.source == disk.source && !d.copy_source && !(disk.readonly && d.readonly)
                    })
                }) {
                    return Err(format!(
                        "イメージ {} はVM {}が接続しています（読み書き接続は単独のみ。コピーして使ってください）",
                        disk.source, other.id
                    ));
                }
                if !disk.readonly
                    && (vm.cdroms.iter().any(|c| c == &disk.source)
                        || others
                            .iter()
                            .any(|v| v.cdroms.iter().any(|c| c == &disk.source)))
                {
                    return Err(format!(
                        "イメージ {} はCD/DVDとしても装着されています（読み書き接続と併用できません）",
                        disk.source
                    ));
                }
            }
        }
    }
    if vm.disks.iter().filter(|d| d.bus == "ide").count() > 4 {
        return Err("IDEディスクは4台までです（i440FXのIDEは2ch×2台）".into());
    }
    if cd_bus_for_arch(&vm.arch) == "ahci"
        && vm.disks.iter().filter(|d| d.bus == "sata").count() + vm.cdroms.len() > 6
    {
        return Err("SATAディスクとCD/DVDの合計は6台までです（AHCIポート数）".into());
    }
    if cd_bus_for_arch(&vm.arch) == "ide"
        && vm.disks.iter().filter(|d| d.bus == "ide").count() + vm.cdroms.len() > 4
    {
        return Err("IDEディスクとCD/DVDの合計は4台までです（IDEは2ch×2台）".into());
    }
    if vm.boot_disk as usize >= vm.disks.len() {
        return Err("起動ディスクの指定がディスク台数の範囲外です".into());
    }
    // CD/DVD.
    if vm.cdroms.len() > 2 {
        return Err("CD/DVDドライブは2台までです".into());
    }
    if cd_bus_for_arch(&vm.arch) == "none"
        && vm.cdroms.iter().any(|c| !c.is_empty())
    {
        return Err(format!(
            "{}にはCD/DVDを接続するバスがありません（カーネル直接起動のみです）",
            arch_label(&vm.arch)
        ));
    }
    for iso in &vm.cdroms {
        if iso.is_empty() {
            continue; // empty drive (ejected media, v0.5.0)
        }
        // CD/DVD accepts .iso and disk images (.img etc. are read as
        // raw CD media; a hard-disk image usually does not boot from
        // a CD drive - the UIs say so and steer to hard-disk attach).
        if !valid_media_filename(iso) || !matches!(media_kind(iso), "iso" | "disk") {
            return Err(format!(
                "CD/DVDイメージ名が不正です: {iso}（.iso/.img/.qcow2/.vmdk/.raw、: ; , は不可。カーネルファイルは「カーネル直接起動」欄へ）"
            ));
        }
        // A CD attach must not alias another VM's read-write disk.
        if let Some(other) = others.iter().find(|v| {
            v.disks
                .iter()
                .any(|d| d.source == *iso && !d.readonly && !d.copy_source)
        }) {
            return Err(format!(
                "イメージ {iso} はVM {}がハードディスクとして読み書き接続しています（CD/DVD併用不可）",
                other.id
            ));
        }
    }
    // NICs, MACs, forwards (others computed above).
    if vm.nics.is_empty() || vm.nics.len() > 4 {
        return Err("NICは1〜4枚にしてください".into());
    }
    for (i, nic) in vm.nics.iter().enumerate() {
        if !matches!(nic.model.as_str(),
            "virtio" | "e1000" | "rtl8139" | "sungem" | "sunhme" | "lance" | "pcnet" | "ne2k_pci" | "ne2k_isa" | "none" | "onboard") {
            return Err(format!(
                "NIC{}のモデルは virtio/e1000/rtl8139/sungem/sunhme/lance/pcnet/ne2k_pci/ne2k_isa/none/onboard のどれかです",
                i + 1
            ));
        }
        let nic_ok = match vm.arch.as_str() {
            "x86_64" | "i386" => matches!(nic.model.as_str(), "virtio" | "e1000" | "rtl8139" | "ne2k_isa" | "ne2k_pci"),
            "sparc" => nic.model == "lance",
            // NIC-less embedded boards / onboard-only NIC.
            "rx" | "tricore" | "avr" | "hexagon" | "fmtowns" | "pc98" | "x68000"
            | "msx" => nic.model == "none",
            "microblaze" => nic.model == "onboard",
            "m68k" | "s390x" => nic.model == "virtio",
            "sparc64" => matches!(nic.model.as_str(), "sunhme" | "e1000" | "rtl8139" | "virtio"),
            "ppc" => matches!(nic.model.as_str(), "sungem" | "e1000" | "rtl8139" | "pcnet" | "virtio"),
            _ => matches!(nic.model.as_str(), "virtio" | "e1000" | "rtl8139" | "pcnet" | "ne2k_pci"),
        };
        if !nic_ok {
            return Err(format!("{}ではNIC{}のモデル {} は使えません（推奨: {}）",
                arch.label, i + 1, nic.model, arch.nic_model));
        }
        if nic.model == "none" && (nic.mode == "bridge" || !nic.forwards.is_empty()) {
            return Err(format!(
                "NIC{}はモデルnone（未接続）のためブリッジ/ポート転送は使えません",
                i + 1
            ));
        }
        if !nic.mac.is_empty() && !valid_mac(&nic.mac) {
            return Err(format!(
                "NIC{}のMACアドレスが不正です: {}（例 52:54:00:12:34:56、ユニキャストのみ）",
                i + 1,
                nic.mac
            ));
        }
        if nic.forwards.len() > 16 {
            return Err(format!("NIC{}のポート転送は16個までです", i + 1));
        }
        if !matches!(nic.mode.as_str(), "nat" | "bridge") {
            return Err(format!(
                "NIC{}の接続方式は nat/bridge のどちらかです",
                i + 1
            ));
        }
        if nic.mode == "bridge" {
            if !valid_iface_name(&nic.bridge)
                || nic.bridge.starts_with("tap")
                || nic.bridge.starts_with("yv")
            {
                return Err(format!(
                    "NIC{}のブリッジ名が不正です: {}（例 vmbr0。tap*/yv* は予約名です）",
                    i + 1,
                    nic.bridge
                ));
            }
            if !nic.forwards.is_empty() {
                return Err(format!(
                    "NIC{}はブリッジ接続のためポート転送は使えません（ゲストIPへ直接接続してください）",
                    i + 1
                ));
            }
        }
        if nic.vlan > 4094 {
            return Err(format!("NIC{}のVLAN IDは0〜4094にしてください", i + 1));
        }
        if nic.vlan != 0 && nic.mode != "bridge" {
            return Err(format!(
                "NIC{}のVLANタグはブリッジ接続でのみ使えます",
                i + 1
            ));
        }
    }
    if vm.nics.iter().filter(|n| n.model == "ne2k_isa").count() > 1 {
        return Err("ne2k_isaは1枚までです（I/O 0x300 / IRQ9固定のため。2枚目はne2k_pci等にしてください）".into());
    }
    // Kernel direct boot / icount / parallel (v0.9.0).
    for (label, name) in [("カーネル", &vm.kernel), ("initrd", &vm.initrd)] {
        if !name.is_empty()
            && (!valid_media_filename(name) || !matches!(media_kind(name), "kernel" | "disk"))
        {
            return Err(format!(
                "{label}ファイル名が不正です: {name}（メディアライブラリのカーネル系ファイル: 拡張子なしELF/.elf/.fs/.gz等、: ; , は不可）"
            ));
        }
    }
    if vm.arch == "avr" && (!vm.initrd.is_empty() || !vm.kernel_append.trim().is_empty()) {
        return Err("avrではinitrd/カーネル引数は使えません（スケッチELFをフラッシュへ載せる方式です）".into());
    }
    if vm.kernel.is_empty() && (!vm.initrd.is_empty() || !vm.kernel_append.trim().is_empty()) {
        return Err("initrd/カーネル引数を使うにはカーネルファイルの指定が必要です".into());
    }
    if vm.kernel_append.chars().count() > 512
        || vm.kernel_append.chars().any(|c| c.is_control())
    {
        return Err("カーネル引数（-append）は512文字以内の1行にしてください".into());
    }
    if !valid_icount(&vm.icount) {
        return Err("icountは off か 0〜10 のシフト値にしてください（例 5。TCGのみ有効で、指定時はTCGで起動します）".into());
    }
    if !matches!(vm.parallel.as_str(), "none" | "file") {
        return Err("パラレルポートは none/file のどちらかです（fileはVMフォルダの parallel.log へ出力）".into());
    }
    // Machine / CPU virtualization / PCI passthrough (v0.4.0).
    if vm.arch == "x86_64" {
        if !matches!(vm.machine.as_str(), "pc" | "q35") {
            return Err("マシンタイプは pc/q35 のどちらかです".into());
        }
    } else if vm.machine != arch.machine {
        return Err(format!("{}のマシンタイプは {} 固定です（現在 {}）",
            arch.label, arch.machine, vm.machine));
    }
    if vm.machine == "q35" {
        if vm.disks.iter().any(|d| d.bus == "ide") {
            return Err("q35ではIDEディスクは使えません（SATA/virtioに変更してください）".into());
        }
        if vm.usb == "uhci" {
            return Err("q35ではUHCIは使えません（EHCI/xHCIに変更してください）".into());
        }
    }
    if !matches!(vm.hv_enlighten.as_str(), "auto" | "on" | "off") {
        return Err("Hyper-V拡張は auto/on/off のどれかです".into());
    }
    if vm.pci_passthrough.len() > 4 {
        return Err("PCIパススルーは4個までです".into());
    }
    for (i, pci) in vm.pci_passthrough.iter().enumerate() {
        if !valid_pci_addr(&pci.addr) {
            return Err(format!(
                "PCIパススルー{}のアドレスが不正です: {}（例 0000:01:00.0）",
                i + 1,
                pci.addr
            ));
        }
        if vm.pci_passthrough[..i].iter().any(|o| o.addr == pci.addr) {
            return Err(format!("PCIデバイス {} が重複しています", pci.addr));
        }
        if let Some(other) = others
            .iter()
            .find(|v| v.pci_passthrough.iter().any(|o| o.addr == pci.addr))
        {
            return Err(format!(
                "PCIデバイス {} はVM {}が使っています",
                pci.addr, other.id
            ));
        }
        if !pci.romfile.is_empty() && !valid_rom_filename(&pci.romfile) {
            return Err(format!("ROMファイル名が不正です: {}", pci.romfile));
        }
        if pci.x_vga && vm.firmware != "bios" {
            return Err(
                "x-vgaはレガシーBIOS起動でのみ使えます（UEFIでは無効にしてください）".into(),
            );
        }
    }
    // Effective-MAC uniqueness. Auto-vs-auto collisions (ids 256
    // apart share the v0.1.0 formula) are tolerated for compat;
    // any collision involving a custom MAC is rejected.
    for (i, nic) in vm.nics.iter().enumerate() {
        let mac = vm.mac_for(i);
        let custom = !nic.mac.is_empty();
        for (j, other_nic) in vm.nics.iter().enumerate().skip(i + 1) {
            if vm.mac_for(j) == mac && (custom || !other_nic.mac.is_empty()) {
                return Err(format!("MACアドレス {mac} がこのVM内で重複しています"));
            }
        }
        for other in &others {
            for (j, other_nic) in other.nics.iter().enumerate() {
                if other.mac_for(j) == mac && (custom || !other_nic.mac.is_empty()) {
                    return Err(format!("MACアドレス {mac} はVM {}が使っています", other.id));
                }
            }
        }
    }
    // Forward host ports must not collide within the VM, with other
    // VMs, with the web GUI, or with any VM's VNC port (reserved
    // even while that VM's VNC is disabled, so enabling it later
    // cannot break a forward).
    let mut vnc_ports: Vec<u16> = cfg
        .vms
        .iter()
        .chain(std::iter::once(&vm))
        .filter(|v| (100..=999).contains(&v.id))
        .map(|v| v.vnc_port())
        .collect();
    vnc_ports.sort_unstable();
    vnc_ports.dedup();
    let mut seen: Vec<(String, u16)> = Vec::new();
    for nic in &vm.nics {
        for f in &nic.forwards {
            if f.proto != "tcp" && f.proto != "udp" {
                return Err(format!("プロトコルは tcp/udp のみです: {}", f.proto));
            }
            if f.host_port == 0 || f.guest_port == 0 {
                return Err("ポート0は使えません".into());
            }
            if f.host_port == cfg.host.web_port || f.host_port == cfg.host.https_port {
                return Err(format!("ホストポート{}はWeb GUIと競合します", f.host_port));
            }
            if vnc_ports.contains(&f.host_port) {
                return Err(format!(
                    "ホストポート{}はVNC用ポート（5900〜）と競合します",
                    f.host_port
                ));
            }
            if others.iter().any(|v| {
                v.nics.iter().any(|n| {
                    n.forwards
                        .iter()
                        .any(|o| o.proto == f.proto && o.host_port == f.host_port)
                })
            }) {
                return Err(format!(
                    "ホストポート {}/{} は他のVMが使っています",
                    f.proto, f.host_port
                ));
            }
            if seen.contains(&(f.proto.clone(), f.host_port)) {
                return Err(format!(
                    "ポート転送が重複しています: {}/{}",
                    f.proto, f.host_port
                ));
            }
            seen.push((f.proto.clone(), f.host_port));
        }
    }
    // Display / sound / USB / RTC.
    if !matches!(vm.video.as_str(), "std" | "virtio" | "cirrus" | "qxl" | "none") {
        return Err("ビデオは std/virtio/cirrus/qxl/none のどれかです".into());
    }
    if !(4..=256).contains(&vm.vram_mib) {
        return Err("VRAMは4〜256MiBにしてください".into());
    }
    if !matches!(vm.sound.as_str(), "none" | "hda" | "ac97" | "sb16") {
        return Err("サウンドは none/hda/ac97/sb16 のどれかです（sb16はSound Blaster 16+PCスピーカー、DOS用）".into());
    }
    if vm.sound == "sb16"
        && !is_x86_family(&vm.arch)
        && !is_fmtowns(&vm.arch)
        && !is_retro(&vm.arch)
    {
        return Err("sb16（ISA Sound Blaster 16）はx86系ゲストのみです".into());
    }
    if (is_fmtowns(&vm.arch) || is_retro(&vm.arch))
        && !matches!(vm.sound.as_str(), "none" | "sb16")
    {
        return Err(format!(
            "{}のサウンドは sb16（FM音源をホストへ）か none です",
            arch.label
        ));
    }
    if !matches!(vm.usb.as_str(), "none" | "uhci" | "ehci" | "xhci") {
        return Err("USBは none/uhci/ehci/xhci のどれかです".into());
    }
    if vm.rtc_base != "utc" && vm.rtc_base != "localtime" {
        return Err("RTCは utc/localtime のどちらかです".into());
    }
    // Serial ports (COM1..COM4).
    if vm.serials.len() > 4 {
        return Err("シリアルポートは4個までです".into());
    }
    if vm.serials.len() > arch_max_serials(&vm.arch) {
        return Err(format!(
            "{}のシリアルポートは{}個までです（実機のUART数）",
            arch_label(&vm.arch),
            arch_max_serials(&vm.arch)
        ));
    }
    let mut serial_listen_ports: Vec<u16> = Vec::new();
    for (i, serial) in vm.serials.iter().enumerate() {
        let n = i + 1;
        match serial.backend.as_str() {
            "none" | "pty" | "null" => {}
            "device" => {
                if !valid_serial_device(&serial.target) {
                    return Err(format!(
                        "シリアル{n}のデバイスが不正です: {}（/dev/ttyS0、/dev/ttyUSB0、/dev/ttyACM0 形式）",
                        serial.target
                    ));
                }
                if vm.serials[..i]
                    .iter()
                    .any(|o| o.backend == "device" && o.target == serial.target)
                {
                    return Err(format!(
                        "シリアルデバイス {} がこのVM内で重複しています",
                        serial.target
                    ));
                }
                if others.iter().any(|v| {
                    v.serials
                        .iter()
                        .any(|o| o.backend == "device" && o.target == serial.target)
                }) {
                    return Err(format!(
                        "シリアルデバイス {} は他のVMが使っています",
                        serial.target
                    ));
                }
            }
            "tcp-listen" | "tcp-connect" => {
                let port = parse_host_port(&serial.target).ok_or_else(|| {
                    format!(
                        "シリアル{n}の接続先が不正です: {}（例 127.0.0.1:4001）",
                        serial.target
                    )
                })?;
                if serial.backend == "tcp-listen" {
                    if port == cfg.host.web_port || port == cfg.host.https_port {
                        return Err(format!("シリアル{n}の待ち受けポート{port}はWeb GUIと競合します"));
                    }
                    if vnc_ports.contains(&port) {
                        return Err(format!(
                            "シリアル{n}の待ち受けポート{port}はVNC用ポートと競合します"
                        ));
                    }
                    if vm.nics.iter().any(|nic| {
                        nic.forwards
                            .iter()
                            .any(|f| f.proto == "tcp" && f.host_port == port)
                    }) {
                        return Err(format!(
                            "シリアル{n}の待ち受けポート{port}はこのVMのポート転送と競合します"
                        ));
                    }
                    if serial_listen_ports.contains(&port)
                        || others.iter().any(|v| {
                            v.serials.iter().any(|o| {
                                o.backend == "tcp-listen"
                                    && parse_host_port(&o.target) == Some(port)
                            }) || v.nics.iter().any(|nic| {
                                nic.forwards
                                    .iter()
                                    .any(|f| f.proto == "tcp" && f.host_port == port)
                            })
                        })
                    {
                        return Err(format!(
                            "シリアル{n}の待ち受けポート{port}は他のVMが使っています"
                        ));
                    }
                    serial_listen_ports.push(port);
                }
            }
            "file" => {
                // Reserved names in vms/<id>/: the QEMU log, the
                // legacy serial log, pidfile, NVRAM and the disk
                // images themselves must never be overwritten by
                // a serial file backend.
                let reserved = matches!(
                    serial.target.as_str(),
                    "qemu.log" | "serial.log" | "qemu.pid" | "nvram.fd" | "nvram.fd.bak"
                        | "nvram.code"
                ) || (serial.target.starts_with("disk")
                    && serial.target.ends_with(".qcow2"));
                if !valid_upload_filename(&serial.target)
                    || serial.target.contains('|')
                    || serial.target.contains(';')
                    || serial.target.contains(',')
                    || reserved
                {
                    return Err(format!(
                        "シリアル{n}のログファイル名が不正です: {}（予約名 qemu.log/serial.log/disk*.qcow2 等は不可）",
                        serial.target
                    ));
                }
                if vm.serials[..i]
                    .iter()
                    .any(|o| o.backend == "file" && o.target == serial.target)
                {
                    return Err(format!(
                        "シリアルログ {} がこのVM内で重複しています",
                        serial.target
                    ));
                }
            }
            other => {
                return Err(format!(
                    "シリアル{n}のバックエンドが不正です: {other}（none/device/tcp-listen/tcp-connect/file/pty/null）"
                ))
            }
        }
        if serial.target.contains('|') || serial.target.contains(';') {
            return Err(format!("シリアル{n}の接続先に | と ; は使えません"));
        }
    }
    // Floppy drives (X68000 has four).
    let max_floppies = if vm.arch == "x68000" { 4 } else { 2 };
    if vm.floppies.len() > max_floppies {
        return Err(format!("フロッピードライブは{max_floppies}台までです"));
    }
    for (i, floppy) in vm.floppies.iter().enumerate() {
        if !floppy.image.is_empty() && !valid_floppy_filename(&floppy.image) {
            return Err(format!(
                "フロッピー{}のイメージ名が不正です: {}（空白・|・;・, は不可、.img/.ima/.vfd）",
                i + 1,
                floppy.image
            ));
        }
        if !floppy.image.is_empty() && vm.floppies[..i].iter().any(|o| o.image == floppy.image) {
            return Err(format!(
                "フロッピーイメージ {} がA:/B:両方に入っています（同じイメージは1ドライブのみ）",
                floppy.image
            ));
        }
    }
    // Audio backend.
    if !matches!(vm.audio_backend.as_str(), "none" | "host" | "device") {
        return Err("音声出力は none/host/device のどれかです".into());
    }
    if vm.audio_backend == "device" && !valid_alsa_device(&vm.audio_device) {
        return Err(format!(
            "ALSAデバイス名が不正です: {}（default / hw:N[,M] / plughw:N[,M] / dmix:N / dsnoop:N）",
            vm.audio_device
        ));
    }
    // Direct hw: devices are exclusive in ALSA: two VMs opening
    // the same hw: card fight (second one gets no sound or an
    // error). plughw:/default go through dmix and may share.
    if vm.sound != "none" && vm.audio_backend == "device" && vm.audio_device.starts_with("hw:") {
        if let Some(other) = others.iter().find(|v| {
            v.sound != "none" && v.audio_backend == "device" && v.audio_device == vm.audio_device
        }) {
            return Err(format!(
                "ALSAデバイス {} はVM {}が使用しています（hw: は排他です。plughw: か別のカードを使ってください）",
                vm.audio_device, other.id
            ));
        }
    }
    // USB host passthrough.
    if vm.usb_passthrough.len() > 8 {
        return Err("USBパススルーは8個までです".into());
    }
    if !vm.usb_passthrough.is_empty() && vm.usb == "none" {
        return Err("USBパススルーにはUSBコントローラ（uhci/ehci/xhci）が必要です".into());
    }
    for (i, entry) in vm.usb_passthrough.iter().enumerate() {
        if parse_usb_passthrough(entry).is_none() {
            return Err(format!(
                "USBパススルーの指定が不正です: {entry}（例 0403:6001 または @2:3）"
            ));
        }
        if vm.usb_passthrough[..i].iter().any(|o| o == entry) {
            return Err(format!("USBデバイス {entry} がこのVM内で重複しています"));
        }
        // Root hubs (1d6b:0001/0002/0003, always address 1 on
        // their bus) can never be handed to a guest.
        let (kind, a, b) = parse_usb_passthrough(entry).unwrap();
        if (kind == "vendor" && a == 0x1d6b) || (kind == "bus" && b == 1) {
            return Err(format!(
                "USBデバイス {entry} はルートハブです（パススルーできません）"
            ));
        }
        if others
            .iter()
            .any(|v| v.usb_passthrough.iter().any(|o| o == entry))
        {
            return Err(format!("USBデバイス {entry} は他のVMが使っています"));
        }
    }
    // Boot order: subset of disk,cdrom,network,floppy, no
    // duplicates, and must contain disk (a VM that can never boot
    // its disk is a trap).
    let tokens: Vec<&str> = vm.boot_order.split(',').map(|t| t.trim()).collect();
    if tokens.is_empty()
        || tokens
            .iter()
            .any(|t| !matches!(*t, "disk" | "cdrom" | "network" | "floppy"))
        || !tokens.contains(&"disk")
    {
        return Err(
            "起動順は disk を含む disk/cdrom/network/floppy の組み合わせにしてください".into(),
        );
    }
    let mut uniq = tokens.clone();
    uniq.sort_unstable();
    uniq.dedup();
    if uniq.len() != tokens.len() {
        return Err("起動順に重複があります".into());
    }
    if vm.boot_delay_secs > 30 {
        return Err("起動遅延は0〜30秒にしてください".into());
    }
    if vm.autostart_delay_secs > 3600 {
        return Err("自動起動の遅延は0〜3600秒にしてください".into());
    }
    if vm.guest_os.chars().count() > 64 || vm.guest_os.chars().any(|c| c.is_control()) {
        return Err("ゲストOS名は64文字以内の1行にしてください".into());
    }
    if vm.notes.chars().count() > 512
        || vm
            .notes
            .chars()
            .any(|c| c == '\n' || c == '\r' || (c.is_control() && c != '\t'))
    {
        return Err("メモは512文字以内の1行にしてください".into());
    }
    // Low-latency profile fields.
    if !matches!(vm.sched.as_str(), "normal" | "nice" | "fifo") {
        return Err("スケジューリングは normal/nice/fifo のどれかです".into());
    }
    if !matches!(vm.disk_aio.as_str(), "threads" | "native" | "io_uring") {
        return Err("ディスクAIOは threads/native/io_uring のどれかです".into());
    }
    // Watchdog / WoL (v0.5.0).
    if vm.watchdog_max_retries > 20 {
        return Err("ウォッチドッグの最大再試行は0〜20回にしてください".into());
    }
    if vm.watchdog_backoff_secs > 3600 {
        return Err("ウォッチドッグのバックオフは0〜3600秒にしてください".into());
    }
    if !matches!(vm.watchdog_health.as_str(), "process" | "qmp" | "tcp") {
        return Err("ウォッチドッグのヘルスチェックは process/qmp/tcp のどれかです".into());
    }
    if vm.watchdog && vm.watchdog_health == "tcp" && vm.watchdog_health_port == 0 {
        return Err("ヘルスチェックTCPにはホスト側ポート（ポート転送先）の指定が必要です".into());
    }
    if let Some(cores) = parse_cpu_pin(&vm.cpu_pin)? {
        if (cores.len() as u32) < vm.vcpu {
            return Err(format!(
                "ピン留めコア数（{}）がvCPU数（{}）より少ないです（vCPUごとに1コア必要）",
                cores.len(),
                vm.vcpu
            ));
        }
        let host_cores = host_cpu_count();
        if cores.iter().any(|c| *c >= host_cores) {
            return Err(format!(
                "ピン留めコアがホストのコア数（{host_cores}）を超えています: {}",
                vm.cpu_pin
            ));
        }
        if cores.len() >= host_cores {
            return Err(
                "全コアへのピン留めはできません（ホスト/GUI用に最低1コア残してください）".into(),
            );
        }
        if let Some(other) = others.iter().find(|v| {
            parse_cpu_pin(&v.cpu_pin)
                .ok()
                .flatten()
                .map(|oc| oc.iter().any(|c| cores.contains(c)))
                .unwrap_or(false)
        }) {
            return Err(format!(
                "ピン留めコアがVM {}と重なっています（低遅延VM同士のコア共有はジッタの元です）",
                other.id
            ));
        }
    }
    Ok(())
}

pub fn next_free_room(cfg: &Config) -> u32 {
    (101..=999)
        .find(|id| !cfg.vms.iter().any(|v| v.id == *id))
        .unwrap_or(999)
}

// ------------------------------------------------------------ status ----

#[derive(Clone, Debug)]
pub struct VmStatus {
    pub def: VmDef,
    pub running: bool,
    pub pid: Option<u32>,
    pub started: i64,
    pub accel: String,
    pub disk_actual_bytes: u64,
    pub pinned_cores: Vec<usize>,
    /// Actual VNC bind address while running ("" = stopped/off).
    pub vnc_bind: String,
    /// Host PTY paths for serial backend=pty ports (from QEMU's
    /// log line), in serial order; empty when none/unknown.
    pub serial_ptys: Vec<String>,
}

fn reap_locked(mgr: &mut Manager) {
    let mut dead: Vec<(u32, String)> = Vec::new();
    for (id, run) in mgr.running.iter_mut() {
        let status = match run.child.try_wait() {
            Ok(Some(st)) => Some(format!("{st}")),
            Ok(None) => None,
            Err(_) => crate::sys::reaped_status(run.child.id() as i32).map(|raw| {
                if raw & 0x7f == 0 {
                    format!("exit code {}", (raw >> 8) & 0xff)
                } else {
                    format!("signal {}", raw & 0x7f)
                }
            }),
        };
        if let Some(status) = status {
            dead.push((*id, status));
        }
    }
    for (id, status) in dead {
        if let Some(mut run) = mgr.running.remove(&id) {
            // Helper processes (PC-98 Xvfb/x11vnc) and swtpm
            // die with the VM, however it exited (v0.12.0).
            for child in &mut run.extra_children {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(swtpm) = &mut run.swtpm {
                swtpm.stop();
            }
            let clean = status.contains("exit status: 0")
                || status == "exit code 0";
            mgr.exited.push((id, status.clone(), clean));
            mgr.cd_media.remove(&id);
            if let Some(stop) = &run.towns_stop {
                stop.store(true, Ordering::Relaxed);
            }
            let _ = std::fs::remove_file(&run.qmp_path);
            // Release host resources the guest held: TAPs and
            // VFIO-bound PCI devices return to the host.
            crate::hostdev::cleanup_guest_taps(id);
            if let Some(def) = mgr.config.vms.iter().find(|v| v.id == id).cloned() {
                crate::hostdev::release_passthrough(&def);
            }
            // Surface the tail of qemu.log so an unexpected exit is
            // diagnosable from the console/serial log alone.
            let log_tail = std::fs::read_to_string(vm_dir(&mgr.data_dir, id).join("qemu.log"))
                .unwrap_or_default();
            let log_tail = log_tail.trim();
            let suffix = if log_tail.is_empty() {
                String::new()
            } else {
                let tail: String = log_tail
                    .chars()
                    .rev()
                    .take(300)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                format!(": {tail}")
            };
            crate::state::log_line(format!("[vm] VM {id} QEMU exited ({status}){suffix}"));
        }
    }
}

pub fn statuses() -> Vec<VmStatus> {
    let mut mgr = manager().lock().unwrap();
    reap_locked(&mut mgr);
    let data_dir = mgr.data_dir.clone();
    let mut out: Vec<VmStatus> = mgr
        .config
        .vms
        .iter()
        .map(|def| {
            let run = mgr.running.get(&def.id);
            let mut def = def.clone();
            def.normalize();
            VmStatus {
                def: def.clone(),
                running: run.is_some(),
                pid: run.map(|r| r.child.id()),
                started: run.map(|r| r.started).unwrap_or(0),
                accel: run
                    .map(|r| r.accel.clone())
                    .unwrap_or_else(|| accel_available().to_string()),
                pinned_cores: run.map(|r| r.pinned_cores.clone()).unwrap_or_default(),
                vnc_bind: run.map(|r| r.vnc_bind.clone()).unwrap_or_default(),
                serial_ptys: if run.is_some() && def.serials.iter().any(|x| x.backend == "pty") {
                    let log = std::fs::read_to_string(vm_dir(&data_dir, def.id).join("qemu.log"))
                        .unwrap_or_default();
                    parse_pty_paths(&log)
                } else {
                    Vec::new()
                },
                disk_actual_bytes: (0..def.disks.len())
                    .map(|i| {
                        std::fs::metadata(disk_file_path(&data_dir, &def, i))
                            .map(|m| m.len())
                            .unwrap_or(0)
                    })
                    .sum(),
            }
        })
        .collect();
    out.sort_by_key(|s| s.def.id);
    out
}

/// Extract "char device redirected to /dev/pts/N" paths from a
/// QEMU log (serial backend=pty).
pub fn parse_pty_paths(log: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in log.lines() {
        if let Some(rest) = line.split("redirected to ").nth(1) {
            let path = rest.split_whitespace().next().unwrap_or("");
            if path.starts_with("/dev/pts/") {
                out.push(path.to_string());
            }
        }
    }
    out
}

pub fn is_running(id: u32) -> bool {
    let mut mgr = manager().lock().unwrap();
    reap_locked(&mut mgr);
    mgr.running.contains_key(&id)
}

/// Mark a stop as operator-intentional: the watchdog must not
/// fight the user. Cleared on the next manual start.
pub fn watchdog_mark_intentional(id: u32) {
    let mut mgr = manager().lock().unwrap();
    let wd = mgr.watchdog.entry(id).or_default();
    wd.intentional_stop = true;
    wd.next_retry_unix = 0;
}

/// Manual start resets watchdog policy state.
pub fn watchdog_reset(id: u32) {
    let mut mgr = manager().lock().unwrap();
    let wd = mgr.watchdog.entry(id).or_default();
    wd.intentional_stop = false;
    wd.retries = 0;
    wd.given_up = false;
    wd.next_retry_unix = 0;
    wd.health_fails = 0;
}

pub fn watchdog_state(id: u32) -> WatchdogState {
    manager()
        .lock()
        .unwrap()
        .watchdog
        .get(&id)
        .cloned()
        .unwrap_or_default()
}

/// Drain QEMU exits recorded by reap (watchdog monitor).
pub fn take_exited() -> Vec<(u32, String, bool)> {
    let mut mgr = manager().lock().unwrap();
    reap_locked(&mut mgr);
    std::mem::take(&mut mgr.exited)
}

pub fn watchdog_update<F: FnOnce(&mut WatchdogState)>(id: u32, f: F) {
    let mut mgr = manager().lock().unwrap();
    f(mgr.watchdog.entry(id).or_default());
}

pub fn get_vm(id: u32) -> Option<VmDef> {
    let mut vm = manager()
        .lock()
        .unwrap()
        .config
        .vms
        .iter()
        .find(|v| v.id == id)
        .cloned()?;
    vm.normalize();
    Some(vm)
}

// ------------------------------------------------------------ create ----

fn check_cdroms_exist(data_dir: &Path, def: &VmDef) -> Result<(), String> {
    for iso in &def.cdroms {
        if iso.is_empty() {
            continue;
        }
        if media_path(data_dir, iso).is_none() {
            return Err(format!(
                "イメージ {iso} がありません（ストレージからアップロードしてください）"
            ));
        }
    }
    Ok(())
}

/// The file a disk actually opens: the attached library image, or
/// the VM's own qcow2.
pub fn disk_file_path(data_dir: &Path, def: &VmDef, index: usize) -> PathBuf {
    match def.disks.get(index) {
        Some(disk) if disk.is_attached() => media_path(data_dir, &disk.source)
            .unwrap_or_else(|| data_dir.join("images").join(&disk.source)),
        _ => disk_path_for_arch(data_dir, def.id, index, &def.arch),
    }
}

/// Storage-pool placement (v0.13.0): mount the VM's pool and
/// move/link its own disks there. Default pool is a no-op.
pub fn apply_pool_placement(data_dir: &Path, def: &VmDef) -> Result<(), String> {
    if def.pool == "default" || def.pool.is_empty() {
        return Ok(());
    }
    let cfg = config_snapshot();
    let pool = cfg
        .host
        .pools
        .iter()
        .find(|p| p.id == def.pool)
        .cloned()
        .ok_or_else(|| format!("ストレージプール {} がありません", def.pool))?;
    crate::pool::ensure_mounted(data_dir, &pool)?;
    let names: Vec<String> = (0..def.disks.len())
        .filter(|&i| !def.disks[i].is_attached())
        .map(|i| {
            disk_path_for_arch(data_dir, def.id, i, &def.arch)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    crate::pool::ensure_vm_links(data_dir, def.id, &def.pool, &names)
}

/// Resolve attached/copy-source disks against the library: the
/// image must exist, its format is detected with qemu-img, and
/// size_gib adopts the image's virtual size (attached disks cannot
/// be resized through the size field; copy-source disks may grow
/// beyond it). Returns Err with guidance when missing/unreadable.
fn resolve_disk_sources(data_dir: &Path, def: &mut VmDef) -> Result<(), String> {
    for (i, disk) in def.disks.iter_mut().enumerate() {
        if disk.source.is_empty() {
            continue;
        }
        let (format, virtual_bytes) = media_image_info(data_dir, &disk.source)
            .map_err(|e| format!("ディスク{}: {e}", i + 1))?;
        disk.format = format;
        let virtual_gib = virtual_gib_ceil(virtual_bytes)?;
        if disk.copy_source {
            if disk.size_gib < virtual_gib {
                disk.size_gib = virtual_gib;
            }
        } else {
            disk.size_gib = virtual_gib;
        }
    }
    def.normalize();
    Ok(())
}

fn create_disk_file(path: &Path, size_gib: u32) -> Result<(), String> {
    create_disk_file_arch(path, size_gib, "x86_64")
}

fn create_disk_file_arch(path: &Path, size_gib: u32, arch: &str) -> Result<(), String> {
    if raw_own_disk(arch) {
        // Sparse raw .hd for MAME / DOSBox-X IMGMOUNT.
        let f = std::fs::File::create(path)
            .map_err(|e| format!("レトロ機HDD作成失敗: {e}"))?;
        f.set_len(size_gib as u64 * 1024 * 1024 * 1024)
            .map_err(|e| format!("レトロ機HDD作成失敗: {e}"))?;
        return Ok(());
    }
    qemu_img(&[
        "create".into(),
        "-f".into(),
        "qcow2".into(),
        path.to_string_lossy().into_owned(),
        format!("{size_gib}G"),
    ])?;
    Ok(())
}

/// Copy a library image into a VM's own disk (qcow2 normally,
/// raw .hd for FM TOWNS), growing to size_gib when larger.
fn copy_source_to_own(
    src: &Path,
    dest: &Path,
    size_gib: u32,
    arch: &str,
) -> Result<(), String> {
    if raw_own_disk(arch) {
        let lower = src.to_string_lossy().to_lowercase();
        if [".hd", ".hdi", ".nhd", ".hdd", ".hdf", ".raw", ".img"]
            .iter()
            .any(|e| lower.ends_with(e))
        {
            std::fs::copy(src, dest).map_err(|e| format!("HDDコピー失敗: {e}"))?;
        } else {
            qemu_img(&[
                "convert".into(), "-O".into(), "raw".into(),
                src.to_string_lossy().into_owned(),
                dest.to_string_lossy().into_owned(),
            ])?;
        }
        let cur = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
        let want = size_gib as u64 * 1024 * 1024 * 1024;
        if want > cur {
            let f = std::fs::OpenOptions::new().write(true).open(dest)
                .map_err(|e| format!("HDD拡大失敗: {e}"))?;
            f.set_len(want).map_err(|e| format!("HDD拡大失敗: {e}"))?;
        }
        return Ok(());
    }
    qemu_img(&[
        "convert".into(), "-O".into(), "qcow2".into(),
        src.to_string_lossy().into_owned(),
        dest.to_string_lossy().into_owned(),
    ])?;
    let (_fmt, virtual_bytes) = image_info(dest)?;
    let virtual_gib = virtual_gib_ceil(virtual_bytes)?;
    if size_gib > virtual_gib {
        qemu_img(&[
            "resize".into(),
            dest.to_string_lossy().into_owned(),
            format!("{size_gib}G"),
        ])?;
    }
    Ok(())
}

fn remove_files(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

/// Create a VM with fresh qcow2 disks (all configured disks).
/// On any failure the partially created disk files are removed.
pub fn create_vm(mut def: VmDef) -> Result<VmDef, String> {
    // Reserve the ID atomically: a concurrent create/clone/edit/
    // start/delete of the same ID is rejected, not interleaved.
    let _guard = claim_vm(def.id, "creating")?;
    check_ram_ack()?;
    let data_dir = data_dir();
    def.normalize();
    if def.spice_enabled && def.spice_password.is_empty() {
        def.spice_password = crate::spice::generate_spice_password();
    }
    resolve_disk_sources(&data_dir, &mut def)?;
    {
        let mgr = manager().lock().unwrap();
        validate_vm(&def, &mgr.config, None)?;
    }
    check_cdroms_exist(&data_dir, &def)?;
    let _media_guards = claim_def_media(&def)?;
    let dir = vm_dir(&data_dir, def.id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    for (i, disk) in def.disks.iter().enumerate() {
        // Attached library disks own no file under vms/<id>/.
        if disk.is_attached() {
            continue;
        }
        if disk_path_for_arch(&data_dir, def.id, i, &def.arch).exists() {
            return Err(format!(
                "VM {}のディスク{}が既にあります（削除してから作り直してください）",
                def.id,
                i + 1
            ));
        }
    }
    let mut created_files: Vec<PathBuf> = Vec::new();
    let build = |def: &VmDef, created_files: &mut Vec<PathBuf>| -> Result<(), String> {
        for (i, disk) in def.disks.iter().enumerate() {
            if disk.is_attached() {
                continue;
            }
            let path = disk_path_for_arch(&data_dir, def.id, i, &def.arch);
            if disk.copy_source && !disk.source.is_empty() {
                let src = media_path(&data_dir, &disk.source)
                    .ok_or_else(|| format!("イメージ {} がありません", disk.source))?;
                copy_source_to_own(&src, &path, disk.size_gib, &def.arch)?;
                created_files.push(path);
            } else {
                create_disk_file_arch(&path, disk.size_gib, &def.arch)?;
                created_files.push(path);
            }
        }
        Ok(())
    };
    if let Err(e) = build(&def, &mut created_files) {
        remove_files(&created_files);
        return Err(e);
    }
    if let Err(e) = apply_pool_placement(&data_dir, &def) {
        remove_files(&created_files);
        return Err(e);
    }
    // Copy-source requests are fulfilled; the saved config must not
    // keep pointing at the library image.
    for disk in &mut def.disks {
        if disk.copy_source {
            disk.source.clear();
            disk.format.clear();
            disk.readonly = false;
            disk.copy_source = false;
        }
    }
    def.normalize();
    def.created = crate::state::unix_now();
    let def_commit = def.clone();
    if let Err(e) = save_config_mutated(|cfg| {
        validate_vm(&def_commit, cfg, None)?;
        cfg.vms.push(def_commit);
        Ok(())
    }) {
        remove_files(&created_files);
        return Err(e);
    }
    crate::state::log_line(format!("[vm] VM {} {} created", def.id, def.name));
    Ok(def)
}

/// Clone a template into a new VM: the template becomes disk 0
/// (grown to the configured size if larger), any extra disks are
/// fresh qcow2 files.
pub fn clone_template(slug: &str, mut def: VmDef) -> Result<VmDef, String> {
    if is_fmtowns(&def.arch) || is_retro(&def.arch) {
        return Err(format!(
            "{}はテンプレートから作成できません（HDDはraw形式のため。通常作成でHDDイメージを接続/コピーしてください）",
            arch_label(&def.arch)
        ));
    }
    let _guard = claim_vm(def.id, "creating")?;
    let _template_guard = claim_key(&format!("template:{slug}"))?;
    check_ram_ack()?;
    if !valid_slug(slug) {
        return Err("テンプレートIDが不正です".into());
    }
    let data_dir = data_dir();
    def.normalize();
    let template = {
        let mgr = manager().lock().unwrap();
        validate_vm(&def, &mgr.config, None)?;
        mgr.config
            .templates
            .iter()
            .find(|t| t.slug == slug)
            .cloned()
            .ok_or_else(|| format!("テンプレート {slug} がありません"))?
    };
    // Canonical template path: never follow a stored file field.
    let src = data_dir.join("templates").join(format!("{slug}.qcow2"));
    if !src.exists() {
        return Err(format!("テンプレートファイル {slug}.qcow2 がありません"));
    }
    if def.disks[0].size_gib < template.virtual_gib {
        def.disks[0].size_gib = template.virtual_gib;
        def.normalize();
    }
    // Disk 0 comes from the template; extra disks may attach/copy
    // library images like a normal creation.
    def.disks[0].source.clear();
    def.disks[0].format.clear();
    def.disks[0].readonly = false;
    def.disks[0].copy_source = false;
    resolve_disk_sources(&data_dir, &mut def)?;
    check_cdroms_exist(&data_dir, &def)?;
    let _media_guards = claim_def_media(&def)?;
    let dir = vm_dir(&data_dir, def.id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.is_attached() {
            continue;
        }
        if disk_path_for_arch(&data_dir, def.id, i, &def.arch).exists() {
            return Err(format!("VM {}のディスク{}が既にあります", def.id, i + 1));
        }
    }
    let mut created_files: Vec<PathBuf> = Vec::new();
    let build = |created_files: &mut Vec<PathBuf>| -> Result<(), String> {
        let disk0 = disk_path_for_arch(&data_dir, def.id, 0, &def.arch);
        // Convert (not copy): the clone gets its own allocation and
        // no backing-file tie to the template.
        qemu_img(&[
            "convert".into(),
            "-O".into(),
            "qcow2".into(),
            src.to_string_lossy().into_owned(),
            disk0.to_string_lossy().into_owned(),
        ])?;
        created_files.push(disk0.clone());
        if def.disks[0].size_gib > template.virtual_gib {
            qemu_img(&[
                "resize".into(),
                disk0.to_string_lossy().into_owned(),
                format!("{}G", def.disks[0].size_gib),
            ])?;
        }
        for (i, disk) in def.disks.iter().enumerate().skip(1) {
            if disk.is_attached() {
                continue;
            }
            let path = disk_path_for_arch(&data_dir, def.id, i, &def.arch);
            if disk.copy_source && !disk.source.is_empty() {
                let src = media_path(&data_dir, &disk.source)
                    .ok_or_else(|| format!("イメージ {} がありません", disk.source))?;
                qemu_img(&[
                    "convert".into(),
                    "-O".into(),
                    "qcow2".into(),
                    src.to_string_lossy().into_owned(),
                    path.to_string_lossy().into_owned(),
                ])?;
            } else {
                create_disk_file(&path, disk.size_gib)?;
            }
            created_files.push(path);
        }
        Ok(())
    };
    if let Err(e) = build(&mut created_files) {
        remove_files(&created_files);
        return Err(e);
    }
    for disk in &mut def.disks {
        if disk.copy_source {
            disk.source.clear();
            disk.format.clear();
            disk.readonly = false;
            disk.copy_source = false;
        }
    }
    def.normalize();
    def.created = crate::state::unix_now();
    let def_commit = def.clone();
    if let Err(e) = save_config_mutated(|cfg| {
        validate_vm(&def_commit, cfg, None)?;
        cfg.vms.push(def_commit);
        Ok(())
    }) {
        remove_files(&created_files);
        return Err(e);
    }
    crate::state::log_line(format!(
        "[vm] VM {} {} cloned from template {}",
        def.id, def.name, slug
    ));
    Ok(def)
}

/// Edit a stopped VM. Disks are matched by index: each may only
/// grow, added disks are created fresh, and removed disks' files
/// are deleted only after the new config has been saved (so a
/// failed edit never destroys data; the UI warns before removal).
/// Firmware bios<->uefi: nvram.fd is created on first UEFI start
/// and left in place when switching back to BIOS.
pub fn edit_vm(mut def: VmDef) -> Result<VmDef, String> {
    let _guard = claim_vm(def.id, "editing")?;
    let data_dir = data_dir();
    if is_running(def.id) {
        return Err("稼働中のVMは編集できません（先に停止してください）".into());
    }
    let old = get_vm(def.id).ok_or_else(|| format!("VM {}がありません", def.id))?;
    // Disk identity is by index (disk.qcow2, disk2.qcow2, ...):
    // removing a middle disk would shift every later disk's file
    // onto the wrong definition. Only trailing removal is safe;
    // the UIs enforce the same rule.
    if def.disks.len() < old.disks.len() {
        // A shrink is only a trailing removal when the kept
        // prefix still describes the same disks (same source).
        let prefix_same = def
            .disks
            .iter()
            .zip(old.disks.iter())
            .all(|(n, o)| n.source == o.source);
        if !prefix_same {
            return Err(
                "中間のディスク削除はできません（後続ディスクのファイル対応がずれるため）。末尾のディスクから削除してください"
                    .into(),
            );
        }
    }
    def.normalize();
    if def.spice_enabled && def.spice_password.is_empty() {
        def.spice_password = crate::spice::generate_spice_password();
    }
    def.created = old.created;
    resolve_disk_sources(&data_dir, &mut def)?;
    {
        let mgr = manager().lock().unwrap();
        validate_vm(&def, &mgr.config, Some(def.id))?;
    }
    check_cdroms_exist(&data_dir, &def)?;
    let _media_guards = claim_def_media(&def)?;
    for (i, disk) in def.disks.iter().enumerate() {
        let path = disk_path_for_arch(&data_dir, def.id, i, &def.arch);
        match old.disks.get(i) {
            Some(old_disk) => {
                // Shrink is only meaningless for the VM's own disk
                // kept in place; replacing a disk (attach/copy/fresh)
                // may legitimately change size either way.
                if disk.source.is_empty()
                    && old_disk.source.is_empty()
                    && disk.size_gib < old_disk.size_gib
                {
                    return Err(format!(
                        "ディスク{}は縮小できません（{}GiB→{}GiB、拡大のみ）",
                        i + 1,
                        old_disk.size_gib,
                        disk.size_gib
                    ));
                }
                if disk.source.is_empty() && !old_disk.source.is_empty() && path.exists() {
                    return Err(format!(
                        "VM {}のディスク{}のファイルが既にあります（手動で確認してください）",
                        def.id,
                        i + 1
                    ));
                }
            }
            None => {
                if !disk.is_attached() && path.exists() {
                    return Err(format!(
                        "VM {}のディスク{}のファイルが既にあります（手動で確認してください）",
                        def.id,
                        i + 1
                    ));
                }
            }
        }
    }
    // Create/copy added or replaced disks first, then grow kept
    // ones. If anything fails, newly created files are removed; an
    // already-grown disk simply stays larger than the (unchanged)
    // config says, which the next edit can adopt - never data loss.
    // Replaced own-disk files are deleted only after the new config
    // has been saved (the UIs warn about this).
    let mut added_files: Vec<PathBuf> = Vec::new();
    // Copy-source conversions are staged beside the target and
    // only renamed over the existing disk AFTER the new config
    // saves (audit C-M2: rename-before-save meant a later failure
    // left the old config pointing at a replaced disk).
    let mut staged_swaps: Vec<(PathBuf, PathBuf)> = Vec::new();
    let apply = |added_files: &mut Vec<PathBuf>,
                 staged_swaps: &mut Vec<(PathBuf, PathBuf)>|
     -> Result<(), String> {
        for (i, disk) in def.disks.iter().enumerate() {
            let path = disk_path_for_arch(&data_dir, def.id, i, &def.arch);
            let old_disk = old.disks.get(i);
            if disk.is_attached() {
                continue;
            }
            if disk.copy_source && !disk.source.is_empty() {
                let src = media_path(&data_dir, &disk.source)
                    .ok_or_else(|| format!("イメージ {} がありません", disk.source))?;
                // Convert beside the target, then rename over it, so
                // a failed convert never destroys the current disk.
                let tmp = unique_tmp_path(path.parent().unwrap_or(&data_dir), "disk");
                let _ = std::fs::remove_file(&tmp);
                copy_source_to_own(&src, &tmp, disk.size_gib, &def.arch)?;
                if old_disk.is_none() {
                    // No existing disk to protect: install directly.
                    std::fs::rename(&tmp, &path)
                        .map_err(|e| format!("ディスク{}の配置失敗: {e}", i + 1))?;
                    added_files.push(path);
                } else {
                    staged_swaps.push((tmp, path));
                }
                continue;
            }
            match old_disk {
                None => {
                    create_disk_file_arch(&path, disk.size_gib, &def.arch)?;
                    added_files.push(path);
                }
                Some(old_disk) if !old_disk.source.is_empty() => {
                    create_disk_file_arch(&path, disk.size_gib, &def.arch)?;
                    added_files.push(path);
                }
                Some(old_disk) if disk.size_gib > old_disk.size_gib => {
                    if raw_own_disk(&def.arch) {
                        let f = std::fs::OpenOptions::new().write(true).open(&path)
                            .map_err(|e| format!("HDD拡大失敗: {e}"))?;
                        f.set_len(disk.size_gib as u64 * 1024 * 1024 * 1024)
                            .map_err(|e| format!("HDD拡大失敗: {e}"))?;
                    } else {
                        qemu_img(&[
                            "resize".into(),
                            path.to_string_lossy().into_owned(),
                            format!("{}G", disk.size_gib),
                        ])?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    };
    if let Err(e) = apply(&mut added_files, &mut staged_swaps) {
        remove_files(&added_files);
        for (tmp, _) in &staged_swaps {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    for disk in &mut def.disks {
        if disk.copy_source {
            disk.source.clear();
            disk.format.clear();
            disk.readonly = false;
            disk.copy_source = false;
        }
    }
    def.normalize();
    let def_commit = def.clone();
    if let Err(e) = save_config_mutated(|cfg| {
        validate_vm(&def_commit, cfg, Some(def_commit.id))?;
        match cfg.vms.iter_mut().find(|v| v.id == def_commit.id) {
            Some(slot) => {
                *slot = def_commit;
                Ok(())
            }
            None => Err(format!("VM {}がありません", def_commit.id)),
        }
    }) {
        remove_files(&added_files);
        for (tmp, _) in &staged_swaps {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    // Config saved: swap staged copy-source disks into place.
    for (tmp, path) in &staged_swaps {
        if let Err(e) = std::fs::rename(tmp, path) {
            return Err(format!(
                "設定は保存しましたがディスク置換に失敗しました: {e}（変換済みイメージは {} に残しています）",
                tmp.display()
            ));
        }
    }
    // Config saved: now it is safe to delete removed disks' own
    // files and own files replaced by an attached library image.
    // Library images themselves are never deleted here.
    // Removing a symlink alone would orphan the real file in
    // the pool, so resolve the link target first (v0.13.0).
    let remove_own_disk = |path: &Path| {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                if let Ok(target) = std::fs::read_link(path) {
                    let target = if target.is_absolute() {
                        target
                    } else {
                        path.parent().unwrap_or(&data_dir).join(target)
                    };
                    let _ = std::fs::remove_file(&target);
                }
            }
        }
        let _ = std::fs::remove_file(path);
    };
    for i in def.disks.len()..old.disks.len() {
        if old.disks[i].source.is_empty() {
            remove_own_disk(&disk_path_for_arch(&data_dir, def.id, i, &def.arch));
            remove_own_disk(&disk_path_for_arch(&data_dir, def.id, i, &old.arch));
        }
    }
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.is_attached() {
            if let Some(old_disk) = old.disks.get(i) {
                if old_disk.source.is_empty() {
                    remove_own_disk(&disk_path_for_arch(&data_dir, def.id, i, &def.arch));
                }
            }
        }
    }
    // Pool placement change moves own disks (stopped only,
    // enforced above). Failure leaves config saved; start will
    // retry placement and refuse clearly if the pool is gone.
    apply_pool_placement(&data_dir, &def)?;
    crate::sys::sync_disks();
    Ok(def)
}

pub fn delete_vm(id: u32) -> Result<(), String> {
    let _guard = claim_vm(id, "deleting")?;
    let data_dir = data_dir();
    if is_running(id) {
        return Err("稼働中のVMは削除できません（先に停止してください）".into());
    }
    watchdog_mark_intentional(id);
    let pool_of = get_vm(id).map(|v| v.pool).unwrap_or_default();
    save_config_mutated(|cfg| {
        let before = cfg.vms.len();
        cfg.vms.retain(|v| v.id != id);
        if cfg.vms.len() == before {
            return Err(format!("VM {id}がありません"));
        }
        Ok(())
    })?;
    if !pool_of.is_empty() && pool_of != "default" {
        crate::pool::remove_vm_pool_files(&data_dir, id, &pool_of);
    }
    let dir = vm_dir(&data_dir, id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("VMフォルダ削除失敗: {e}"))?;
    }
    crate::sys::sync_disks();
    crate::state::log_line(format!("[vm] VM {id} deleted"));
    Ok(())
}

// ------------------------------------------------------------- QMP ----

fn qmp_connect(path: &Path) -> Result<(BufReader<UnixStream>, UnixStream), String> {
    qmp_connect_timeout(path, Duration::from_secs(120))
}

fn qmp_connect_timeout(
    path: &Path,
    timeout: Duration,
) -> Result<(BufReader<UnixStream>, UnixStream), String> {
    let stream =
        UnixStream::connect(path).map_err(|e| format!("QMP接続失敗 {}: {e}", path.display()))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    let write_half = stream
        .try_clone()
        .map_err(|e| format!("QMP複製失敗: {e}"))?;
    let mut reader = BufReader::new(stream);
    // Greeting, then capabilities negotiation.
    let deadline = std::time::Instant::now() + timeout;
    read_qmp_line(&mut reader, deadline)
        .map_err(|e| format!("QMP挨拶読み取り失敗: {e}"))?;
    let (mut reader, mut writer) = (reader, write_half);
    qmp_command_deadline(
        &mut reader,
        &mut writer,
        "{\"execute\":\"qmp_capabilities\"}",
        deadline,
    )?;
    Ok((reader, writer))
}

/// One QMP line, capped at 1MiB and bounded by an overall
/// deadline that async events do not reset (audit v0.5.3 C-M8:
/// read_line was unbounded and an event flood held the caller
/// forever, each event refreshing the socket timeout).
fn read_qmp_line(
    reader: &mut BufReader<UnixStream>,
    deadline: std::time::Instant,
) -> Result<String, String> {
    const MAX_QMP_LINE: usize = 1024 * 1024;
    let mut out: Vec<u8> = Vec::new();
    loop {
        if std::time::Instant::now() >= deadline {
            return Err("QMP応答がタイムアウトしました".into());
        }
        let buf = reader
            .fill_buf()
            .map_err(|e| format!("QMP受信失敗: {e}"))?;
        if buf.is_empty() {
            if out.is_empty() {
                return Err("QMP接続が閉じました".into());
            }
            break;
        }
        match buf.iter().position(|b| *b == b'\n') {
            Some(pos) => {
                out.extend_from_slice(&buf[..=pos]);
                reader.consume(pos + 1);
                break;
            }
            None => {
                let n = buf.len();
                out.extend_from_slice(buf);
                reader.consume(n);
            }
        }
        if out.len() > MAX_QMP_LINE {
            return Err("QMP応答が大きすぎます".into());
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn qmp_command_deadline(
    reader: &mut BufReader<UnixStream>,
    writer: &mut UnixStream,
    command: &str,
    deadline: std::time::Instant,
) -> Result<Json, String> {
    writer
        .write_all(command.as_bytes())
        .and_then(|_| writer.write_all(b"\n"))
        .map_err(|e| format!("QMP送信失敗: {e}"))?;
    loop {
        let line = read_qmp_line(reader, deadline)?;
        let v = json::parse(line.trim())?;
        if let Some(err) = v.get("error") {
            let desc = err
                .get("desc")
                .and_then(|d| d.as_str())
                .unwrap_or("unknown QMP error");
            return Err(format!("QMPエラー: {desc}"));
        }
        if let Some(ret) = v.get("return") {
            return Ok(ret.clone());
        }
        // Otherwise an async event; keep reading.
    }
}

/// Live-migration incoming port per VM (v0.13.0): set by the
/// migrate prepare endpoint, consumed by the next start.
static INCOMING: std::sync::Mutex<Option<std::collections::HashMap<u32, u16>>> =
    std::sync::Mutex::new(None);

pub fn set_incoming(id: u32, port: u16) {
    let mut g = INCOMING.lock().unwrap();
    g.get_or_insert_with(Default::default).insert(id, port);
}

pub fn clear_incoming(id: u32) {
    if let Some(m) = INCOMING.lock().unwrap().as_mut() {
        m.remove(&id);
    }
}

fn take_incoming(id: u32) -> Option<u16> {
    let mut g = INCOMING.lock().unwrap();
    g.as_mut().and_then(|m| m.remove(&id))
}

fn qmp_path(id: u32) -> PathBuf {
    PathBuf::from(format!("/run/yadoos-vm{id}.qmp"))
}

pub fn qmp(id: u32, command: &str) -> Result<Json, String> {
    qmp_timeout(id, command, Duration::from_secs(120))
}

/// QMP with a short deadline: power operations must not block
/// for two minutes on a wedged guest monitor.
pub fn qmp_timeout(id: u32, command: &str, timeout: Duration) -> Result<Json, String> {
    if !is_running(id) {
        return Err(format!("VM {id}は稼働していません"));
    }
    let (mut reader, mut writer) = qmp_connect_timeout(&qmp_path(id), timeout)?;
    qmp_command_deadline(
        &mut reader,
        &mut writer,
        command,
        std::time::Instant::now() + timeout,
    )
}

pub fn hmp(id: u32, command_line: &str) -> Result<String, String> {
    let cmd = format!(
        "{{\"execute\":\"human-monitor-command\",\"arguments\":{{\"command-line\":{}}}}}",
        json::quoted(command_line)
    );
    let ret = qmp(id, &cmd)?;
    Ok(ret.as_str().unwrap_or("").to_string())
}

// -------------------------------------------------------- start/stop ----

/// Pin vCPU threads (via QMP query-cpus-fast thread ids) to
/// `pin_cores` round-robin, emulator/main thread to the remaining
/// cores, and apply nice/SCHED_FIFO to vCPU threads.
fn apply_thread_tuning(
    id: u32,
    pid: u32,
    pin_cores: &[usize],
    sched: &str,
) -> Result<Vec<u32>, String> {
    let ret = qmp(id, "{\"execute\":\"query-cpus-fast\"}")?;
    let mut tids: Vec<u32> = Vec::new();
    if let Json::Arr(cpus) = &ret {
        for cpu in cpus {
            if let Some(Json::Num(tid)) = cpu.get("thread-id") {
                tids.push(*tid as u32);
            }
        }
    }
    if tids.is_empty() {
        return Err("vCPUスレッドIDを取得できません".into());
    }
    for (i, tid) in tids.iter().enumerate() {
        if !pin_cores.is_empty() {
            crate::sys::set_affinity(*tid, &[pin_cores[i % pin_cores.len()]])?;
        }
        match sched {
            "nice" => crate::sys::set_pid_nice(*tid, -5),
            "fifo" => crate::sys::set_sched_fifo(*tid, 10)?,
            _ => {}
        }
    }
    if !pin_cores.is_empty() {
        let host_cores = host_cpu_count();
        let rest: Vec<usize> = (0..host_cores).filter(|c| !pin_cores.contains(c)).collect();
        if !rest.is_empty() {
            // Emulator/IO threads stay off the pinned cores.
            let _ = crate::sys::set_affinity(pid, &rest);
        }
    }
    Ok(tids)
}

pub fn start_vm(id: u32) -> Result<String, String> {
    // Claim first, reset watchdog accounting only after the start
    // actually succeeded (audit A-M1/M2: a refused start used to
    // clear intentional_stop/next_retry anyway).
    let _guard = claim_vm(id, "starting")?;
    let result = start_vm_inner(id);
    if result.is_ok() {
        watchdog_reset(id);
    }
    result
}

/// Watchdog-initiated start: does not reset retry accounting.
pub fn start_vm_watchdog(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "starting")?;
    start_vm_inner(id)
}


/// FM TOWNS start (v0.11.0): bundled MAME fmtowns, headless,
/// screen/input bridged to the usual internal VNC port by
/// crate::towns. ROM is bring-your-own; missing ROM refuses
/// with guidance instead of a black screen.
fn start_towns_vm(
    id: u32,
    def: &VmDef,
    data_dir: &Path,
    vnc_bind: &str,
) -> Result<String, String> {
    if def.towns_rom.is_empty() {
        return Err(
            "FM TOWNSのシステムROMが未設定です。ROMは著作権物のためYadoOSに同梱していません。Web GUIの「イメージ」からROMセットzip（fmtowns.zip等、または互換ROMのROMS.zip）をアップロードし、VM設定の「FM TOWNS ROM」で選んでください（必要なROM: fmt_sys.rom / fmt_dos.rom / fmt_fnt.rom / fmt_dic.rom）"
                .into(),
        );
    }
    let rom_zip = media_path(data_dir, &def.towns_rom).ok_or_else(|| {
        format!(
            "FM TOWNS ROM {} がありません（Web GUIの「イメージ」からアップロードしてください）",
            def.towns_rom
        )
    })?;
    let dir = vm_dir(data_dir, id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    let rompath = dir.join("roms");
    crate::towns::extract_rom_zip(&rom_zip, &rompath)?;
    check_cdroms_exist(data_dir, def)?;
    for i in 0..def.disks.len() {
        let path = disk_file_path(data_dir, def, i);
        if !path.exists() {
            return Err(format!(
                "VM {id}のHDD{}がありません: {}（ストレージからアップロード/接続し直してください）",
                i + 1,
                path.display()
            ));
        }
        let lower = path.to_string_lossy().to_lowercase();
        if !(lower.ends_with(".hd") || lower.ends_with(".hdi") || lower.ends_with(".chd")
            || lower.ends_with(".hdv") || lower.ends_with(".2mg"))
        {
            return Err(format!(
                "FM TOWNSのHDD{}は .hd/.hdi/.chd 形式にしてください（現在: {}。qcow2はMAMEで開けません）",
                i + 1,
                path.display()
            ));
        }
    }
    for floppy in &def.floppies {
        if !floppy.image.is_empty()
            && !data_dir.join("floppy").join(&floppy.image).exists()
        {
            return Err(format!(
                "フロッピーイメージ {} がありません（ストレージからアップロード/作成してください）",
                floppy.image
            ));
        }
    }
    let audio_on = def.sound != "none" && def.audio_backend != "none";
    if audio_on && alsa_card_numbers().is_empty() {
        return Err(
            "ホストにサウンドカードがありません（音声出力先を「なし」にするか、オンボード/USBオーディオを接続してください）"
                .into(),
        );
    }
    // Bridge dir (tmpfs): frame/input/lua.
    let bridge = crate::towns::bridge_dir(id);
    let _ = std::fs::remove_dir_all(&bridge);
    std::fs::create_dir_all(&bridge).map_err(|e| format!("ブリッジフォルダ作成失敗: {e}"))?;
    std::fs::write(bridge.join("input.txt"), "")
        .map_err(|e| format!("ブリッジ入力作成失敗: {e}"))?;
    std::fs::write(bridge.join("bridge.lua"), crate::towns::bridge_lua(&bridge))
        .map_err(|e| format!("ブリッジLua作成失敗: {e}"))?;
    let cfg_dir = dir.join("mame-cfg");
    let nvram_dir = dir.join("mame-nvram");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(&nvram_dir);

    let mut args: Vec<String> = vec![
        "fmtowns".into(),
        "-rompath".into(), rompath.to_string_lossy().into_owned(),
        "-cfg_directory".into(), cfg_dir.to_string_lossy().into_owned(),
        "-nvram_directory".into(), nvram_dir.to_string_lossy().into_owned(),
        "-skip_gameinfo".into(),
        "-video".into(), "none".into(),
        "-noswitchres".into(),
        "-sound".into(), if audio_on { "sdl".into() } else { "none".into() },
        "-ramsize".into(), format!("{}M", def.ram_mib.clamp(1, 6)),
        "-autoboot_script".into(), bridge.join("bridge.lua").to_string_lossy().into_owned(),
    ];
    if let Some(cd) = def.cdroms.first() {
        if !cd.is_empty() {
            let path = media_path(data_dir, cd)
                .unwrap_or_else(|| data_dir.join("iso").join(cd));
            args.push("-cdrom".into());
            args.push(path.to_string_lossy().into_owned());
        }
    }
    for (i, floppy) in def.floppies.iter().take(2).enumerate() {
        if !floppy.image.is_empty() {
            args.push(format!("-flop{}", i + 1));
            args.push(
                data_dir.join("floppy").join(&floppy.image)
                    .to_string_lossy().into_owned(),
            );
        }
    }
    if !def.disks.is_empty() {
        args.push("-scsislot".into());
        args.push("fmt121".into());
        for i in 0..def.disks.len().min(5) {
            args.push(format!("-hard{}", i + 1));
            args.push(disk_file_path(data_dir, def, i).to_string_lossy().into_owned());
        }
    }
    let log_path = dir.join("qemu.log");
    let log_file = std::fs::File::create(&log_path)
        .map_err(|e| format!("MAMEログ作成失敗: {e}"))?;
    let log_file2 = log_file.try_clone()
        .map_err(|e| format!("MAMEログ作成失敗: {e}"))?;
    crate::state::log_line(format!(
        "[vm] VM {} {} starting FM TOWNS (MAME fmtowns, {} MiB)",
        def.id, def.name, def.ram_mib
    ));
    let child = Command::new("/usr/bin/mame")
        .args(&args)
        .env("SDL_VIDEODRIVER", "dummy")
        .env("SDL_AUDIODRIVER", if audio_on { "alsa" } else { "dummy" })
        .env("HOME", &dir)
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
        .map_err(|e| format!("MAME起動失敗: {e}（/usr/bin/mame がありません）"))?;
    let pid = child.id();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut mgr = manager().lock().unwrap();
        mgr.running.insert(id, Running {
            child,
            qmp_path: PathBuf::new(),
            started: crate::state::unix_now(),
            accel: "mame".into(),
            pinned_cores: Vec::new(),
            vcpu_tids: Vec::new(),
            vnc_bind: vnc_bind.to_string(),
            towns_stop: Some(stop.clone()),
            extra_children: Vec::new(),
            swtpm: None,
        });
        let mut media = def.cdroms.clone();
        media.resize(1, String::new());
        mgr.cd_media.insert(id, media);
        let wd = mgr.watchdog.entry(id).or_default();
        wd.running_since = crate::state::unix_now();
        wd.health_fails = 0;
    }
    if def.vnc_enabled {
        crate::towns::spawn_rfb_server(
            id,
            def.vnc_internal_port(),
            crate::web::pin(),
            stop,
        );
    }
    std::thread::sleep(Duration::from_millis(500));
    if !is_running(id) {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        let tail: String = log.trim().chars().rev().take(500)
            .collect::<String>().chars().rev().collect();
        return Err(format!("MAMEが起動直後に終了しました: {tail}"));
    }
    Ok(format!(
        "VM {} {} を起動しました（FM TOWNS / MAME fmtowns, pid={}{}）",
        def.id, def.name, pid,
        if def.vnc_enabled && def.vnc_external {
            format!("、外部VNC有効（{}:{}）", vnc_bind, def.vnc_port())
        } else if def.vnc_enabled {
            format!("、コンソールはWeb GUI/本体内蔵（VNCはlocalhost:{}のみ）", def.vnc_port())
        } else {
            "、VNC無効".to_string()
        }
    ))
}

fn is_towns_running(id: u32) -> bool {
    get_vm(id).map(|d| is_fmtowns(&d.arch)).unwrap_or(false) && is_running(id)
}

/// MAME-bridge machine (fmtowns/x68000/msx) currently running.
fn is_mame_bridge_running(id: u32) -> bool {
    get_vm(id).map(|d| is_mame_bridge(&d.arch)).unwrap_or(false) && is_running(id)
}

/// PC-98 (DOSBox-X) currently running.
fn is_pc98_running(id: u32) -> bool {
    get_vm(id).map(|d| d.arch == "pc98").unwrap_or(false) && is_running(id)
}

/// Floppy image path: floppy/ library first, then the media
/// library (retro floppies uploaded as media work too).
fn floppy_path(data_dir: &Path, name: &str) -> Option<PathBuf> {
    let path = data_dir.join("floppy").join(name);
    if path.exists() {
        Some(path)
    } else {
        media_path(data_dir, name)
    }
}

fn retro_media_file(data_dir: &Path, name: &str, label: &str) -> Result<PathBuf, String> {
    media_path(data_dir, name).ok_or_else(|| {
        format!("{label} {name} がありません（ストレージからアップロードしてください）")
    })
}

fn retro_audio_check(def: &VmDef) -> Result<bool, String> {
    let audio_on = def.sound != "none" && def.audio_backend != "none";
    if audio_on && alsa_card_numbers().is_empty() {
        return Err(
            "ホストにサウンドカードがありません（音声出力先を「なし」にするか、オンボード/USBオーディオを接続してください）"
                .into(),
        );
    }
    Ok(audio_on)
}

/// Register a retro VM process (MAME or DOSBox-X) in the
/// manager, mirroring start_towns_vm's bookkeeping.
#[allow(clippy::too_many_arguments)]
fn register_retro_running(
    id: u32,
    def: &VmDef,
    child: Child,
    accel: &str,
    vnc_bind: &str,
    stop: Option<Arc<AtomicBool>>,
    extra_children: Vec<Child>,
    cd_units_n: usize,
) {
    let mut mgr = manager().lock().unwrap();
    mgr.running.insert(
        id,
        Running {
            child,
            qmp_path: PathBuf::new(),
            started: crate::state::unix_now(),
            accel: accel.into(),
            pinned_cores: Vec::new(),
            vcpu_tids: Vec::new(),
            vnc_bind: vnc_bind.to_string(),
            towns_stop: stop,
            extra_children,
            swtpm: None,
        },
    );
    let mut media = def.cdroms.clone();
    media.resize(cd_units_n, String::new());
    mgr.cd_media.insert(id, media);
    let wd = mgr.watchdog.entry(id).or_default();
    wd.running_since = crate::state::unix_now();
    wd.health_fails = 0;
}

fn retro_wait_alive(id: u32, log_path: &Path, engine: &str) -> Result<(), String> {
    std::thread::sleep(Duration::from_millis(500));
    if !is_running(id) {
        let log = std::fs::read_to_string(log_path).unwrap_or_default();
        let tail: String = log
            .trim()
            .chars()
            .rev()
            .take(500)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        return Err(format!("{engine}が起動直後に終了しました: {tail}"));
    }
    Ok(())
}

fn retro_started_message(
    def: &VmDef,
    engine: &str,
    pid: u32,
    vnc_bind: &str,
    notes: &[String],
) -> String {
    format!(
        "VM {} {} を起動しました（{} / {}, pid={}{}）{}",
        def.id,
        def.name,
        arch_label(&def.arch),
        engine,
        pid,
        if def.vnc_enabled && def.vnc_external {
            format!("、外部VNC有効（{}:{}）", vnc_bind, def.vnc_port())
        } else if def.vnc_enabled {
            format!(
                "、コンソールはWeb GUI/本体内蔵（VNCはlocalhost:{}のみ）",
                def.vnc_port()
            )
        } else {
            "、VNC無効".to_string()
        },
        if notes.is_empty() {
            String::new()
        } else {
            format!(" 【注意: {}】", notes.join(" / "))
        }
    )
}

/// X68000 / MSX2 start (v0.12.0): bundled MAME + retro bridge.
/// X68000 ROM is bring-your-own (missing = guidance error);
/// MSX2 falls back to the bundled C-BIOS.
fn start_retro_mame_vm(
    id: u32,
    def: &VmDef,
    data_dir: &Path,
    vnc_bind: &str,
) -> Result<String, String> {
    let spec = crate::retro::spec_for_arch(&def.arch)
        .ok_or_else(|| format!("レトロ機種ではありません: {}", def.arch))?;
    let dir = vm_dir(data_dir, id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    let rompath = dir.join("roms");
    let mut notes: Vec<String> = Vec::new();
    let (driver, bios): (String, String) = if def.arch == "x68000" {
        if def.towns_rom.is_empty() {
            return Err(format!(
                "X68000のシステムROMが未設定です。{}",
                spec.rom_hint
            ));
        }
        let rom_zip = retro_media_file(data_dir, &def.towns_rom, "X68000 ROM")?;
        crate::retro::extract_rom_zip(spec, &rom_zip, &rompath)?;
        let bytes = std::fs::read(&rom_zip)
            .map_err(|e| format!("ROM zip読み取り失敗: {e}"))?;
        let entries = crate::retro::rom_zip_entries(spec, &bytes)?;
        let present: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        let (driver, bios, _rom_dir) = crate::retro::x68_driver_for(&present)
            .map_err(|e| format!("{e}。{}", spec.rom_hint))?;
        (driver.into(), bios.into())
    } else {
        // MSX2: user ROM zip optional (C-BIOS bundled).
        let user_zip = if def.towns_rom.is_empty() {
            None
        } else {
            Some(retro_media_file(data_dir, &def.towns_rom, "MSX ROM")?)
        };
        let cbios = crate::retro::prepare_msx_roms(&rompath, user_zip.as_deref())?;
        if cbios {
            notes.push(
                "同梱C-BIOSで起動（カートリッジ専用。MSX-BASIC/フロッピーソフトには実機BIOS ROMセットの持ち込みが必要）"
                    .into(),
            );
        }
        (spec.driver.into(), spec.bios.into())
    };
    check_cdroms_exist(data_dir, def)?;
    let mut media: Vec<(String, PathBuf)> = Vec::new();
    if def.arch == "x68000" {
        for (i, floppy) in def.floppies.iter().take(4).enumerate() {
            if !floppy.image.is_empty() {
                let path = floppy_path(data_dir, &floppy.image).ok_or_else(|| {
                    format!(
                        "フロッピーイメージ {} がありません（ストレージからアップロード/作成してください）",
                        floppy.image
                    )
                })?;
                media.push((format!("flop{}", i + 1), path));
            }
        }
        if let Some(cd) = def.cdroms.first() {
            if !cd.is_empty() {
                media.push(("cdrm".into(), retro_media_file(data_dir, cd, "CD")?));
            }
        }
        // Own/attached HDD: .hdf is SASI (base machine), the
        // rest SCSI (XVI). The base machine has no SCSI, so an
        // own raw disk is simply not attached there.
        if let Some(disk) = def.disks.first() {
            let path = disk_file_path(data_dir, def, 0);
            let lower = path.to_string_lossy().to_lowercase();
            if disk.is_attached() {
                if !path.exists() {
                    return Err(format!(
                        "VM {id}のHDDイメージ {} がありません",
                        disk.source
                    ));
                }
                if lower.ends_with(".hdf") {
                    media.push(("sasi".into(), path));
                } else {
                    media.push(("hard".into(), path));
                }
            } else if driver == "x68kxvi" {
                if !path.exists() {
                    return Err(format!("VM {id}のHDDがありません: {}", path.display()));
                }
                media.push(("hard".into(), path));
            } else {
                notes.push(
                    "初代機（IPL V1.0）にはSCSIが無いためVM専用HDDは接続していません（SASI HDD .hdfを接続するかXVI用ROMセットを使ってください）"
                        .into(),
                );
            }
        }
    } else {
        // MSX2: cartridge/cassette + one floppy.
        if !def.retro_cart.is_empty() {
            let path = retro_media_file(data_dir, &def.retro_cart, "カートリッジ")?;
            let lower = def.retro_cart.to_lowercase();
            let slot = if [".cas", ".wav", ".flac", ".tap", ".tsx"]
                .iter()
                .any(|e| lower.ends_with(e))
            {
                "cass"
            } else {
                "cart1"
            };
            media.push((slot.into(), path));
        }
        if let Some(floppy) = def.floppies.first() {
            if !floppy.image.is_empty() {
                let path = floppy_path(data_dir, &floppy.image).ok_or_else(|| {
                    format!(
                        "フロッピーイメージ {} がありません（ストレージからアップロード/作成してください）",
                        floppy.image
                    )
                })?;
                media.push(("flop".into(), path));
            }
        }
    }
    let audio_on = retro_audio_check(def)?;
    let bridge = crate::towns::bridge_dir(id);
    let _ = std::fs::remove_dir_all(&bridge);
    std::fs::create_dir_all(&bridge)
        .map_err(|e| format!("ブリッジフォルダ作成失敗: {e}"))?;
    std::fs::write(bridge.join("input.txt"), "")
        .map_err(|e| format!("ブリッジ入力作成失敗: {e}"))?;
    std::fs::write(bridge.join("bridge.lua"), crate::retro::bridge_lua(&bridge))
        .map_err(|e| format!("ブリッジLua作成失敗: {e}"))?;
    let cfg_dir = dir.join("mame-cfg");
    let nvram_dir = dir.join("mame-nvram");
    let _ = std::fs::create_dir_all(&cfg_dir);
    let _ = std::fs::create_dir_all(&nvram_dir);
    let opts = crate::retro::LaunchOpts {
        rompath: rompath.clone(),
        cfg_dir,
        nvram_dir,
        bridge_dir: bridge.clone(),
        audio_on,
        ram_mib: def.ram_mib,
        media,
        msx_mouse: false,
    };
    let args = crate::retro::mame_args(spec, &driver, &bios, &opts)?;
    let log_path = dir.join("qemu.log");
    let log_file =
        std::fs::File::create(&log_path).map_err(|e| format!("MAMEログ作成失敗: {e}"))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("MAMEログ作成失敗: {e}"))?;
    crate::state::log_line(format!(
        "[vm] VM {} {} starting {} (MAME {}, {} MiB)",
        def.id, def.name, spec.label, driver, def.ram_mib
    ));
    let mut cmd = Command::new("/usr/bin/mame");
    cmd.args(&args);
    for (k, v) in crate::retro::mame_env(audio_on, &dir) {
        cmd.env(k, v);
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
        .map_err(|e| format!("MAME起動失敗: {e}（/usr/bin/mame がありません）"))?;
    let pid = child.id();
    let stop = Arc::new(AtomicBool::new(false));
    register_retro_running(
        id,
        def,
        child,
        "mame",
        vnc_bind,
        Some(stop.clone()),
        Vec::new(),
        1,
    );
    if def.vnc_enabled {
        crate::towns::spawn_rfb_server_arch(
            id,
            &def.arch,
            def.vnc_internal_port(),
            crate::web::pin(),
            stop,
        );
    }
    retro_wait_alive(id, &log_path, "MAME")?;
    Ok(retro_started_message(
        def,
        &format!("MAME {driver}"),
        pid,
        vnc_bind,
        &notes,
    ))
}

/// vncpasswd-format file for x11vnc -rfbauth: the password
/// DES-encrypted with the fixed vncpasswd key. Like the RFB
/// auth response, the key bytes are bit-reversed first
/// (verified against `x11vnc -storepasswd`; without the
/// reversal x11vnc rejects every login).
fn write_vncpasswd(path: &Path, password: &str) -> Result<(), String> {
    let mut plain = [0u8; 8];
    for (i, b) in password.bytes().take(8).enumerate() {
        plain[i] = b;
    }
    let mut key = [23u8, 82, 107, 6, 35, 78, 88, 7];
    for b in &mut key {
        *b = b.reverse_bits();
    }
    let encrypted = crate::rfb::des_encrypt_block(key, plain);
    std::fs::write(path, encrypted).map_err(|e| format!("VNCパスワードファイル作成失敗: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Pick a free X display number for a PC-98 VM's Xvfb.
fn free_x_display(id: u32) -> Option<u32> {
    for n in 0..800u32 {
        let display = 100 + (id + n) % 800;
        let lock = PathBuf::from(format!("/tmp/.X{display}-lock"));
        let sock = PathBuf::from(format!("/tmp/.X11-unix/X{display}"));
        if !lock.exists() && !sock.exists() {
            return Some(display);
        }
    }
    None
}

/// PC-98 start (v0.12.0): DOSBox-X on a private Xvfb display,
/// x11vnc serving the usual internal VNC port. ROM optional
/// (DOSBox-X built-in BIOS); a user ROM zip only upgrades
/// font/sound accuracy.
fn start_pc98_vm(
    id: u32,
    def: &VmDef,
    data_dir: &Path,
    vnc_bind: &str,
) -> Result<String, String> {
    let spec = &crate::retro::PC98;
    let dir = vm_dir(data_dir, id);
    std::fs::create_dir_all(&dir).map_err(|e| format!("VMフォルダ作成失敗: {e}"))?;
    let work = dir.join("dosbox");
    std::fs::create_dir_all(&work).map_err(|e| format!("DOSBox-Xフォルダ作成失敗: {e}"))?;
    let mut notes: Vec<String> = Vec::new();
    if def.towns_rom.is_empty() {
        notes.push("DOSBox-X内蔵BIOSで起動（ROMなし。FONT.ROM/SOUND.ROMは任意）".into());
    } else {
        let rom_zip = retro_media_file(data_dir, &def.towns_rom, "PC-98 ROM")?;
        let rompath = dir.join("roms");
        let extracted = crate::retro::extract_rom_zip(spec, &rom_zip, &rompath)?;
        // DOSBox-X looks for the ROM files next to its config /
        // working directory; provide both cases (Linux is
        // case-sensitive, the files are FONT.ROM on real media).
        for entry in std::fs::read_dir(&extracted).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let _ = std::fs::copy(entry.path(), work.join(&name));
            let _ = std::fs::copy(entry.path(), work.join(name.to_uppercase()));
        }
    }
    // Bundled free font next to the config (build.py).
    for candidate in [
        "/usr/share/yadoos/dosbox-x/FREECG98.BMP",
        "/usr/share/dosbox-x/FREECG98.BMP",
    ] {
        let src = Path::new(candidate);
        if src.exists() {
            let _ = std::fs::copy(src, work.join("FREECG98.BMP"));
            break;
        }
    }
    check_cdroms_exist(data_dir, def)?;
    let boot_first = def
        .boot_order
        .split(',')
        .next()
        .unwrap_or("disk")
        .trim()
        .to_string();
    let mut media: Vec<(String, PathBuf)> = Vec::new();
    for (i, floppy) in def.floppies.iter().take(2).enumerate() {
        if !floppy.image.is_empty() {
            let path = floppy_path(data_dir, &floppy.image).ok_or_else(|| {
                format!(
                    "フロッピーイメージ {} がありません（ストレージからアップロード/作成してください）",
                    floppy.image
                )
            })?;
            media.push((format!("floppy{}", i + 1), path));
        }
    }
    if boot_first == "floppy" {
        // DOSBox-X boots drive A:; with an HDD mounted that is
        // the HDD, so a floppy-first boot leaves the HDD off.
        notes.push("フロッピー優先起動のためHDDは接続していません（HDDを使う場合は起動順をdisk優先に）".into());
    } else if let Some(_disk) = def.disks.first() {
        let path = disk_file_path(data_dir, def, 0);
        if !path.exists() {
            return Err(format!("VM {id}のHDDがありません: {}", path.display()));
        }
        media.push(("harddisk".into(), path));
    }
    if let Some(cd) = def.cdroms.first() {
        if !cd.is_empty() {
            media.push(("cdrom".into(), retro_media_file(data_dir, cd, "CD")?));
        }
    }
    let audio_on = retro_audio_check(def)?;
    let opts = crate::retro::LaunchOpts {
        rompath: dir.join("roms"),
        cfg_dir: work.clone(),
        nvram_dir: work.clone(),
        bridge_dir: work.clone(),
        audio_on,
        ram_mib: def.ram_mib,
        media,
        msx_mouse: false,
    };
    let boot = matches!(boot_first.as_str(), "disk" | "floppy");
    let config = crate::retro::dosbox_x_config(&opts, boot)?;
    let config_path = work.join("dosbox-x.conf");
    std::fs::write(&config_path, config)
        .map_err(|e| format!("DOSBox-X設定作成失敗: {e}"))?;
    let display_num = free_x_display(id)
        .ok_or("空きXディスプレイがありません（PC-98 VMが多すぎます）")?;
    let display = format!(":{display_num}");
    let log_path = dir.join("qemu.log");
    let log_file =
        std::fs::File::create(&log_path).map_err(|e| format!("DOSBox-Xログ作成失敗: {e}"))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("DOSBox-Xログ作成失敗: {e}"))?;
    let log_file3 = log_file
        .try_clone()
        .map_err(|e| format!("DOSBox-Xログ作成失敗: {e}"))?;
    // Xvfb first; DOSBox-X needs the display socket.
    let mut xvfb = Command::new("/usr/bin/Xvfb")
        .args(crate::retro::xvfb_args(&display))
        .env("HOME", &work)
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log_file3)
        .spawn()
        .map_err(|e| format!("Xvfb起動失敗: {e}（/usr/bin/Xvfb がありません）"))?;
    let sock = PathBuf::from(format!("/tmp/.X11-unix/X{display_num}"));
    let mut display_ready = false;
    for _ in 0..50 {
        if sock.exists() {
            display_ready = true;
            break;
        }
        if matches!(xvfb.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !display_ready {
        let _ = xvfb.kill();
        let _ = xvfb.wait();
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        return Err(format!(
            "Xvfbが起動しませんでした: {}",
            log.trim().chars().take(400).collect::<String>()
        ));
    }
    let mut extra_children: Vec<Child> = vec![xvfb];
    if def.vnc_enabled {
        let passwd = work.join("vncpasswd");
        if let Err(e) = write_vncpasswd(&passwd, &crate::web::pin()) {
            for child in &mut extra_children {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err(e);
        }
        match Command::new("/usr/bin/x11vnc")
            .args(crate::retro::x11vnc_args(
                &display,
                def.vnc_internal_port(),
                &passwd,
            ))
            .env("HOME", &work)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(
                log_file
                    .try_clone()
                    .map_err(|e| format!("x11vncログ作成失敗: {e}"))?,
            )
            .spawn()
        {
            Ok(child) => extra_children.push(child),
            Err(e) => {
                for child in &mut extra_children {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return Err(format!(
                    "x11vnc起動失敗: {e}（/usr/bin/x11vnc がありません）"
                ));
            }
        }
    }
    crate::state::log_line(format!(
        "[vm] VM {} {} starting PC-98 (DOSBox-X, {} MiB, display {})",
        def.id, def.name, def.ram_mib, display
    ));
    let mut cmd = Command::new("/usr/bin/dosbox-x");
    cmd.args(crate::retro::dosbox_x_args(&config_path))
        .current_dir(&work);
    for (k, v) in crate::retro::dosbox_x_env(&display, audio_on, &work) {
        cmd.env(k, v);
    }
    let child = match cmd
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            for child in &mut extra_children {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err(format!(
                "DOSBox-X起動失敗: {e}（/usr/bin/dosbox-x がありません）"
            ));
        }
    };
    let pid = child.id();
    register_retro_running(
        id,
        def,
        child,
        "dosbox-x",
        vnc_bind,
        None,
        extra_children,
        1,
    );
    retro_wait_alive(id, &log_path, "DOSBox-X")?;
    Ok(retro_started_message(
        def,
        "DOSBox-X pc98",
        pid,
        vnc_bind,
        &notes,
    ))
}

fn start_vm_inner(id: u32) -> Result<String, String> {
    let mut degradations: Vec<String> = Vec::new();
    let data_dir = data_dir();
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    if is_running(id) {
        return Err(format!("VM {id}は既に稼働しています"));
    }
    validate_vm(&def, &config_snapshot(), Some(id))?;
    if !def.migrated_to.is_empty() {
        return Err(format!(
            "VM {id}は{}へライブマイグレーション済みです。二重起動を防ぐため、移行先で停止を確認してからVM設定で移行済みマークを解除してください",
            def.migrated_to
        ));
    }
    apply_pool_placement(&data_dir, &def)?;
    // Resolve the VNC bind address up front: external+host needs
    // a current host IP, and failing here beats QEMU dying (or
    // silently binding wider than the user opted into).
    let vnc_bind = if def.vnc_enabled {
        let host_ip = crate::state::shared().ip.lock().unwrap().clone();
        def.vnc_bind_addr(host_ip.as_deref())?
    } else {
        String::new()
    };
    // Per-VM firewall (v0.12.0): re-apply at every start so a
    // rule edited while stopped, or a table lost to a network
    // reconfiguration, is in force before the guest runs.
    // Failure never blocks the start (default-accept design).
    if let Err(e) = apply_vm_firewall_all() {
        crate::state::log_line(format!("[vmfw] VM {id} 起動時の適用失敗: {e}"));
        degradations.push(format!("VMファイアウォール適用失敗: {e}"));
    }
    if is_fmtowns(&def.arch) {
        return start_towns_vm(id, &def, &data_dir, &vnc_bind);
    }
    if def.arch == "pc98" {
        return start_pc98_vm(id, &def, &data_dir, &vnc_bind);
    }
    if is_mame_bridge(&def.arch) {
        return start_retro_mame_vm(id, &def, &data_dir, &vnc_bind);
    }
    // Low-latency guard: refuse to start into RAM overcommit, and
    // resolve pinning up front so failure is clear, not silent.
    let pin_cores = if def.low_latency || !def.cpu_pin.trim().is_empty() {
        // Auto allocation excludes cores actually allocated to
        // running VMs (their recorded pin sets), not merely
        // configured on stopped VMs.
        let running: Vec<VmStatus> = statuses()
            .into_iter()
            .filter(|st| st.running && st.def.id != id)
            .collect();
        let mut used: Vec<usize> = Vec::new();
        for st in &running {
            used.extend(st.pinned_cores.iter().copied());
            if let Ok(Some(cores)) = parse_cpu_pin(&st.def.cpu_pin) {
                used.extend(cores);
            }
        }
        resolve_pin_cores_excluding(&def, &used, host_cpu_count())?
    } else {
        Vec::new()
    };
    if def.low_latency {
        let host = host_info();
        let running_ram: u64 = statuses()
            .iter()
            .filter(|st| st.running && st.def.id != id)
            .map(|st| st.def.ram_mib as u64)
            .sum();
        if running_ram + def.ram_mib as u64 > host.mem_total_mib {
            return Err(format!(
                "低遅延VMのためメモリオーバーコミットでは起動しません（稼働中{} + このVM{} > ホスト{} MiB）。他VMを停止するかRAMを減らしてください",
                running_ram, def.ram_mib, host.mem_total_mib
            ));
        }
    }
    for i in 0..def.disks.len() {
        let path = disk_file_path(&data_dir, &def, i);
        if !path.exists() {
            return Err(format!(
                "VM {id}のディスク{}がありません: {}（ストレージからアップロード/接続し直してください）",
                i + 1,
                path.display()
            ));
        }
    }
    check_cdroms_exist(&data_dir, &def)?;
    for (label, name) in [("カーネル", &def.kernel), ("initrd", &def.initrd)] {
        if !name.is_empty() && media_path(&data_dir, name).is_none() {
            return Err(format!(
                "{label}ファイル {name} がありません（ストレージからアップロードしてください）"
            ));
        }
    }
    for floppy in &def.floppies {
        if !floppy.image.is_empty() {
            let path = data_dir.join("floppy").join(&floppy.image);
            if !path.exists() {
                return Err(format!(
"フロッピーイメージ {} がありません（ストレージからアップロード/作成してください）",
floppy.image
));
            }
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if !valid_floppy_size(size) {
                return Err(format!(
"フロッピーイメージ {} のサイズが標準ジオメトリではありません（{}バイト。720K/1.2M/1.44M/2.88Mのみ）",
floppy.image, size
));
            }
        }
    }
    for serial in &def.serials {
        if serial.backend == "device" && !Path::new(&serial.target).exists() {
            return Err(format!(
                "シリアルデバイス {} がありません（接続を確認してください）",
                serial.target
            ));
        }
    }
    // QEMU's ALSA backend does not abort when the output device is
    // missing - the VM would run silently. Refuse up front instead,
    // so "host output" never silently means no sound.
    if def.sound != "none" && def.audio_backend != "none" {
        let cards = alsa_card_numbers();
        if cards.is_empty() {
            return Err(
                "ホストにサウンドカードがありません（音声出力先を「なし」にするか、オンボード/USBオーディオを接続してください）"
                    .into(),
            );
        }
        if def.audio_backend == "device" {
            if let Some(card) = alsa_device_card(&def.audio_device) {
                if !cards.contains(&card) {
                    return Err(format!(
                        "ALSAデバイス {} のカード{}がありません（検出されたカード: {}）",
                        def.audio_device,
                        card,
                        cards
                            .iter()
                            .map(|c| c.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
    }
    // USB passthrough: resolve against the live device list so
    // root hubs and devices already handed to a running VM
    // (however they were specified) are refused up front.
    if !def.usb_passthrough.is_empty() {
        let devices = list_usb_devices();
        let mut mine: Vec<(u32, u32)> = Vec::new();
        for entry in &def.usb_passthrough {
            let (kind, a, b) = parse_usb_passthrough(entry)
                .ok_or_else(|| format!("USBパススルー指定が不正です: {entry}"))?;
            let found = devices.iter().find(|d| {
                if kind == "vendor" {
                    d.vendor == format!("{a:04x}") && d.product == format!("{b:04x}")
                } else {
                    d.bus == a && d.addr == b
                }
            });
            match found {
                Some(d) => {
                    if d.vendor == "1d6b" {
                        return Err(format!(
                            "USBデバイス {entry} はルートハブです（パススルーできません）"
                        ));
                    }
                    mine.push((d.bus, d.addr));
                }
                None if kind == "vendor" => {
                    // vendor:product entries wait for hotplug
                    // (documented behavior: TokiOS autostart before
                    // the FTDI is plugged in). Surface it instead
                    // of silently starting without the device.
                    degradations.push(format!(
                        "USBデバイス {entry} は未接続（接続され次第ゲストへ渡されます）"
                    ));
                }
                None => {
                    return Err(format!(
                        "USBデバイス {entry} がホストに見つかりません（接続を確認してください）"
                    ));
                }
            }
        }
        for st in statuses().iter().filter(|st| st.running && st.def.id != id) {
            for entry in &st.def.usb_passthrough {
                if let Some((kind, a, b)) = parse_usb_passthrough(entry) {
                    let theirs = devices.iter().find(|d| {
                        if kind == "vendor" {
                            d.vendor == format!("{a:04x}") && d.product == format!("{b:04x}")
                        } else {
                            d.bus == a && d.addr == b
                        }
                    });
                    if let Some(d) = theirs {
                        if mine.contains(&(d.bus, d.addr)) {
                            return Err(format!(
                                "USBデバイス {entry} はVM {}が使用中です",
                                st.def.id
                            ));
                        }
                    }
                }
            }
        }
    }
    let arch = arch_info(&def.arch).unwrap();
    // Legacy CPU models and icount exist only under TCG. Force
    // TCG (and say so) instead of refusing or silently running
    // a different CPU under KVM.
    let force_tcg_reason = if is_legacy_cpu_model(&def.cpu_model) {
        Some(format!("レガシーCPUモデル {} はTCG専用のためTCGで起動", def.cpu_model))
    } else if def.icount != "off" {
        Some(format!("icount shift={} はTCG専用のためTCGで起動", def.icount))
    } else {
        None
    };
    let accel = if is_x86_family(&def.arch) && force_tcg_reason.is_none() {
        accel_available()
    } else {
        "tcg"
    };
    if kernel_required(&def.arch) && def.kernel.is_empty() {
        degradations.push(format!(
            "{}はカーネル直接起動が必要です（カーネル未指定のためゲストは起動しません。メディアライブラリのカーネルを指定してください）",
            arch.label
        ));
    }
    if let Some(reason) = &force_tcg_reason {
        if is_x86_family(&def.arch) && accel_available() == "kvm" {
            crate::state::log_line(format!("[vm] VM {id} {reason}"));
            degradations.push(reason.clone());
        }
    }
    // CPU model: auto = host under KVM, qemu64 under TCG. An explicit
    // "host" under TCG can never work, so refuse with guidance
    // instead of letting QEMU die with a cryptic message.
    let cpu_model: &str = if !is_x86_family(&def.arch) {
        arch.cpu
    } else { match def.cpu_model.as_str() {
        "auto" => {
            if accel == "kvm" {
                "host"
            } else if def.arch == "i386" {
                "qemu32"
            } else {
                "qemu64"
            }
        }
        "host" if accel != "kvm" => {
            return Err(
                "CPUモデル host はKVMが使える環境でのみ起動できます（このホストはTCGエミュレーションです）。CPUモデルを auto か qemu64 に変更してください"
                    .into(),
            )
        }
        named => named,
    } };
    let dir = vm_dir(&data_dir, id);
    let qmp_sock = qmp_path(id);
    let _ = std::fs::create_dir_all("/run");
    let _ = std::fs::remove_file(&qmp_sock);

    // bootindex by position in boot_order (first=1, second=2, ...),
    // applied to the boot disk, CD/DVD 0 and NIC 0 (network boot).
    let bootindex = |kind: &str| -> Option<usize> {
        def.boot_order
            .split(',')
            .map(|t| t.trim())
            .position(|t| t == kind)
            .map(|pos| pos + 1)
    };
    let bootindex_arg = |kind: &str| -> String {
        bootindex(kind)
            .map(|n| format!(",bootindex={n}"))
            .unwrap_or_default()
    };

    // CPU virtualization instructions (v0.4.0): nested virt
    // exposure, Hyper-V enlightenments for Windows guests and
    // invariant TSC. All require KVM; refuse honestly under TCG
    // instead of silently dropping the requested feature.
    let virt = crate::hostdev::virt_info();
    let mut cpu_arg = cpu_model.to_string();
    if def.nested_virt {
        if accel != "kvm" {
            return Err(
                "ゲスト内仮想化はKVMが使える環境でのみ有効にできます（このホストはTCGエミュレーションです）"
                    .into(),
            );
        }
        if virt.nested_enabled != Some(true) {
            return Err(
                "ホスト側でネスト仮想化が有効になっていません（kvm_intel/kvm_amd の nested パラメータを確認してください）"
                    .into(),
            );
        }
        if virt.vmx {
            cpu_arg.push_str(",+vmx");
        } else if virt.svm {
            cpu_arg.push_str(",+svm");
        } else {
            return Err("CPUに仮想化命令（VT-x/AMD-V）がありません".into());
        }
    }
    let hv_on = match def.hv_enlighten.as_str() {
        "on" => true,
        "off" => false,
        _ => def.guest_os == "windows" && accel == "kvm",
    };
    if hv_on {
        if accel != "kvm" {
            return Err("Hyper-V拡張（hv_*）はKVMが使える環境でのみ有効にできます".into());
        }
        cpu_arg.push_str(
            ",hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_runtime,hv_time,hv_synic,hv_stimer,hv_tlbflush,hv_ipi,hv_frequencies",
        );
    }
    if accel == "kvm" && cpu_model == "host" {
        // Invariant TSC: stable guest timekeeping (also what a
        // time guest like TokiOS wants from the host).
        cpu_arg.push_str(",+invtsc");
    }
    let sec_cfg = crate::secboot::SecBootCfg {
        secure_boot: def.secure_boot,
        tpm: crate::secboot::TpmKind::parse(&def.tpm)
            .unwrap_or(crate::secboot::TpmKind::None),
    };
    let mut args: Vec<String> = vec![
        "-machine".into(),
        if is_x86_family(&def.arch) {
            format!("{},accel={},hpet={}{}{}", def.machine,
                if force_tcg_reason.is_some() { "tcg" } else { machine_accel() },
                if def.hpet { "on" } else { "off" },
                // PC speaker rides the same audiodev as sb16;
                // audiodev is always emitted explicitly below
                // (QEMU dies on ALSA init when it is implicit).
                if def.sound == "sb16" { ",pcspk-audiodev=snd0" } else { "" },
                crate::secboot::machine_suffix(&sec_cfg))
        } else if def.arch == "riscv64" {
            // edk2-riscv does not boot the kernel with ACPI on
            // (Alpine wiki; real-OS verified with acpi=off).
            format!("{},acpi=off,accel=tcg", arch.machine)
        } else {
            format!("{},accel=tcg", arch.machine)
        },
        "-smp".into(),
        if is_x86_family(&def.arch) {
            format!("cpus={},sockets={},cores={},threads={}",
                def.vcpu, def.sockets, def.cores, def.threads)
        } else {
            def.vcpu.to_string()
        },
        "-m".into(),
        def.ram_mib.to_string(),
        "-name".into(),
        format!("yadoos-{}-{}", def.id, def.name),
    ];
    if !cpu_arg.is_empty() {
        args.push("-cpu".into());
        args.push(cpu_arg);
    }
    args.extend(crate::secboot::global_args(&sec_cfg));
    if is_x86_family(&def.arch) {
        args.push("-rtc".into());
        args.push(if def.low_latency {
            format!("base={},clock=host,driftfix=slew", def.rtc_base)
        } else {
            format!("base={},clock=host", def.rtc_base)
        });
    }
    if def.icount != "off" {
        args.push("-icount".into());
        args.push(format!("shift={},sleep=on", def.icount));
    }
    if !def.kernel.is_empty() {
        let mut kpath = media_path(&data_dir, &def.kernel)
            .unwrap_or_else(|| data_dir.join("images").join(&def.kernel));
        // NetBSD kernels ship as .gz and QEMU's -kernel loader on
        // several arches (m68k verified) refuses the compressed
        // file, so decompress gzip kernels into the VM directory.
        if let Ok(head) = std::fs::read(&kpath) {
            if crate::gunzip::is_gzip(&head) {
                let decoded = crate::gunzip::gunzip(&head).map_err(|e| {
                    format!("カーネル {} のgzip展開に失敗しました: {e}", def.kernel)
                })?;
                let dest = dir.join("kernel.bin");
                std::fs::create_dir_all(&dir).ok();
                std::fs::write(&dest, &decoded).map_err(|e| {
                    format!("展開カーネルの書き込みに失敗しました: {e}")
                })?;
                crate::state::log_line(format!(
                    "[vm] VM {id} kernel {} is gzip; decompressed {} -> {} bytes",
                    def.kernel,
                    head.len(),
                    decoded.len()
                ));
                kpath = dest;
            }
        }
        // AVR: QEMU only executes the flash image given via
        // -bios; -kernel alone never runs (verified with a
        // bare-metal USART hello on mega2560).
        args.push(if def.arch == "avr" { "-bios" } else { "-kernel" }.into());
        args.push(kpath.to_string_lossy().into_owned());
        if !def.initrd.is_empty() {
            let ipath = media_path(&data_dir, &def.initrd)
                .unwrap_or_else(|| data_dir.join("images").join(&def.initrd));
            args.push("-initrd".into());
            args.push(ipath.to_string_lossy().into_owned());
        }
        if !def.kernel_append.trim().is_empty() {
            args.push("-append".into());
            args.push(def.kernel_append.trim().to_string());
        }
    }
    if def.mem_prealloc {
        args.push("-mem-prealloc".into());
        args.push("-overcommit".into());
        args.push("mem-lock=on".into());
    }
    if def.hugepages {
        if hugepages_sufficient(def.ram_mib) && Path::new("/dev/hugepages").exists() {
            args.push("-mem-path".into());
            args.push("/dev/hugepages".into());
        } else {
            let msg = format!(
                "Hugepages希望だが空き不足（空き{}ページ、必要{}ページ）。通常メモリで起動",
                hugepages_free(),
                (def.ram_mib as u64).div_ceil(2)
            );
            crate::state::log_line(format!("[vm] VM {id} {msg}"));
            degradations.push(msg);
        }
    }
    // AIO / vhost fallbacks decided up front and surfaced, never
    // a silent QEMU death: io_uring may be disabled by sysctl,
    // /dev/vhost-net may be absent.
    let mut effective_aio = def.disk_aio.clone();
    if effective_aio == "io_uring"
        && std::fs::read_to_string("/proc/sys/kernel/io_uring_disabled")
            .map(|v| v.trim() != "0")
            .unwrap_or(false)
    {
        degradations.push("io_uringが無効化されているためAIO=threadsで起動".into());
        effective_aio = "threads".into();
    }
    let vhost_ok = Path::new("/dev/vhost-net").exists();
    if def.vhost_net && accel == "kvm" && !vhost_ok {
        degradations.push("vhost-netデバイスがないため通常TAPで起動".into());
    }
    if def.iothread {
        args.push("-object".into());
        args.push("iothread,id=iothread0".into());
    }
    if def.balloon && arch.pci
        && !matches!(def.arch.as_str(), "ppc" | "sparc64" | "hppa" | "sh4") {
        args.push("-device".into());
        args.push(if def.arch == "arm" {
            "virtio-balloon-device,id=balloon0".into()
        } else {
            "virtio-balloon-pci,id=balloon0".into()
        });
    } else if def.balloon
        && matches!(def.arch.as_str(), "ppc" | "sparc64" | "hppa" | "sh4") {
        degradations.push(
            "バルーンはこのアーキでは付けません（ファームウェアが未知PCIデバイスで止まる/ゲストドライバが無いため）".into(),
        );
    }

    // Controllers, added once when needed. AHCI units are assigned
    // to SATA disks first, then CD/DVD drives after them.
    // AHCI exists on these arches, but CD only rides it where
    // the firmware can see it (x86_64/riscv64). aarch64/arm/
    // loongarch64 keep AHCI only for an explicit SATA disk.
    let ahci_arch = matches!(def.arch.as_str(),
        "x86_64" | "i386" | "aarch64" | "arm" | "riscv64" | "riscv32"
        | "loongarch64" | "xtensa" | "or1k");
    let cd_bus = cd_bus_for_arch(&def.arch);
    let needs_ahci = ahci_arch
        && (def.disks.iter().any(|d| d.bus == "sata")
            || (cd_bus == "ahci" && cd_units(&def) > 0));
    if needs_ahci {
        args.push("-device".into());
        args.push("ahci,id=ahci0".into());
    }
    let needs_scsi = def.arch != "hppa"
        && (def.disks.iter().any(|d| d.bus == "scsi")
            || (cd_bus == "scsi" && cd_units(&def) > 0));
    if needs_scsi {
        // sparc (SS-5) has a built-in SCSI bus: no controller.
        let controller = match def.arch.as_str() {
            "s390x" => Some("virtio-scsi-ccw,id=scsi0"),
            "arm" | "m68k" => Some("virtio-scsi-device,id=scsi0"),
            _ if arch.pci => Some("virtio-scsi-pci,id=scsi0"),
            _ => None,
        };
        if let Some(c) = controller {
            args.push("-device".into());
            args.push(c.into());
        }
    }

    // Disks as named blockdev nodes (snapshot-capable). Cache modes
    // map onto blockdev cache options:
    //   writeback    host page cache, guest flushes honored (default)
    //   none         O_DIRECT (cache.direct=on), flushes honored
    //   writethrough blockdev has no true writethrough; the closest
    //                safe equivalent is O_DIRECT + flushes honored,
    //                i.e. writes reach the disk before being acked
    //                (same effective settings as "none")
    //   unsafe       host cache + cache.no-flush=on (flushes ignored;
    //                fastest, loses data on host crash)
    // Discard (TRIM) is passed through as discard=unmap on the file
    // node, or explicitly ignored.
    let mut ahci_unit = 0usize;
    let mut ide_unit = 0usize;
    let mut scsi_id = 0usize;
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.bus == "none" {
            // Disk-less embedded board: placeholder definition,
            // never attached (validation refuses sources here).
            continue;
        }
        let path = disk_file_path(&data_dir, &def, i);
        if def.arch == "hppa" {
            // Onboard LSI SCSI bus is not exposed for -device
            // scsi-hd; legacy -drive if=scsi is the bootable
            // path SeaBIOS PA-RISC sees (FWSCSI).
            let format = if disk.is_attached() && !disk.format.is_empty() {
                disk.format.as_str()
            } else {
                "qcow2"
            };
            args.push("-drive".into());
            args.push(format!(
                "file={},format={format},if=scsi,index={i},id=hd{i},cache={},readonly={}",
                path.to_string_lossy(),
                disk.cache,
                if disk.readonly { "on" } else { "off" }
            ));
            continue;
        }
        let (direct, no_flush) = match disk.cache.as_str() {
            "none" | "writethrough" => ("on", "off"),
            "unsafe" => ("off", "on"),
            _ => ("off", "off"), // writeback
        };
        // Attached library images keep their detected format
        // (raw .img / qcow2 / vmdk); own disks are always qcow2.
        // cache.no-flush only exists on qcow2 - raw/vmdk honor
        // flushes through the file node, so "unsafe" cannot drop
        // them there (safer, documented in README).
        let format = if disk.is_attached() && !disk.format.is_empty() {
            disk.format.as_str()
        } else {
            "qcow2"
        };
        args.push("-blockdev".into());
        // native/io_uring AIO needs O_DIRECT; force direct when
        // requested so the combination is always valid.
        let aio = match effective_aio.as_str() {
            "native" => ",aio=native",
            "io_uring" => ",aio=io_uring",
            _ => "",
        };
        let direct = if aio.is_empty() { direct } else { "on" };
        args.push(format!(
            "driver=file,node-name=hd{i}-file,filename={},cache.direct={direct},discard={},read-only={}{aio}",
            path.to_string_lossy(),
            if disk.discard && !disk.readonly {
                "unmap"
            } else {
                "ignore"
            },
            if disk.readonly { "on" } else { "off" }
        ));
        args.push("-blockdev".into());
        if format == "qcow2" {
            args.push(format!(
                "driver=qcow2,node-name=hd{i},file=hd{i}-file,cache.no-flush={no_flush},read-only={}",
                if disk.readonly { "on" } else { "off" }
            ));
        } else {
            args.push(format!(
                "driver={format},node-name=hd{i},file=hd{i}-file,read-only={}",
                if disk.readonly { "on" } else { "off" }
            ));
        }
        let boot = if i as u32 == def.boot_disk {
            bootindex_arg("disk")
        } else {
            String::new()
        };
        let device = match disk.bus.as_str() {
            "ide" => {
                let (bus, unit) = (ide_unit / 2, ide_unit % 2);
                ide_unit += 1;
                format!("ide-hd,drive=hd{i},id=hd{i}-dev,bus=ide.{bus},unit={unit}{boot}")
            }
            "sata" => {
                let unit = ahci_unit;
                ahci_unit += 1;
                format!("ide-hd,drive=hd{i},id=hd{i}-dev,bus=ahci0.{unit}{boot}")
            }
            "scsi" => {
                let target = scsi_id;
                scsi_id += 1;
                if arch.pci || matches!(def.arch.as_str(), "s390x" | "m68k") {
                    format!("scsi-hd,drive=hd{i},id=hd{i}-dev,bus=scsi0.0,channel=0,scsi-id={target},lun=0{boot}")
                } else {
                    // Built-in SCSI bus (SS-5 / m68k virt): no bus=.
                    format!("scsi-hd,drive=hd{i},id=hd{i}-dev,scsi-id={target},lun=0{boot}")
                }
            }
            _ => {
                let dev = match def.arch.as_str() {
                    "s390x" => "virtio-blk-ccw",
                    "m68k" | "arm" => "virtio-blk-device",
                    _ => "virtio-blk-pci",
                };
                format!("{dev},drive=hd{i},id=hd{i}-dev{boot}{}",
                    if def.iothread && arch.pci { ",iothread=iothread0" } else { "" })
            }
        };
        args.push("-device".into());
        args.push(device);
    }

    // CD/DVD drives (bus per cd_bus_for_arch). AHCI/IDE/SCSI
    // present 2 units (empty if unconfigured) for hot-swap.
    for i in 0..cd_units(&def) {
        let iso_owned = def.cdroms.get(i).cloned().unwrap_or_default();
        let iso = &iso_owned;
        let path = media_path(&data_dir, iso).unwrap_or_else(|| data_dir.join("iso").join(iso));
        // .iso and raw .img are raw CD media; qcow2/vmdk keep their
        // format so a converted image still reads correctly. A
        // hard-disk .img in a CD drive generally does not boot -
        // attach it as a hard disk instead (UIs guide this).
        let format = match media_kind(iso) {
            "disk" if iso.to_lowercase().ends_with(".qcow2") => "qcow2",
            "disk" if iso.to_lowercase().ends_with(".vmdk") => "vmdk",
            _ => "raw",
        };
        if cd_bus == "scsi-legacy" {
            // hppa: CD on the onboard LSI SCSI (index 2+, after
            // up to two hard disks), legacy drive form.
            args.push("-drive".into());
            if iso.is_empty() {
                args.push(format!("if=scsi,index={},id=cd{i},media=cdrom,readonly=on", i + 2));
            } else {
                args.push(format!(
                    "file={},format={format},if=scsi,index={},id=cd{i},media=cdrom,readonly=on",
                    path.to_string_lossy(),
                    i + 2
                ));
            }
            continue;
        }
        args.push("-drive".into());
        if iso.is_empty() {
            // Empty CD drive (media ejected, v0.5.0): hot-swap
            // target via HMP change cd<i>.
            args.push(format!("if=none,id=cd{i},media=cdrom,readonly=on"));
        } else {
            args.push(format!(
                "file={},format={format},if=none,id=cd{i},media=cdrom,readonly=on",
                path.to_string_lossy()
            ));
        }
        let boot = if i == 0 {
            bootindex_arg("cdrom")
        } else {
            String::new()
        };
        args.push("-device".into());
        match cd_bus {
            "ahci" => {
                args.push(format!("ide-cd,drive=cd{i},id=cd{i}-dev,bus=ahci0.{ahci_unit}{boot}"));
                ahci_unit += 1;
            }
            "ide" => {
                let (bus, unit) = (ide_unit / 2, ide_unit % 2);
                ide_unit += 1;
                args.push(format!("ide-cd,drive=cd{i},id=cd{i}-dev,bus=ide.{bus},unit={unit}{boot}"));
            }
            _ if arch.pci || matches!(def.arch.as_str(), "s390x" | "m68k") => {
                let target = scsi_id;
                scsi_id += 1;
                args.push(format!("scsi-cd,drive=cd{i},id=cd{i}-dev,bus=scsi0.0,channel=0,scsi-id={target},lun=0{boot}"));
            }
            _ => {
                let target = scsi_id;
                scsi_id += 1;
                args.push(format!("scsi-cd,drive=cd{i},id=cd{i}-dev,scsi-id={target},lun=0{boot}"));
            }
        }
    }

    // Floppy drives (A:/B:) on the built-in FDC. Media can be
    // changed/ejected while running via HMP change/eject on fd0/fd1.
    for (i, floppy) in def.floppies.iter().enumerate() {
        if floppy.image.is_empty() {
            args.push("-drive".into());
            // Empty drive: no file, no format (format=raw with
            // no file makes QEMU reject the drive on some builds).
            args.push(format!("if=floppy,index={i},id=fd{i}"));
        } else {
            let path = data_dir.join("floppy").join(&floppy.image);
            args.push("-drive".into());
            args.push(format!(
                "file={},format=raw,if=floppy,index={i},id=fd{i},readonly={}",
                path.to_string_lossy(),
                if floppy.write_protect { "on" } else { "off" }
            ));
        }
    }

    // Boot: order letters from boot_order (a=floppy, c=disk, d=cdrom,
    // n=network), menu and splash-time (only meaningful with the
    // SeaBIOS boot menu, but always passed as configured).
    let order: String = def
        .boot_order
        .split(',')
        .map(|t| match t.trim() {
            "floppy" => "a",
            "disk" => "c",
            "cdrom" => "d",
            "network" => "n",
            _ => "",
        })
        .collect();
    if is_x86_family(&def.arch) {
        args.push("-boot".into());
        args.push(format!("order={order},menu={},splash-time={}",
            if def.boot_menu { "on" } else { "off" }, def.boot_delay_secs * 1000));
    } else if def.arch == "sparc64" {
        // sun4u OpenBIOS stalls in the CD FCode bootblock under
        // `-boot order=d`; the explicit boot-device path boots
        // (see sparc64_boot_device). No -boot order here: it
        // would override the prom-env choice.
        if let Some(dev) = sparc64_boot_device(&def) {
            args.push("-prom-env".into());
            args.push(format!("boot-device={dev}"));
        }
    } else if matches!(def.arch.as_str(), "ppc" | "sparc" | "hppa") {
        // OpenBIOS / SeaBIOS PA-RISC honor -boot order letters
        // (hppa otherwise boots the empty primary disk and
        // halts without trying the CD; real-OS verified).
        args.push("-boot".into());
        args.push(format!("order={order}"));
    }

    if def.firmware == "uefi" {
        let code = if def.arch == "x86_64" && def.secure_boot {
            crate::secboot::find_secure_code(&def.arch)
                .ok_or("Secure Boot用ファームウェア（edk2-x86_64-secure-code.fd）が見つかりません")?
        } else if def.arch == "x86_64" {
            ovmf_code().ok_or("OVMFファームウェアが見つかりません")?
        } else {
            let name = match def.arch.as_str() {
                "aarch64" => "edk2-aarch64-code.fd",
                "arm" => "edk2-arm-code.fd",
                "loongarch64" => "edk2-loongarch64-code.fd",
                "riscv64" => "edk2-riscv-code.fd",
                "i386" => "edk2-i386-code.fd",
                _ => "",
            };
            let cand = PathBuf::from(format!("/usr/share/qemu/{name}"));
            if cand.exists() { cand } else {
                return Err(format!("{}用UEFIファームウェア ({name}) が見つかりません", arch.label));
            }
        };
        let nvram = dir.join("nvram.fd");
        // NVRAM created against a different firmware build can
        // carry boot entries/variables that wedge the new one
        // (v0.3.1 created it from Alpine OVMF vars; v0.3.2 uses
        // QEMU's edk2). Track which code file the NVRAM belongs
        // to and recreate it (old copy kept as nvram.fd.bak) when
        // that changes or is unknown.
        let marker = dir.join("nvram.code");
        let code_id = code.to_string_lossy().into_owned();
        let marker_ok = std::fs::read_to_string(&marker)
            .map(|t| t.trim() == code_id)
            .unwrap_or(false);
        if !nvram.exists() || !marker_ok {
            let template = if def.arch == "x86_64" {
                ovmf_vars_template().ok_or("OVMF変数テンプレートが見つかりません")?
            } else {
                let vars_name = match def.arch.as_str() {
                    "loongarch64" => "edk2-loongarch64-vars.fd",
                    "riscv64" => "edk2-riscv-vars.fd",
                    "i386" => "edk2-i386-vars.fd",
                    _ => "edk2-arm-vars.fd",
                };
                let cand = PathBuf::from(format!("/usr/share/qemu/{vars_name}"));
                if cand.exists() { cand } else {
                    return Err(format!("UEFI変数テンプレート ({vars_name}) が見つかりません"));
                }
            };
            if nvram.exists() {
                let _ = std::fs::rename(&nvram, dir.join("nvram.fd.bak"));
                crate::state::log_line(format!(
                    "[vm] VM {id} NVRAMを現行ファームウェア用に作り直しました（旧: nvram.fd.bak）"
                ));
            }
            let template_bytes = std::fs::read(&template)
                .map_err(|e| format!("NVRAM初期化失敗: {e}"))?;
            let nvram_bytes = crate::secboot::initial_nvram_bytes(&template_bytes, &sec_cfg)
                .map_err(|e| format!("NVRAM初期化失敗（Secure Bootキー登録）: {e}"))?;
            std::fs::write(&nvram, &nvram_bytes)
                .map_err(|e| format!("NVRAM初期化失敗: {e}"))?;
            let _ = std::fs::write(&marker, &code_id);
        }
        args.push("-drive".into());
        args.push(format!(
            "if=pflash,unit=0,format=raw,readonly=on,file={}",
            code.to_string_lossy()
        ));
        args.push("-drive".into());
        args.push(format!(
            "if=pflash,unit=1,format=raw,file={}",
            nvram.to_string_lossy()
        ));
    }

    // Guest networking per NIC: user-mode NAT + port forwards, or
    // bridge (persistent TAP enslaved to the host bridge before
    // QEMU starts; vhost-net when KVM + requested). A disconnected
    // NIC still gets its device; the link is taken down via QMP
    // set_link right after startup (below).
    for (i, nic) in def.nics.iter().enumerate() {
        let netdev = if nic.mode == "bridge" {
            let tap = crate::hostdev::tap_name(def.id, i);
            let vhost = if def.vhost_net && accel == "kvm" && vhost_ok {
                ",vhost=on"
            } else {
                ""
            };
            format!("tap,id=net{i},ifname={tap},script=no,downscript=no{vhost}")
        } else {
            let mut netdev = format!("user,id=net{i}");
            for f in &nic.forwards {
                netdev.push_str(&format!(
                    ",hostfwd={}::{}-:{}",
                    f.proto, f.host_port, f.guest_port
                ));
            }
            netdev
        };
        if nic.model == "none" {
            // NIC-less embedded board: placeholder definition.
            continue;
        }
        if nic.model == "lance" || nic.model == "onboard" {
            // Onboard controller with no -device form (SS-5
            // LANCE, MicroBlaze AXI Ethernet): -nic binds the
            // backend to it. "onboard" takes no model= (the
            // machine's only NIC is used).
            let backend = netdev.replacen(&format!(",id=net{i}"), "", 1);
            args.push("-nic".into());
            if nic.model == "lance" {
                args.push(format!("{backend},model=lance,mac={}", def.mac_for(i)));
            } else {
                args.push(format!("{backend},mac={}", def.mac_for(i)));
            }
            continue;
        }
        args.push("-netdev".into());
        args.push(netdev);
        let model = match nic.model.as_str() {
            "virtio" => match def.arch.as_str() {
                "s390x" => "virtio-net-ccw",
                "m68k" | "arm" => "virtio-net-device",
                _ => "virtio-net-pci",
            },
            other => other,
        };
        let boot = if i == 0 {
            bootindex_arg("network")
        } else {
            String::new()
        };
        args.push("-device".into());
        if nic.model == "ne2k_isa" {
            // DOS packet-driver standard: I/O 0x300, IRQ9.
            // ISA devices take no bootindex.
            args.push(format!(
                "ne2k_isa,netdev=net{i},id=net{i}-dev,iobase=0x300,irq=9,mac={}",
                def.mac_for(i)
            ));
        } else {
            args.push(format!("{model},netdev=net{i},id=net{i}-dev,mac={}{boot}", def.mac_for(i)));
        }
    }

    // Video. "-vga none" first so the explicit device (and its
    // VRAM) is the only adapter; screendump works for std/virtio/
    // cirrus. virtio-vga and cirrus-vga have no VRAM size knob
    // (fixed framebuffer), so vram_mib is accepted but not applied
    // there. "none" is headless: screenshot/VNC will have no image.
    // NOTE: Alpine splits virtio-vga into the
    // qemu-hw-display-virtio-vga package; the image build must
    // include it (and keep the hw-display-virtio-gpu module).
    // QXL (v0.13.0) is offered with the SPICE console: build.py
    // extracts only the needed .so set instead of pulling the
    // full Mesa/LLVM dependency closure.
    // sun4u's OpenBIOS drives its built-in ATI framebuffer; an
    // extra VGA device stays uninitialized there.
    let builtin_video = matches!(def.arch.as_str(), "sparc64" | "hppa" | "sh4")
        && def.video == "std";
    if (is_x86_family(&def.arch) || arch.pci) && !builtin_video {
        args.push("-vga".into());
        args.push("none".into());
    }
    match def.video.as_str() {
        "virtio" => {
            args.push("-device".into());
            args.push(match def.arch.as_str() {
                "x86_64" | "i386" => "virtio-vga,id=vga0".into(),
                "arm" => "virtio-gpu-device,id=vga0".into(),
                _ => "virtio-gpu-pci,id=vga0".into(),
            });
        }
        "cirrus" => {
            args.push("-device".into());
            args.push("cirrus-vga,id=vga0".into());
        }
        "qxl" => {
            // SPICE-optimised adapter (v0.13.0).
            args.extend(crate::spice::qxl_device_args(def.vram_mib));
        }
        "none" => {}
        _ => {
            if arch.pci && !builtin_video {
                args.push("-device".into());
                args.push(format!("VGA,id=vga0,vgamem_mb={}", def.vram_mib));
            }
            // Non-PCI arches keep their built-in framebuffer.
        }
    }
    args.push("-display".into());
    args.push("none".into());
    if def.vnc_enabled {
        args.push("-vnc".into());
        // Default 127.0.0.1 only (audit v0.5.3 C-H1): the VNC
        // password is then the 6-digit Web PIN, and the RFB DES
        // challenge is offline-brute-forceable, so a LAN-exposed
        // port would be a PIN oracle. Opt-in external VNC
        // (v0.5.5) binds the host LAN IP (or 0.0.0.0 only when
        // explicitly chosen) with a dedicated per-VM password,
        // never the PIN. vnc_bind was resolved before spawn.
        args.push(format!("127.0.0.1:{},password=on", def.vnc_internal_port() - 5900));
    }

    // SPICE console (v0.13.0): localhost-only unless the VM
    // explicitly opted into external exposure. Password is set
    // via QMP after spawn, never on the command line.
    if def.spice_enabled {
        let bind = if def.spice_external {
            let host_ip = crate::state::shared().ip.lock().unwrap().clone();
            match host_ip {
                Some(ip) => ip,
                None => {
                    degradations.push(
                        "外部SPICE有効ですがホストIPが無いためlocalhostのみで待ち受けます"
                            .into(),
                    );
                    "127.0.0.1".into()
                }
            }
        } else {
            "127.0.0.1".into()
        };
        args.extend(crate::spice::qemu_spice_args(def.id, def.spice_external, &bind));
        args.extend(crate::spice::vdagent_args());
        // usb-redir devices are added after the USB controller
        // below (QEMU requires the bus to exist first).
    }

    // Sound device + output backend. "host" = ALSA default device
    // (onboard HDA / USB audio as the kernel enumerated them),
    // "device" = a specific ALSA device (hw:0,0, plughw:1,0, ...),
    // "none" = discard. ALSA "default" goes through dmix on most
    // setups, so several VMs can share the onboard output; direct
    // hw: devices are exclusive. Per-VM volume is not an audiodev
    // property - use the guest mixer / host mixer.
    let audiodev = match def.audio_backend.as_str() {
        "host" => "alsa,id=snd0,out.dev=default,in.dev=default".to_string(),
        // QEMU option values escape a literal comma as ",," -
        // ALSA device names like hw:0,0 need it.
        "device" => format!(
            "alsa,id=snd0,out.dev={0},in.dev={0}",
            def.audio_device.replace(',', ",,")
        ),
        _ if def.spice_enabled => "spice,id=snd0".to_string(),
        _ => "none,id=snd0".to_string(),
    };
    match def.sound.as_str() {
        "hda" => {
            args.extend([
                "-audiodev".into(),
                audiodev,
                "-device".into(),
                "ich9-intel-hda,id=hda0".into(),
                "-device".into(),
                "hda-duplex,audiodev=snd0".into(),
            ]);
        }
        "ac97" => {
            args.extend([
                "-audiodev".into(),
                audiodev,
                "-device".into(),
                "AC97,id=ac97-0,audiodev=snd0".into(),
            ]);
        }
        "sb16" => {
            // Sound Blaster 16 (ISA, DOS standard 0x220/IRQ5/
            // DMA1,5; FM/OPL included) + PC speaker via the
            // machine pcspk-audiodev property set above. AdLib
            // is deliberately not offered: iobase=0x388 (and
            // sb16+adlib) crashes QEMU 11.1.4 (assertion).
            args.extend([
                "-audiodev".into(),
                audiodev,
                "-device".into(),
                "sb16,id=sb16-0,iobase=0x220,irq=5,dma=1,dma16=5,audiodev=snd0".into(),
            ]);
        }
        _ => {}
    }

    // USB controller + tablet/keyboard on its bus (bus=<id>.0 works
    // for xhci/ehci/uhci alike). "none" leaves the PS/2 defaults.
    if def.arch == "arm" && def.usb != "none" {
        degradations.push(
            "armではUSBコントローラを付けません（virtio-mmio構成。PCI USBはゲストから見えません）"
                .into(),
        );
    }
    let usb_controller = if def.arch == "arm" {
        None
    } else {
        match def.usb.as_str() {
            "xhci" => Some(("qemu-xhci", "xhci")),
            "ehci" => Some(("usb-ehci", "ehci")),
            "uhci" => Some(("piix3-usb-uhci", "uhci")),
            _ => None,
        }
    };
    if let Some((device, bus_id)) = usb_controller {
        args.extend([
            "-device".into(),
            format!("{device},id={bus_id}"),
            "-device".into(),
            format!("usb-tablet,bus={bus_id}.0"),
            "-device".into(),
            format!("usb-kbd,bus={bus_id}.0"),
        ]);
        // SPICE USB redirection slots (v0.13.0, native clients
        // only; spice-html5 has no usbredir channel).
        if def.spice_enabled && bus_id == "xhci" {
            args.extend(crate::spice::usbredir_args(2));
        }
        // USB host passthrough: the whole device (e.g. an FTDI
        // USB-serial adapter for TokiOS GPS PPS) is handed to the
        // guest, preserving DCD/modem lines as well as USB allows -
        // unlike a tty chardev, which does not propagate them.
        for (i, entry) in def.usb_passthrough.iter().enumerate() {
            if let Some((kind, a, b)) = parse_usb_passthrough(entry) {
                let spec = if kind == "vendor" {
                    format!("usb-host,vendorid=0x{a:04x},productid=0x{b:04x},bus={bus_id}.0,id=usbhost{i}")
                } else {
                    format!("usb-host,hostbus={a},hostaddr={b},bus={bus_id}.0,id=usbhost{i}")
                };
                args.push("-device".into());
                args.push(spec);
            }
        }
    }

    // Serial ports. No configured ports = legacy COM1 file log.
    if def.serials.is_empty() {
        args.push("-serial".into());
        args.push(format!("file:{}", dir.join("serial.log").to_string_lossy()));
    } else {
        for serial in &def.serials {
            let spec = match serial.backend.as_str() {
                "device" => serial.target.clone(),
                "tcp-listen" => format!("tcp:{},server=on,wait=off", serial.target),
                "tcp-connect" => format!("tcp:{}", serial.target),
                "file" => format!("file:{}", dir.join(&serial.target).to_string_lossy()),
                "pty" => "pty".to_string(),
                "null" => "null".to_string(),
                _ => "none".to_string(),
            };
            args.push("-serial".into());
            args.push(spec);
        }
    }
    if def.parallel == "file" {
        args.push("-parallel".into());
        args.push(format!(
            "file:{}",
            dir.join("parallel.log").to_string_lossy()
        ));
    }
    if let Some(port) = take_incoming(def.id) {
        // Live-migration destination (v0.13.0): QEMU waits for
        // the source to connect; guest resumes on completion.
        args.push("-incoming".into());
        // Bind the management/host IP when known; the stream is
        // plaintext, so never widen beyond the LAN address.
        let bind = crate::state::shared()
            .ip
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "0.0.0.0".into());
        args.push(format!("tcp:{bind}:{port}"));
        crate::state::log_line(format!(
            "[migrate] VM {} incoming待ち受け tcp:{port}",
            def.id
        ));
    }
    args.extend([
        "-qmp".into(),
        format!("unix:{},server=on,wait=off", qmp_sock.to_string_lossy()),
        "-pidfile".into(),
        dir.join("qemu.pid").to_string_lossy().into_owned(),
    ]);

    // PCI passthrough devices (bound to vfio-pci just before spawn).
    args.extend(crate::hostdev::vfio_qemu_args(&def));

    let log_path = dir.join("qemu.log");
    let log_file =
        std::fs::File::create(&log_path).map_err(|e| format!("QEMUログ作成失敗: {e}"))?;
    let log_file2 = log_file
        .try_clone()
        .map_err(|e| format!("QEMUログ作成失敗: {e}"))?;
    crate::state::log_line(format!(
        "[vm] VM {} {} starting (accel={accel}, {} vCPU, {} MiB)",
        def.id, def.name, def.vcpu, def.ram_mib
    ));
    // Prepare host resources: bridge TAPs + VFIO binding. Any
    // failure cleans up what was prepared and refuses the start.
    let prepare = (|| -> Result<(), String> {
        for (i, nic) in def.nics.iter().enumerate() {
            if nic.mode == "bridge" {
                crate::hostdev::prepare_guest_tap(def.id, i, nic)?;
            }
        }
        crate::hostdev::prepare_passthrough(&def)
    })();
    if let Err(e) = prepare {
        crate::hostdev::cleanup_guest_taps(def.id);
        crate::hostdev::release_passthrough(&def);
        return Err(e);
    }
    // swtpm must be listening before QEMU connects to it.
    let mut swtpm = match crate::secboot::start_swtpm(&dir, &sec_cfg) {
        Ok(handle) => handle,
        Err(e) => {
            crate::hostdev::cleanup_guest_taps(def.id);
            crate::hostdev::release_passthrough(&def);
            return Err(format!("TPM（swtpm）起動失敗: {e}"));
        }
    };
    if swtpm.is_some() {
        args.extend(crate::secboot::tpm_qemu_args(
            &sec_cfg,
            &crate::secboot::swtpm_sock_path(&dir),
        ));
    }
    let child = match Command::new(qemu_binary_for(&def.arch))
        .args(&args)
        .stdin(Stdio::null())
        .stdout(log_file)
        .stderr(log_file2)
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            if let Some(handle) = swtpm.as_mut() {
                handle.stop();
            }
            crate::hostdev::cleanup_guest_taps(def.id);
            crate::hostdev::release_passthrough(&def);
            return Err(format!("QEMU起動失敗: {e}"));
        }
    };
    let pid = child.id();
    {
        let mut mgr = manager().lock().unwrap();
        mgr.running.insert(
            id,
            Running {
                child,
                qmp_path: qmp_sock.clone(),
                started: crate::state::unix_now(),
                accel: accel.to_string(),
                pinned_cores: Vec::new(),
                vcpu_tids: Vec::new(),
                vnc_bind: vnc_bind.clone(),
                towns_stop: None,
                extra_children: Vec::new(),
                swtpm,
            },
        );
        let mut media = def.cdroms.clone();
        media.resize(cd_units(&def), String::new());
        mgr.cd_media.insert(id, media);
        let wd = mgr.watchdog.entry(id).or_default();
        wd.running_since = crate::state::unix_now();
        wd.health_fails = 0;
    }
    // Wait for the QMP socket, then set the VNC password: the
    // dedicated external password when external VNC is on, else
    // the web PIN (localhost proxies only). VNC auth is weak DES
    // (8 chars max), a LAN speed bump, not real security -
    // documented in README. Then take disconnected NICs down.
    let mut ready = false;
    for _ in 0..100 {
        if qmp_sock.exists() {
            ready = true;
            break;
        }
        if !is_running(id) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !ready || !is_running(id) {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        crate::hostdev::cleanup_guest_taps(def.id);
        crate::hostdev::release_passthrough(&def);
        return Err(format!(
            "QEMUが起動直後に終了しました: {}",
            log.trim().chars().take(400).collect::<String>()
        ));
    }
    // accel=kvm:tcg (probe-maybe case): record what QEMU
    // actually got, so the UI never claims KVM it does not have
    // (or hides KVM it does have).
    if let Ok(ret) = qmp(id, "{\"execute\":\"query-kvm\"}") {
        let enabled = ret
            .get("return")
            .and_then(|r| r.get("enabled"))
            .map(|v| matches!(v, crate::json::Json::Bool(true)))
            .unwrap_or(false);
        let actual = if enabled { "kvm" } else { "tcg" };
        let mut mgr = manager().lock().unwrap();
        if let Some(r) = mgr.running.get_mut(&id) {
            if r.accel != actual {
                crate::state::log_line(format!(
                    "[vm] VM {id} 実アクセラレーション: {} (probe判定 {} から更新)",
                    actual.to_uppercase(),
                    r.accel.to_uppercase()
                ));
                r.accel = actual.to_string();
            }
        }
    }
    if def.vnc_enabled {
        let pw = def.vnc_effective_password(&crate::web::pin());
        let cmd = format!(
            "{{\"execute\":\"set_password\",\"arguments\":{{\"protocol\":\"vnc\",\"password\":{},\"connected\":\"keep\"}}}}",
            json::quoted(&pw)
        );
        if let Err(e) = qmp(id, &cmd) {
            crate::state::log_line(format!("[vm] VM {id} VNCパスワード設定失敗: {e}"));
        }
    }
    if def.spice_enabled {
        let cmd = format!(
            "{{\"execute\":\"set_password\",\"arguments\":{{\"protocol\":\"spice\",\"password\":{},\"connected\":\"keep\"}}}}",
            json::quoted(&def.spice_password)
        );
        if let Err(e) = qmp(id, &cmd) {
            crate::state::log_line(format!("[vm] VM {id} SPICEパスワード設定失敗: {e}"));
        }
    }
    for (i, nic) in def.nics.iter().enumerate() {
        if !nic.connected {
            let cmd = format!(
                "{{\"execute\":\"set_link\",\"arguments\":{{\"name\":\"net{i}\",\"up\":false}}}}"
            );
            if let Err(e) = qmp(id, &cmd) {
                crate::state::log_line(format!("[vm] VM {id} NIC{}のリンク切断に失敗: {e}", i + 1));
            }
        }
    }
    // Low-latency: pin vCPU threads, keep emulator/IO on the
    // remaining cores, apply scheduling priority.
    if !pin_cores.is_empty() || def.sched != "normal" {
        match apply_thread_tuning(id, pid, &pin_cores, &def.sched) {
            Ok(tids) => {
                let mut mgr = manager().lock().unwrap();
                if let Some(r) = mgr.running.get_mut(&id) {
                    r.pinned_cores = pin_cores.clone();
                    r.vcpu_tids = tids;
                }
                crate::state::log_line(format!(
                    "[vm] VM {id} 低遅延チューニング適用: pin={pin_cores:?} sched={}",
                    def.sched
                ));
            }
            Err(e) => {
                crate::state::log_line(format!(
                    "[vm] VM {id} 低遅延チューニング失敗（VMは継続）: {e}"
                ));
                degradations.push(format!("低遅延チューニング失敗: {e}"));
            }
        }
    }
    // A bad device model can kill QEMU just after the QMP socket
    // appears; do not report success for a guest that already died.
    std::thread::sleep(Duration::from_millis(300));
    if !is_running(id) {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        crate::hostdev::cleanup_guest_taps(def.id);
        crate::hostdev::release_passthrough(&def);
        return Err(format!(
            "QEMUが起動直後に終了しました: {}",
            log.trim().chars().take(400).collect::<String>()
        ));
    }
    Ok(format!(
        "VM {} {} を起動しました（accel={}, pid={}{}）{}",
        def.id,
        def.name,
        accel.to_uppercase(),
        pid,
        if def.vnc_enabled && def.vnc_external {
            format!(
                "、外部VNC有効（{}:{}、専用パスワード。LAN内のみで使ってください）",
                vnc_bind,
                def.vnc_port()
            )
        } else if def.vnc_enabled {
            format!("、コンソールはWeb GUI/本体内蔵（VNCはlocalhost:{}のみ）", def.vnc_port())
        } else {
            "、VNC無効".to_string()
        },
        if degradations.is_empty() {
            String::new()
        } else {
            format!(" 【注意: {}】", degradations.join(" / "))
        }
    ) + &format!(
        "{}{}",
        if def.secure_boot { "（Secure Boot有効）" } else { "" },
        if def.tpm != "none" {
            format!("（TPM: {}）", def.tpm)
        } else {
            String::new()
        }
    ))
}

fn running_pid(id: u32) -> Option<u32> {
    let mgr = manager().lock().unwrap();
    mgr.running.get(&id).map(|r| r.child.id())
}

/// RFB connection to a PC-98 VM's x11vnc (internal port, PIN).
fn pc98_rfb(id: u32) -> Result<std::net::TcpStream, String> {
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    if !def.vnc_enabled {
        return Err("PC-98のキー/画面操作にはVNC有効が必要です（x11vnc経由のため）".into());
    }
    let (stream, _init) =
        crate::rfb::connect_guest(def.vnc_internal_port(), &crate::web::pin())?;
    Ok(stream)
}

fn pc98_keysym(key: &str) -> Option<u32> {
    Some(match key {
        "enter" => 0xff0d,
        "esc" => 0xff1b,
        "tab" => 0xff09,
        "space" => 0x0020,
        "backspace" => 0xff08,
        "up" => 0xff52,
        "down" => 0xff54,
        "left" => 0xff51,
        "right" => 0xff53,
        "f1" => 0xffbe,
        "f2" => 0xffbf,
        "f4" => 0xffc1,
        "f8" => 0xffc5,
        "f12" => 0xffc9,
        "delete" => 0xffff,
        _ => return None,
    })
}

/// ACPI power button (guest OS shuts itself down).
pub fn shutdown_vm(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "shutdown")?;
    shutdown_vm_inner(id)
}

fn shutdown_vm_inner(id: u32) -> Result<String, String> {
    if is_mame_bridge_running(id) {
        crate::towns::send_input(id, "exit");
        watchdog_mark_intentional(id);
        return Ok(format!("VM {id}に終了を送りました"));
    }
    if is_pc98_running(id) {
        // DOSBox-X has no ACPI; SIGTERM is its clean exit.
        if let Some(pid) = running_pid(id) {
            crate::sys::kill_pid(pid, 15);
        }
        watchdog_mark_intentional(id);
        return Ok(format!("VM {id}（PC-98）に終了を送りました"));
    }
    qmp_timeout(
        id,
        "{\"execute\":\"system_powerdown\"}",
        Duration::from_secs(5),
    )?;
    // Only once the powerdown was accepted is the stop intentional.
    watchdog_mark_intentional(id);
    Ok(format!("VM {id}に電源ボタン（ACPI）を送りました"))
}

pub fn reboot_vm(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "reboot")?;
    if is_mame_bridge_running(id) {
        crate::towns::send_input(id, "reset");
        return Ok(format!("VM {id}をリセットしました"));
    }
    if is_pc98_running(id) {
        // DOSBox-X has no in-process reset channel here:
        // restart the supervised process set.
        force_stop_vm_inner(id)?;
        let msg = start_vm_inner(id)?;
        watchdog_reset(id);
        return Ok(format!("VM {id}（PC-98）を再起動しました: {msg}"));
    }
    qmp_timeout(id, "{\"execute\":\"system_reset\"}", Duration::from_secs(5))?;
    Ok(format!("VM {id}をリセットしました"))
}

/// Force stop: QMP quit, escalating to SIGKILL after a grace period.
pub fn force_stop_vm(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "stopping")?;
    force_stop_vm_inner(id)
}

fn force_stop_vm_inner(id: u32) -> Result<String, String> {
    if !is_running(id) {
        return Err(format!("VM {id}は稼働していません"));
    }
    watchdog_mark_intentional(id);
    if is_mame_bridge_running(id) {
        crate::towns::send_input(id, "exit");
    } else if is_pc98_running(id) {
        if let Some(pid) = running_pid(id) {
            crate::sys::kill_pid(pid, 15);
        }
    } else {
        let _ = qmp_timeout(id, "{\"execute\":\"quit\"}", Duration::from_secs(5));
    }
    for _ in 0..50 {
        if !is_running(id) {
            crate::sys::sync_disks();
            return Ok(format!("VM {id}を強制停止しました"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let pid = {
        let mgr = manager().lock().unwrap();
        mgr.running.get(&id).map(|r| r.child.id())
    };
    if let Some(pid) = pid {
        crate::sys::kill_pid(pid, 9);
    }
    for _ in 0..50 {
        if !is_running(id) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    crate::sys::sync_disks();
    if is_running(id) {
        // Never report success while QEMU still holds the disks:
        // snapshot rollback etc. must not proceed on an open qcow2
        // (audit v0.5.3 C-M1).
        return Err(format!(
            "VM {id}を強制停止できませんでした（プロセスがまだ稼働しています）"
        ));
    }
    Ok(format!("VM {id}を強制停止しました（SIGKILL）"))
}

/// Push a regenerated PIN to every running guest's VNC server.
/// External-VNC VMs keep their dedicated password (the PIN must
/// never become valid on a LAN-exposed port).
pub fn resend_vnc_password(pin: &str) {
    for st in statuses()
        .iter()
        .filter(|s| {
            s.running && s.def.vnc_enabled && !is_mame_bridge(&s.def.arch) && s.def.arch != "pc98"
        })
    {
        let cmd = format!(
            "{{\"execute\":\"set_password\",\"arguments\":{{\"protocol\":\"vnc\",\"password\":{}}}}}",
            crate::json::quoted(pin)
        );
        match qmp_timeout(st.def.id, &cmd, Duration::from_secs(5)) {
            Ok(_) => {
                crate::state::log_line(format!("[vm] VNC password updated for VM {}", st.def.id))
            }
            Err(e) => crate::state::log_line(format!(
                "[vm] VNC password update failed for VM {}: {e}",
                st.def.id
            )),
        }
    }
}

/// Set (or generate, when `new_password` is None) the dedicated
/// external-VNC password. Saved to config; when the VM is
/// running with external VNC on, QMP set_password applies it
/// immediately (existing clients keep their session). Returns
/// the password so the caller can show it exactly once.
/// Toggling external on/off or changing the bind address still
/// needs a restart (QEMU cannot rebind its VNC listener).
pub fn set_vnc_password(id: u32, new_password: Option<&str>) -> Result<String, String> {
    let pw = match new_password {
        Some(p) if !p.is_empty() => {
            if !valid_vnc_password(p) {
                return Err(
                    "外部VNCパスワードは4〜8文字の半角英数記号（空白・=・,・;不可）にしてください"
                        .into(),
                );
            }
            p.to_string()
        }
        _ => {
            let p = generate_vnc_password();
            if p.is_empty() {
                return Err("乱数を取得できないためパスワードを生成できません".into());
            }
            p
        }
    };
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    save_config_mutated(|cfg| {
        let vm = cfg
            .vms
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("VM {id}がありません"))?;
        vm.vnc_password = pw.clone();
        Ok(())
    })?;
    // v0.5.6: the account proxy reads config per connection, so
    // the new legacy password applies immediately; QEMU's own
    // loopback VNC keeps the PIN and is never touched here.
    let _ = def;
    if is_running(id) {
        crate::state::log_line(format!("[vm] VM {id} 外部VNCパスワードを変更（プロキシに即時反映）"));
    }
    Ok(pw)
}

pub fn pause_vm(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "pause")?;
    if is_mame_bridge_running(id) {
        crate::towns::send_input(id, "pause");
        return Ok(format!("VM {id}を一時停止しました"));
    }
    if is_pc98_running(id) {
        if let Some(pid) = running_pid(id) {
            crate::sys::kill_pid(pid, 19); // SIGSTOP
        }
        return Ok(format!("VM {id}（PC-98）を一時停止しました"));
    }
    qmp_timeout(id, "{\"execute\":\"stop\"}", Duration::from_secs(10))?;
    Ok(format!("VM {id}を一時停止しました"))
}

pub fn resume_vm(id: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "resume")?;
    if is_mame_bridge_running(id) {
        crate::towns::send_input(id, "resume");
        return Ok(format!("VM {id}を再開しました"));
    }
    if is_pc98_running(id) {
        if let Some(pid) = running_pid(id) {
            crate::sys::kill_pid(pid, 18); // SIGCONT
        }
        return Ok(format!("VM {id}（PC-98）を再開しました"));
    }
    qmp_timeout(id, "{\"execute\":\"cont\"}", Duration::from_secs(10))?;
    Ok(format!("VM {id}を再開しました"))
}

pub fn vm_qmp_status(id: u32) -> Option<String> {
    if is_mame_bridge_running(id) || is_pc98_running(id) {
        return Some("running".into());
    }
    let ret = qmp_timeout(id, "{\"execute\":\"query-status\"}", Duration::from_secs(5)).ok()?;
    ret.get("status")
        .and_then(|s| s.as_str())
        .map(|s| s.to_string())
}

/// Stop every running VM (host shutdown/reboot path). Guests get an
/// ACPI powerdown first, then force after the grace period.
pub fn stop_all(grace_secs: u64) {
    // Claim maintenance when free (direct GUI call); when the
    // caller already holds it (web power action), proceed under
    // theirs. Either way no new VM can start mid-shutdown.
    let _maintenance = if maintenance_active().is_none() {
        match claim_maintenance("power") {
            Ok(g) => Some(g),
            Err(e) => {
                crate::state::log_line(format!("[vm] stop_all: {e}"));
                None
            }
        }
    } else {
        None
    };
    let ids: Vec<u32> = statuses()
        .iter()
        .filter(|s| s.running)
        .map(|s| s.def.id)
        .collect();
    if ids.is_empty() {
        return;
    }
    crate::state::log_line(format!(
        "[vm] stopping {} VM(s) for host power action",
        ids.len()
    ));
    // ACPI powerdown to all guests in parallel: one wedged QMP
    // must not serialize the whole shutdown.
    let mut handles = Vec::new();
    for id in &ids {
        let id = *id;
        handles.push(std::thread::spawn(move || {
            let _ = shutdown_vm(id);
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(grace_secs);
    while std::time::Instant::now() < deadline {
        if statuses().iter().all(|s| !s.running) {
            crate::sys::sync_disks();
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    // Force-stop the survivors in parallel too.
    let mut handles = Vec::new();
    for id in &ids {
        if is_running(*id) {
            let id = *id;
            handles.push(std::thread::spawn(move || {
                let _ = force_stop_vm(id);
            }));
        }
    }
    for h in handles {
        let _ = h.join();
    }
    crate::sys::sync_disks();
}

/// Start autostart VMs in (autostart_order, id) order, waiting each
/// VM's autostart_delay_secs before starting it. Runs in a spawned
/// thread so delays never block boot/management access. A
/// maintenance operation (installer/update/power) cancels the
/// remaining autostarts.
pub fn autostart_all() {
    if let Some(what) = maintenance_active() {
        crate::state::log_line(format!(
            "[vm] autostart cancelled: maintenance ({what}) in progress"
        ));
        return;
    }
    let cfg = config_snapshot();
    let mut vms: Vec<VmDef> = cfg.vms.into_iter().filter(|v| v.autostart).collect();
    vms.sort_by_key(|v| (v.autostart_order, v.id));
    if vms.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        for vm in vms {
            // Interruptible delay: maintenance cancels autostart.
            let mut waited = 0u32;
            while waited < vm.autostart_delay_secs {
                if maintenance_active().is_some() {
                    crate::state::log_line("[vm] autostart cancelled by maintenance operation");
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
                waited += 1;
            }
            if maintenance_active().is_some() {
                crate::state::log_line("[vm] autostart cancelled by maintenance operation");
                return;
            }
            match start_vm(vm.id) {
                Ok(msg) => crate::state::log_line(format!("[vm] autostart: {msg}")),
                Err(e) => {
                    crate::state::log_line(format!("[vm] autostart VM {} failed: {e}", vm.id))
                }
            }
        }
    });
}

// -------------------------------------------------------- console ----

/// Live screenshot via QMP screendump (PPM), converted to BMP for
/// the browser. Returns BMP bytes.
pub fn screenshot_bmp(id: u32) -> Result<Vec<u8>, String> {
    if get_vm(id).map(|d| is_mame_bridge(&d.arch)).unwrap_or(false) {
        return crate::towns::frame_bmp(id);
    }
    if is_pc98_running(id) {
        // Grab one frame from x11vnc over RFB.
        let def = get_vm(id).unwrap();
        if !def.vnc_enabled {
            return Err("PC-98のスクリーンショットにはVNC有効が必要です".into());
        }
        let (mut stream, init) =
            crate::rfb::connect_guest(def.vnc_internal_port(), &crate::web::pin())?;
        let mut fb = crate::rfb::Framebuffer::new(init.width as usize, init.height as usize);
        crate::rfb::send_update_request(&mut stream, false, init.width, init.height)?;
        for _ in 0..20 {
            if crate::rfb::read_server_message(&mut stream, &mut fb)?.is_some() {
                break;
            }
        }
        if fb.frames == 0 {
            return Err("PC-98の画面を取得できませんでした".into());
        }
        let row = (fb.w * 3 + 3) & !3;
        let img = row * fb.h;
        let mut bmp = Vec::with_capacity(54 + img);
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&((54 + img) as u32).to_le_bytes());
        bmp.extend_from_slice(&[0, 0, 0, 0]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(fb.w as i32).to_le_bytes());
        bmp.extend_from_slice(&(fb.h as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&24u16.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(img as u32).to_le_bytes());
        bmp.extend_from_slice(&2835i32.to_le_bytes());
        bmp.extend_from_slice(&2835i32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        for y in (0..fb.h).rev() {
            for x in 0..fb.w {
                let px = fb.px[y * fb.w + x];
                bmp.push((px & 0xff) as u8);
                bmp.push(((px >> 8) & 0xff) as u8);
                bmp.push(((px >> 16) & 0xff) as u8);
            }
            for _ in fb.w * 3..row {
                bmp.push(0);
            }
        }
        return Ok(bmp);
    }
    static SHOT_COUNTER: AtomicU64 = AtomicU64::new(0);
    let shot_n = SHOT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ppm_path = format!(
        "/run/yadoos-vm{id}-screen-{}-{shot_n}.ppm",
        std::process::id()
    );
    let cmd = format!(
        "{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":{},\"format\":\"ppm\"}}}}",
        json::quoted(&ppm_path)
    );
    // Older QEMU without the format argument: retry bare.
    if let Err(e) = qmp(id, &cmd) {
        crate::state::log_line(format!(
            "[vm] VM {id} screendump(format=ppm) failed: {e}; retrying bare"
        ));
        let cmd = format!(
            "{{\"execute\":\"screendump\",\"arguments\":{{\"filename\":{}}}}}",
            json::quoted(&ppm_path)
        );
        qmp(id, &cmd)?;
    }
    let ppm =
        std::fs::read(&ppm_path).map_err(|e| format!("スクリーンショット読み取り失敗: {e}"))?;
    let _ = std::fs::remove_file(&ppm_path);
    ppm_to_bmp(&ppm)
}

/// Convert binary PPM (P6, maxval 255) to 24bpp BMP.
pub fn ppm_to_bmp(ppm: &[u8]) -> Result<Vec<u8>, String> {
    let mut idx = 0usize;
    let mut token = || -> Result<String, String> {
        loop {
            while idx < ppm.len() && ppm[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx < ppm.len() && ppm[idx] == b'#' {
                while idx < ppm.len() && ppm[idx] != b'\n' {
                    idx += 1;
                }
                continue;
            }
            break;
        }
        let start = idx;
        while idx < ppm.len() && !ppm[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if start == idx {
            return Err("PPMヘッダが不正です".into());
        }
        Ok(String::from_utf8_lossy(&ppm[start..idx]).into_owned())
    };
    if token()? != "P6" {
        return Err("PPM形式ではありません (P6以外)".into());
    }
    let w: usize = token()?.parse().map_err(|_| "PPM幅が不正です")?;
    let h: usize = token()?.parse().map_err(|_| "PPM高さが不正です")?;
    let maxval: u32 = token()?.parse().map_err(|_| "PPM maxvalが不正です")?;
    if maxval != 255 || w == 0 || h == 0 || w > 8192 || h > 8192 {
        return Err(format!("未対応のPPMです: {w}x{h} maxval={maxval}"));
    }
    idx += 1; // single whitespace after maxval
    let pixels = ppm
        .get(idx..idx + w * h * 3)
        .ok_or("PPMピクセルデータが不足しています")?;
    let row_bytes = (w * 3 + 3) & !3;
    let img_size = row_bytes * h;
    let file_size = 54 + img_size;
    let mut bmp = Vec::with_capacity(file_size);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
    bmp.extend_from_slice(&[0, 0, 0, 0]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(w as i32).to_le_bytes());
    bmp.extend_from_slice(&(h as i32).to_le_bytes()); // bottom-up
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(img_size as u32).to_le_bytes());
    bmp.extend_from_slice(&2835i32.to_le_bytes());
    bmp.extend_from_slice(&2835i32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    for y in (0..h).rev() {
        let row = &pixels[y * w * 3..(y + 1) * w * 3];
        for x in 0..w {
            bmp.push(row[x * 3 + 2]); // B
            bmp.push(row[x * 3 + 1]); // G
            bmp.push(row[x * 3]); // R
        }
        for _ in w * 3..row_bytes {
            bmp.push(0);
        }
    }
    Ok(bmp)
}

/// Send a named key (or typed text) to the guest via QMP send-key.
pub fn send_key(id: u32, key: &str) -> Result<String, String> {
    if is_pc98_running(id) {
        if key == "ctrl-alt-del" {
            return reboot_vm(id);
        }
        let keysym = pc98_keysym(key)
            .ok_or_else(|| format!("PC-98では未対応のキーです: {key}"))?;
        let mut stream = pc98_rfb(id)?;
        crate::rfb::send_key(&mut stream, true, keysym)?;
        std::thread::sleep(Duration::from_millis(60));
        crate::rfb::send_key(&mut stream, false, keysym)?;
        return Ok(format!("VM {id}にキー {key} を送りました"));
    }
    if is_mame_bridge_running(id) && !is_towns_running(id) {
        // X68000/MSX: named key -> keysym -> MAME field.
        let arch = get_vm(id).map(|d| d.arch).unwrap_or_default();
        if key == "ctrl-alt-del" {
            crate::towns::send_input(id, "reset");
            return Ok(format!("VM {id}をリセットしました"));
        }
        let keysym = pc98_keysym(key)
            .ok_or_else(|| format!("{}では未対応のキーです: {key}", arch_label(&arch)))?;
        let field = crate::retro::keysym_field(&arch, keysym).ok_or_else(|| {
            format!("{}では未対応のキーです: {key}", arch_label(&arch))
        })?;
        crate::towns::send_input(id, &format!("key {field} 1"));
        std::thread::sleep(Duration::from_millis(60));
        crate::towns::send_input(id, &format!("key {field} 0"));
        return Ok(format!("VM {id}にキー {key} を送りました"));
    }
    if is_towns_running(id) {
        let field = match key {
            "enter" => "RETURN", "esc" => "ESC", "tab" => "Tab",
            "space" => "Space", "backspace" => "Backspace",
            "up" => "Up", "down" => "Down", "left" => "Left", "right" => "Right",
            "f1" => "PF1", "f2" => "PF2", "f4" => "PF4", "f8" => "PF8",
            "f12" => "PF12", "delete" => "削除",
            "ctrl-alt-del" => {
                crate::towns::send_input(id, "reset");
                return Ok(format!("VM {id}（FM TOWNS）をリセットしました"));
            }
            other => return Err(format!("FM TOWNSでは未対応のキーです: {other}")),
        };
        crate::towns::send_input(id, &format!("key {field} 1"));
        std::thread::sleep(Duration::from_millis(60));
        crate::towns::send_input(id, &format!("key {field} 0"));
        return Ok(format!("VM {id}にキー {key} を送りました"));
    }
    let keys: Vec<&str> = match key {
        "ctrl-alt-del" => vec!["ctrl", "alt", "delete"],
        "ctrl-alt-f1" => vec!["ctrl", "alt", "f1"],
        "ctrl-alt-f2" => vec!["ctrl", "alt", "f2"],
        "enter" => vec!["ret"],
        "esc" => vec!["esc"],
        "tab" => vec!["tab"],
        "space" => vec!["spc"],
        "backspace" => vec!["backspace"],
        "up" => vec!["up"],
        "down" => vec!["down"],
        "left" => vec!["left"],
        "right" => vec!["right"],
        "f1" => vec!["f1"],
        "f2" => vec!["f2"],
        "f4" => vec!["f4"],
        "f8" => vec!["f8"],
        "f12" => vec!["f12"],
        "delete" => vec!["delete"],
        other => return Err(format!("未対応のキーです: {other}")),
    };
    let arr = keys
        .iter()
        .map(|k| format!("{{\"type\":\"qcode\",\"data\":{}}}", json::quoted(k)))
        .collect::<Vec<_>>()
        .join(",");
    qmp(
        id,
        &format!("{{\"execute\":\"send-key\",\"arguments\":{{\"keys\":[{arr}]}}}}"),
    )?;
    Ok(format!("VM {id}にキー {key} を送りました"))
}

/// Type ASCII text into the guest (US layout qcodes).
pub fn send_text(id: u32, text: &str) -> Result<String, String> {
    if is_pc98_running(id) {
        if text.chars().count() > 256 {
            return Err("送信テキストは256文字までです".into());
        }
        let mut stream = pc98_rfb(id)?;
        for c in text.chars() {
            let keysym = match c {
                '\n' => 0xff0d,
                '\t' => 0xff09,
                c if (0x20..=0x7e).contains(&(c as u32)) => c as u32,
                _ => continue,
            };
            crate::rfb::send_key(&mut stream, true, keysym)?;
            crate::rfb::send_key(&mut stream, false, keysym)?;
            std::thread::sleep(Duration::from_millis(15));
        }
        return Ok(format!("VM {id}にテキストを送りました"));
    }
    if is_mame_bridge_running(id) {
        if text.chars().count() > 256 {
            return Err("送信テキストは256文字までです".into());
        }
        let clean: String = text.chars().filter(|c| !c.is_control() || *c == '\n').collect();
        crate::towns::send_input(id, &format!("text {clean}"));
        return Ok(format!("VM {id}にテキストを送りました"));
    }
    if text.chars().count() > 256 {
        return Err("送信テキストは256文字までです".into());
    }
    for c in text.chars() {
        let (qcode, shift) = match c {
            'a'..='z' => (c.to_string(), false),
            'A'..='Z' => (c.to_ascii_lowercase().to_string(), true),
            '0'..='9' => (c.to_string(), false),
            ' ' => ("spc".into(), false),
            '\n' => ("ret".into(), false),
            '\t' => ("tab".into(), false),
            '-' => ("minus".into(), false),
            '_' => ("minus".into(), true),
            '=' => ("equal".into(), false),
            '.' => ("dot".into(), false),
            ',' => ("comma".into(), false),
            '/' => ("slash".into(), false),
            ':' => ("semicolon".into(), true),
            ';' => ("semicolon".into(), false),
            _ => continue,
        };
        let keys = if shift {
            format!(
                "{{\"type\":\"qcode\",\"data\":\"shift\"}},{{\"type\":\"qcode\",\"data\":{}}}",
                json::quoted(&qcode)
            )
        } else {
            format!("{{\"type\":\"qcode\",\"data\":{}}}", json::quoted(&qcode))
        };
        qmp(
            id,
            &format!("{{\"execute\":\"send-key\",\"arguments\":{{\"keys\":[{keys}]}}}}"),
        )?;
        std::thread::sleep(Duration::from_millis(15));
    }
    Ok(format!("VM {id}にテキストを送りました"))
}

// ------------------------------------------------------- snapshots ----
// Scope: disk 1 (index 0) only, VM-owned qcow2 only. Multi-disk
// VMs and attached/readonly disk-1 images are refused for
// create/rollback. Rollback leaves the VM stopped; RAM state
// captured by savevm is not restored.

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub name: String,
    pub date: String,
    pub vm_clock: String,
}

/// Internal snapshots live in disk 0 and need qcow2. An attached
/// raw .img (the common SabaOS/TokiOS case) cannot hold them.
fn snapshot_disk(id: u32) -> Result<(PathBuf, bool), String> {
    let data_dir = data_dir();
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    if is_fmtowns(&def.arch) || is_retro(&def.arch) {
        return Ok((disk_file_path(&data_dir, &def, 0), false));
    }
    let disk0 = def
        .disks
        .first()
        .cloned()
        .unwrap_or_else(|| DiskDef::own(1, "virtio"));
    let qcow2 = !disk0.is_attached() || disk0.format == "qcow2";
    Ok((disk_file_path(&data_dir, &def, 0), qcow2))
}

pub fn list_snapshots(id: u32) -> Result<Vec<Snapshot>, String> {
    let (path, qcow2) = snapshot_disk(id)?;
    if !qcow2 {
        return Ok(Vec::new());
    }
    let text = if is_running(id) {
        hmp(id, "info snapshots")?
    } else {
        qemu_img(&[
            "snapshot".into(),
            "-l".into(),
            path.to_string_lossy().into_owned(),
        ])?
    };
    Ok(parse_snapshot_list(&text))
}

/// Parse `qemu-img snapshot -l` / HMP `info snapshots` output:
/// ID  TAG  VM_SIZE  DATE  VM_CLOCK  ICOUNT
pub fn parse_snapshot_list(text: &str) -> Vec<Snapshot> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 6
            && fields[1] != "TAG"
            && (fields[0] == "--" || fields[0].chars().all(|c| c.is_ascii_digit()))
        {
            out.push(Snapshot {
                name: fields[1].to_string(),
                date: format!("{} {}", fields[3], fields[4]),
                vm_clock: fields.get(5).unwrap_or(&"").to_string(),
            });
        }
    }
    out
}

/// Snapshot scope guard: internal snapshots cover disk 1 only.
/// Multi-disk VMs and attached/readonly disk-1 images are
/// refused rather than silently producing a partial snapshot
/// whose rollback would desync the other disks.
fn snapshot_scope_check(id: u32, allow_delete: bool) -> Result<(PathBuf, bool), String> {
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    if is_fmtowns(&def.arch) || is_retro(&def.arch) {
        return Err(format!(
            "{}では内部スナップショットは使えません（HDDがraw形式のため。バックアップを使ってください）",
            arch_label(&def.arch)
        ));
    }
    if def.disks.len() > 1 && !allow_delete {
        return Err(format!(
            "VM {id} はディスクが{}台あるためスナップショットを作成/復元できません（対象はディスク1のみで、他ディスクと不整合になります）",
            def.disks.len()
        ));
    }
    let disk0 = def
        .disks
        .first()
        .cloned()
        .unwrap_or_else(|| DiskDef::own(1, "virtio"));
    if disk0.is_attached() {
        return Err(
            "ディスク1が接続イメージのため内部スナップショットは使えません（ライブラリのファイルを書き換えないためです。コピーしてVM専用qcow2にすると使えます）"
                .into(),
        );
    }
    if disk0.readonly {
        return Err("ディスク1が読み取り専用のためスナップショットは使えません".into());
    }
    if disk0.bus == "none" {
        return Err(format!(
            "{}にはディスクが無いためスナップショットは使えません",
            arch_label(&def.arch)
        ));
    }
    snapshot_disk(id)
}

pub fn create_snapshot(id: u32, name: &str) -> Result<String, String> {
    let _guard = claim_vm(id, "snapshot")?;
    if !valid_snapshot_name(name) {
        return Err("スナップショット名は英数字・-・_のみ64文字以内です".into());
    }
    let (snap_path, snap_qcow2) = snapshot_scope_check(id, false)?;
    if !snap_qcow2 {
        return Err("ディスク1がqcow2ではないため内部スナップショットは使えません".into());
    }
    if list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!("スナップショット {name} は既にあります"));
    }
    if is_running(id) {
        // Preserve the prior run state: a VM the operator had
        // paused stays paused; a running VM is paused only for
        // the savevm and resumed after.
        let was_paused = vm_qmp_status(id).as_deref() == Some("paused");
        if !was_paused {
            qmp_timeout(id, "{\"execute\":\"stop\"}", Duration::from_secs(10))?;
        }
        let result = hmp(id, &format!("savevm {name}"));
        if !was_paused {
            let _ = qmp_timeout(id, "{\"execute\":\"cont\"}", Duration::from_secs(10));
        }
        let out = result?;
        if out.to_lowercase().contains("error") {
            return Err(format!("スナップショット作成失敗: {}", out.trim()));
        }
    } else {
        qemu_img(&[
            "snapshot".into(),
            "-c".into(),
            name.to_string(),
            snap_path.to_string_lossy().into_owned(),
        ])?;
    }
    // Verify it really exists before reporting success.
    if !list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!(
            "スナップショット {name} の作成を確認できませんでした"
        ));
    }
    crate::sys::sync_disks();
    Ok(format!(
        "VM {id}のスナップショット {name} を作成しました（対象はディスク1のみ。復元時はVM停止状態になり、RAM状態は復元されません）"
    ))
}

pub fn rollback_snapshot(id: u32, name: &str) -> Result<String, String> {
    let _guard = claim_vm(id, "snapshot")?;
    if !valid_snapshot_name(name) {
        return Err("スナップショット名が不正です".into());
    }
    let (snap_path, _qcow2) = snapshot_scope_check(id, false)?;
    if !list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!("スナップショット {name} がありません"));
    }
    if is_running(id) {
        // Rolling back under a running guest would desync RAM
        // from disk; stop first, roll back offline, and leave
        // the VM stopped (RAM state is NOT restored).
        force_stop_vm_inner(id)?;
    }
    qemu_img(&[
        "snapshot".into(),
        "-a".into(),
        name.to_string(),
        snap_path.to_string_lossy().into_owned(),
    ])?;
    if !list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!(
            "スナップショット {name} の復元を確認できませんでした"
        ));
    }
    crate::sys::sync_disks();
    Ok(format!(
        "VM {id}のディスク1をスナップショット {name} に戻しました（VMは停止状態です。RAM状態は復元されません）"
    ))
}

pub fn delete_snapshot(id: u32, name: &str) -> Result<String, String> {
    let _guard = claim_vm(id, "snapshot")?;
    if !valid_snapshot_name(name) {
        return Err("スナップショット名が不正です".into());
    }
    // Deleting a disk-1 snapshot of a multi-disk VM is allowed
    // (cleanup), but attached images are never modified.
    let (snap_path, _qcow2) = snapshot_scope_check(id, true)?;
    if !list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!("スナップショット {name} がありません"));
    }
    if is_running(id) {
        let out = hmp(id, &format!("delvm {name}"))?;
        if out.to_lowercase().contains("error") {
            return Err(format!("スナップショット削除失敗: {}", out.trim()));
        }
    } else {
        qemu_img(&[
            "snapshot".into(),
            "-d".into(),
            name.to_string(),
            snap_path.to_string_lossy().into_owned(),
        ])?;
    }
    if list_snapshots(id)?.iter().any(|s| s.name == name) {
        return Err(format!(
            "スナップショット {name} の削除を確認できませんでした"
        ));
    }
    crate::sys::sync_disks();
    Ok(format!("VM {id}のスナップショット {name} を削除しました"))
}

// ---------------------------------------------- templates / media ----

/// Import an uploaded disk image as a template (converted to qcow2).
pub fn import_template(slug: &str, name: &str, uploaded: &Path) -> Result<TemplateDef, String> {
    let _guard = claim_key(&format!("template:{slug}"))?;
    let data_dir = data_dir();
    if !valid_slug(slug) {
        return Err("テンプレートIDは小文字英数字・-・_のみ48文字以内です".into());
    }
    if !valid_vm_name(name) {
        return Err("テンプレート名が不正です".into());
    }
    {
        let mgr = manager().lock().unwrap();
        if mgr.config.templates.iter().any(|t| t.slug == slug) {
            return Err(format!("テンプレート {slug} は既にあります"));
        }
    }
    let size = std::fs::metadata(uploaded).map(|m| m.len()).unwrap_or(0);
    if size == 0 {
        return Err("アップロード画像が0バイトです".into());
    }
    let (_format, virtual_bytes, backing) = image_info_full(uploaded)
        .map_err(|e| format!("アップロード画像を読めません（raw/qcow2/vmdk等）: {e}"))?;
    if let Some(backing) = backing {
        return Err(format!(
            "バッキングファイル（{backing}）に依存するイメージはテンプレートにできません"
        ));
    }
    if _format == "qcow2" {
        run_tool_timeout(
            &qemu_img_binary(),
            &["check".into(), uploaded.to_string_lossy().into_owned()],
            Duration::from_secs(300),
        )
        .map_err(|e| format!("qemu-img check に失敗しました: {e}"))?;
    }
    let file = format!("{slug}.qcow2");
    let dest = data_dir.join("templates").join(&file);
    if dest.exists() {
        return Err(format!("テンプレートファイル {file} は既にあります"));
    }
    qemu_img(&[
        "convert".into(),
        "-O".into(),
        "qcow2".into(),
        uploaded.to_string_lossy().into_owned(),
        dest.to_string_lossy().into_owned(),
    ])?;
    let def = TemplateDef {
        slug: slug.to_string(),
        name: name.to_string(),
        file,
        virtual_gib: virtual_gib_ceil(virtual_bytes)?,
        created: crate::state::unix_now(),
    };
    let def_commit = def.clone();
    if let Err(e) = save_config_mutated(|cfg| {
        if cfg.templates.iter().any(|t| t.slug == def_commit.slug) {
            return Err(format!("テンプレート {} は既にあります", def_commit.slug));
        }
        cfg.templates.push(def_commit);
        Ok(())
    }) {
        // Roll back the converted file too: no orphan template.
        let _ = std::fs::remove_file(&dest);
        return Err(e);
    }
    crate::state::log_line(format!(
        "[vm] template {} ({}) imported",
        def.slug, def.name
    ));
    Ok(def)
}

pub fn delete_template(slug: &str) -> Result<String, String> {
    let _guard = claim_key(&format!("template:{slug}"))?;
    if !valid_slug(slug) {
        return Err("テンプレートIDが不正です".into());
    }
    let data_dir = data_dir();
    let template = config_snapshot()
        .templates
        .into_iter()
        .find(|t| t.slug == slug)
        .ok_or_else(|| format!("テンプレート {slug} がありません"))?;
    save_config_mutated(|cfg| {
        let before = cfg.templates.len();
        cfg.templates.retain(|t| t.slug != slug);
        if cfg.templates.len() == before {
            return Err(format!("テンプレート {slug} がありません"));
        }
        Ok(())
    })?;
    // Canonical path under templates/ only.
    let _ = std::fs::remove_file(data_dir.join("templates").join(format!("{slug}.qcow2")));
    crate::sys::sync_disks();
    Ok(format!("テンプレート {} を削除しました", template.name))
}

#[derive(Clone, Debug)]
pub struct MediaFile {
    pub name: String,
    pub size_bytes: u64,
    pub kind: &'static str, // "iso" | "disk" | "floppy" | "kernel" | ""
}

pub fn list_iso() -> Vec<MediaFile> {
    list_media(&data_dir().join("iso"))
}

/// Whole media library: iso/ (.iso) + images/ (.img/.qcow2/.vmdk/
/// .raw), de-duplicated by name (images/ wins).
pub fn list_media_all() -> Vec<MediaFile> {
    let data_dir = data_dir();
    let mut out = list_media(&data_dir.join("images"));
    for m in list_media(&data_dir.join("iso"))
        .into_iter()
        .chain(list_media(&data_dir.join("roms")))
    {
        if !out.iter().any(|o| o.name == m.name) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Disk images only (.img/.qcow2/.vmdk/.raw), for hard-disk attach.
pub fn list_disk_images() -> Vec<MediaFile> {
    list_media_all()
        .into_iter()
        .filter(|m| m.kind == "disk")
        .collect()
}

fn list_media(dir: &Path) -> Vec<MediaFile> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    out.push(MediaFile {
                        kind: media_kind(&name),
                        name,
                        size_bytes: meta.len(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Which VMs use a media file (CD/DVD or attached hard disk)?
pub fn media_users(name: &str) -> Vec<u32> {
    config_snapshot()
        .vms
        .iter()
        .filter(|v| {
            v.cdroms.iter().any(|c| c == name)
                || v.disks.iter().any(|d| d.source == name)
                || v.kernel == name
                || v.initrd == name
                || v.towns_rom == name
                || v.retro_cart == name
                || v.floppies.iter().any(|f| f.image == name)
        })
        .map(|v| v.id)
        .collect()
}

pub fn delete_media(name: &str) -> Result<String, String> {
    if !valid_media_filename(name) {
        return Err("ファイル名が不正です".into());
    }
    let _guard = claim_key(&format!("media:{name}"))?;
    // A VM being created/edited/started with this image counts
    // as a user even before its config is committed.
    for vm in config_snapshot().vms {
        if transitional_op(vm.id).is_some()
            && (vm.cdroms.iter().any(|c| c == name)
                || vm.disks.iter().any(|d| d.source == name)
                || vm.kernel == name
                || vm.initrd == name
                || vm.towns_rom == name
                || vm.retro_cart == name
                || vm.floppies.iter().any(|f| f.image == name))
        {
            return Err(format!("イメージ {name} はVM {}の処理で使用中です", vm.id));
        }
    }
    let users = media_users(name);
    if !users.is_empty() {
        return Err(format!(
            "イメージ {name} はVM {}が使用中です（先に取り外してください）",
            users
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let data_dir = data_dir();
    let path =
        media_path(&data_dir, name).ok_or_else(|| format!("イメージ {name} がありません"))?;
    std::fs::remove_file(&path).map_err(|e| format!("イメージ削除失敗: {e}"))?;
    crate::sys::sync_disks();
    Ok(format!("イメージ {name} を削除しました"))
}

pub fn delete_iso(name: &str) -> Result<String, String> {
    delete_media(name)
}

// ------------------------------------- host devices / floppy ----

#[derive(Clone, Debug)]
pub struct SerialDevice {
    pub path: String, // /dev/ttyUSB0
    pub label: String,
}

/// Enumerate host serial devices: onboard RS-232C (/dev/ttyS*),
/// USB-serial (/dev/ttyUSB*, FTDI/CP210x/CH341/PL2303) and
/// CDC-ACM (/dev/ttyACM*), with USB product names from sysfs when
/// readable.
pub fn list_serial_devices() -> Vec<SerialDevice> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/dev") else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            ["ttyS", "ttyUSB", "ttyACM"].iter().any(|p| {
                n.strip_prefix(p)
                    .map(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or(false)
            })
        })
        .collect();
    names.sort();
    for name in names {
        let path = format!("/dev/{name}");
        // /sys/class/tty/<name>/device points at the USB interface
        // (or platform device); its parent carries product strings.
        let mut label = String::new();
        let dev_link = format!("/sys/class/tty/{name}/device");
        if let Ok(real) = std::fs::canonicalize(&dev_link) {
            for dir in [
                real.clone(),
                real.parent().map(|p| p.to_path_buf()).unwrap_or_default(),
            ] {
                let product = std::fs::read_to_string(dir.join("product"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let manufacturer = std::fs::read_to_string(dir.join("manufacturer"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                if !product.is_empty() {
                    label = if manufacturer.is_empty() {
                        product
                    } else {
                        format!("{manufacturer} {product}")
                    };
                    break;
                }
            }
            if label.is_empty() {
                if let Ok(uevent) = std::fs::read_to_string(real.join("uevent")) {
                    for line in uevent.lines() {
                        if let Some(v) = line.strip_prefix("PRODUCT=") {
                            let parts: Vec<&str> = v.split('/').collect();
                            if parts.len() >= 2 {
                                label = format!(
                                    "USB {:0>4}:{:0>4}",
                                    parts[0].to_lowercase(),
                                    parts[1].to_lowercase()
                                );
                            }
                        }
                    }
                }
            }
        }
        if label.is_empty() {
            label = if name.starts_with("ttyS") {
                "オンボードRS-232C".into()
            } else if name.starts_with("ttyACM") {
                "USB CDC-ACM".into()
            } else {
                "USBシリアル".into()
            };
        }
        out.push(SerialDevice { path, label });
    }
    out
}

#[derive(Clone, Debug)]
pub struct UsbDevice {
    pub vendor: String,  // "0403"
    pub product: String, // "6001"
    pub bus: u32,
    pub addr: u32,
    pub label: String,
}

impl UsbDevice {
    pub fn entry(&self) -> String {
        format!("{}:{}", self.vendor, self.product)
    }
}

/// Enumerate host USB devices from sysfs (for usb-host passthrough
/// selection). Root hubs are included but labeled as such.
pub fn list_usb_devices() -> Vec<UsbDevice> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for dir in dirs {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let vendor = read("idVendor").to_lowercase();
        let product = read("idProduct").to_lowercase();
        if vendor.is_empty() || product.is_empty() {
            continue; // interface entries have no idVendor
        }
        let bus: u32 = read("busnum").parse().unwrap_or(0);
        let addr: u32 = read("devnum").parse().unwrap_or(0);
        let product_name = read("product");
        let manufacturer = read("manufacturer");
        let label = if !product_name.is_empty() {
            if manufacturer.is_empty() {
                product_name
            } else {
                format!("{manufacturer} {product_name}")
            }
        } else {
            format!("USB {vendor}:{product}")
        };
        out.push(UsbDevice {
            vendor,
            product,
            bus,
            addr,
            label,
        });
    }
    out.sort_by_key(|d| (d.bus, d.addr));
    out
}

/// Card numbers present in /proc/asound/cards.
pub fn alsa_card_numbers() -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(cards) = std::fs::read_to_string("/proc/asound/cards") {
        for line in cards.lines() {
            if let Some((num, _)) = line.trim_start().split_once(' ') {
                if let Ok(n) = num.parse::<u32>() {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// Card number named by an ALSA device string (hw:1,0 / plughw:2),
/// or None for names that do not pin a card (default, ...).
pub fn alsa_device_card(device: &str) -> Option<u32> {
    let rest = device
        .strip_prefix("hw:")
        .or_else(|| device.strip_prefix("plughw:"))?;
    rest.split([',', ':']).next()?.parse().ok()
}

/// Strict ALSA device names we hand to QEMU: default, or
/// hw/plughw/dmix/dsnoop with a numeric card[,device]. Anything
/// else (option-string separators included) is rejected.
pub fn valid_alsa_device(device: &str) -> bool {
    if device == "default" {
        return true;
    }
    for prefix in ["hw:", "plughw:", "dmix:", "dsnoop:"] {
        if let Some(rest) = device.strip_prefix(prefix) {
            let mut parts = rest.split(',');
            let card = parts.next().unwrap_or("");
            let dev = parts.next();
            if parts.next().is_some() {
                return false;
            }
            let num =
                |t: &str| !t.is_empty() && t.len() <= 3 && t.chars().all(|c| c.is_ascii_digit());
            return num(card) && dev.map(num).unwrap_or(true);
        }
    }
    false
}

/// Host ALSA playback devices from /proc/asound (card list) plus
/// the always-present "default" (dmix) name when any card exists.
pub fn list_audio_devices() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(cards) = std::fs::read_to_string("/proc/asound/cards") {
        for line in cards.lines() {
            // " 0 [PCH            ]: HDA-Intel - HDA Intel PCH"
            let line = line.trim_start();
            if let Some((num, rest)) = line.split_once(' ') {
                if let Ok(n) = num.parse::<u32>() {
                    let name = rest
                        .split(':')
                        .nth(1)
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    out.push(if name.is_empty() {
                        format!("hw:{n},0")
                    } else {
                        format!("hw:{n},0（{name}）")
                    });
                }
            }
        }
    }
    if !out.is_empty() {
        out.insert(0, "default（ALSA既定・dmix）".into());
    }
    out
}

pub fn list_floppy() -> Vec<MediaFile> {
    list_media(&data_dir().join("floppy"))
}

/// Floppy image geometry by exact byte size.
pub fn floppy_size_label(bytes: u64) -> String {
    match bytes {
        737_280 => "720K".into(),
        1_228_800 => "1.2M".into(),
        1_474_560 => "1.44M".into(),
        2_949_120 => "2.88M".into(),
        _ => fmt_bytes(bytes),
    }
}

/// Create a blank, FAT12-formatted floppy image (720K / 1.2M /
/// 1.44M / 2.88M) in the floppy library.
pub fn create_blank_floppy(name: &str, size_kib: u32) -> Result<String, String> {
    if !valid_floppy_filename(name) {
        return Err(format!(
            "フロッピーイメージ名が不正です: {name}（空白・|・;・, は不可、.img/.ima/.vfd）"
        ));
    }
    let _guard = claim_key(&format!("floppy:{name}"))?;
    let image = fat12_image(size_kib)?;
    let dir = data_dir().join("floppy");
    std::fs::create_dir_all(&dir).map_err(|e| format!("floppyフォルダ作成失敗: {e}"))?;
    let path = dir.join(name);
    if path.exists() {
        return Err(format!("フロッピーイメージ {name} は既にあります"));
    }
    std::fs::write(&path, &image).map_err(|e| format!("フロッピーイメージ作成失敗: {e}"))?;
    crate::sys::sync_disks();
    Ok(format!(
        "フロッピーイメージ {name}（{}、FAT12フォーマット済み）を作成しました",
        floppy_size_label(image.len() as u64)
    ))
}

/// Minimal FAT12 formatter: boot sector with BPB, two FATs, empty
/// root directory. Geometries: 720K (80/2/9), 1.2M (80/2/15),
/// 1.44M (80/2/18), 2.88M (80/2/36).
pub fn fat12_image(size_kib: u32) -> Result<Vec<u8>, String> {
    let (sectors_per_track, root_entries, media, fat_sectors): (u16, u16, u8, u16) = match size_kib
    {
        720 => (9, 112, 0xF9, 3),
        1200 => (15, 224, 0xF9, 7),
        1440 => (18, 224, 0xF0, 9),
        2880 => (36, 240, 0xF0, 9),
        _ => return Err("フロッピー容量は 720 / 1200 / 1440 / 2880 KiB のどれかです".into()),
    };
    let total_sectors: u32 = size_kib * 2; // 512-byte sectors
    let mut img = vec![0u8; total_sectors as usize * 512];
    // Boot sector.
    img[0] = 0xEB;
    img[1] = 0x3C;
    img[2] = 0x90;
    img[3..11].copy_from_slice(b"YADOOS  ");
    let put16 = |img: &mut [u8], off: usize, v: u16| {
        img[off..off + 2].copy_from_slice(&v.to_le_bytes());
    };
    put16(&mut img, 11, 512); // bytes/sector
    img[13] = 1; // sectors/cluster
    put16(&mut img, 14, 1); // reserved sectors
    img[16] = 2; // FATs
    put16(&mut img, 17, root_entries);
    put16(&mut img, 19, total_sectors as u16);
    img[21] = media;
    put16(&mut img, 22, fat_sectors);
    put16(&mut img, 24, sectors_per_track);
    put16(&mut img, 26, 2); // heads
    img[36] = 0; // drive number
    img[38] = 0x29; // extended boot signature
    img[39..43].copy_from_slice(&0x5941_444Fu32.to_le_bytes()); // volume id "YADO"
    img[43..54].copy_from_slice(b"NO NAME    ");
    img[54..62].copy_from_slice(b"FAT12   ");
    img[510] = 0x55;
    img[511] = 0xAA;
    // Both FATs start with media byte + reserved entries.
    for fat in 0..2usize {
        let base = (1 + fat * fat_sectors as usize) * 512;
        img[base] = media;
        img[base + 1] = 0xFF;
        img[base + 2] = 0xFF;
    }
    Ok(img)
}

pub fn delete_floppy(name: &str) -> Result<String, String> {
    if !valid_floppy_filename(name) {
        return Err("ファイル名が不正です".into());
    }
    let _guard = claim_key(&format!("floppy:{name}"))?;
    let cfg = config_snapshot();
    if cfg
        .vms
        .iter()
        .any(|v| v.floppies.iter().any(|f| f.image == name))
    {
        return Err(format!("フロッピーイメージ {name} はVMが使用中です"));
    }
    let path = data_dir().join("floppy").join(name);
    std::fs::remove_file(&path).map_err(|e| format!("フロッピー削除失敗: {e}"))?;
    crate::sys::sync_disks();
    Ok(format!("フロッピーイメージ {name} を削除しました"))
}

/// Change/eject floppy media. Works while the VM is running (HMP
/// change/eject on fd<unit>) and persists the new media in the VM
/// definition. image="" ejects.
pub fn change_floppy(id: u32, unit: usize, image: &str) -> Result<String, String> {
    let max_unit = if get_vm(id).map(|d| d.arch == "x68000").unwrap_or(false) {
        3
    } else {
        1
    };
    if unit > max_unit {
        return Err(format!(
            "フロッピーユニットは0〜{max_unit}です"
        ));
    }
    if !image.is_empty() {
        if !valid_floppy_filename(image) {
            return Err(format!("フロッピーイメージ名が不正です: {image}"));
        }
        let path = floppy_path(&data_dir(), image)
            .ok_or_else(|| format!("フロッピーイメージ {image} がありません"))?;
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if !valid_floppy_image(image, size) {
            return Err(format!(
                "フロッピーイメージ {image} のサイズが標準ジオメトリではありません（{size}バイト。720K/1.2M/1232K/1.44M/2.88M、.d88等は8MiBまで）"
            ));
        }
    }
    if is_mame_bridge_running(id) || is_pc98_running(id) {
        return Err("レトロ機稼働中のフロッピー交換は未対応です（停止してから設定で交換してください）".into());
    }
    let _guard = claim_vm(id, "floppy")?;
    let running = is_running(id);
    // The same image in two drives fights over QEMU's image lock;
    // reject with a clear message instead of a lock error.
    if !image.is_empty() {
        let cfg = config_snapshot();
        for vm in &cfg.vms {
            for (i, floppy) in vm.floppies.iter().enumerate() {
                if floppy.image == image
                    && !(vm.id == id && i == unit)
                    && (vm.id == id || is_running(vm.id))
                {
                    return Err(format!(
                        "フロッピーイメージ {image} はVM {}の{}で使用中です",
                        vm.id,
                        if i == 0 { "A:" } else { "B:" }
                    ));
                }
            }
        }
    }
    let previous = get_vm(id)
        .and_then(|d| d.floppies.get(unit).map(|f| f.image.clone()))
        .unwrap_or_default();
    save_config_mutated(|cfg| {
        let def = cfg
            .vms
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("VM {id}がありません"))?;
        while def.floppies.len() <= unit {
            def.floppies.push(FloppyDef {
                image: String::new(),
                write_protect: false,
            });
        }
        def.floppies[unit].image = image.to_string();
        Ok(())
    })?;
    if running {
        let cmd = if image.is_empty() {
            format!("eject fd{unit}")
        } else {
            format!(
                "change fd{unit} {}",
                hmp_quote(&data_dir().join("floppy").join(image).to_string_lossy())
            )
        };
        let result = hmp(id, &cmd).and_then(|out| {
            if out.to_lowercase().contains("error") {
                Err(format!("フロッピー交換失敗: {}", out.trim()))
            } else {
                Ok(out)
            }
        });
        if let Err(e) = result {
            // Roll the persisted definition back to match reality.
            let _ = save_config_mutated(|cfg| {
                if let Some(def) = cfg.vms.iter_mut().find(|v| v.id == id) {
                    if let Some(floppy) = def.floppies.get_mut(unit) {
                        floppy.image = previous.clone();
                    }
                }
                Ok(())
            });
            return Err(e);
        }
    }
    Ok(if image.is_empty() {
        format!(
            "VM {id}のフロッピー{}をイジェクトしました",
            if unit == 0 { "A:" } else { "B:" }
        )
    } else {
        format!(
            "VM {id}のフロッピー{}に {image} を入れました",
            if unit == 0 { "A:" } else { "B:" }
        )
    })
}


/// CD/DVD units presented to the guest. AHCI/IDE/SCSI: always
/// 2 (empty when no media configured) so media can be
/// hot-swapped while running, limited by free controller
/// ports.
pub fn cd_units(def: &VmDef) -> usize {
    if is_fmtowns(&def.arch) || matches!(def.arch.as_str(), "pc98" | "x68000") {
        return 1;
    }
    if def.arch == "msx" {
        return 0;
    }
    match cd_bus_for_arch(&def.arch) {
        "none" => 0,
        "scsi-legacy" => def.cdroms.len(),
        "ide" => {
            let ide = def.disks.iter().filter(|d| d.bus == "ide").count();
            let avail = 4usize.saturating_sub(ide);
            def.cdroms.len().max(2.min(avail))
        }
        "ahci" => {
            let sata = def.disks.iter().filter(|d| d.bus == "sata").count();
            let avail = 6usize.saturating_sub(sata);
            def.cdroms.len().max(2.min(avail))
        }
        _ => def.cdroms.len().max(2),
    }
}

/// Runtime CD media of a running VM (unit -> image name, "" =
/// empty); falls back to the definition when stopped.
pub fn cd_media(id: u32) -> Vec<String> {
    let mgr = manager().lock().unwrap();
    if let Some(media) = mgr.cd_media.get(&id) {
        return media.clone();
    }
    drop(mgr);
    get_vm(id).map(|d| d.cdroms).unwrap_or_default()
}

/// Quote a path for HMP: unquoted paths with spaces broke the
/// change command (and could smuggle extra HMP tokens).
fn hmp_quote(path: &str) -> String {
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Inserted file for a QMP block device, if any (query-block).
fn qmp_block_inserted_file(id: u32, device: &str) -> Option<Option<String>> {
    let ret = qmp_timeout(
        id,
        "{\"execute\":\"query-block\"}",
        Duration::from_secs(10),
    )
    .ok()?;
    if let Json::Arr(list) = &ret {
        for entry in list {
            if entry.get("device").and_then(|v| v.as_str()) == Some(device) {
                return Some(
                    entry
                        .get("inserted")
                        .and_then(|i| i.get("file"))
                        .and_then(|f| f.as_str())
                        .map(|s| s.to_string()),
                );
            }
        }
    }
    None
}

/// Virtual size of a QMP block device (query-block), if present.
fn qmp_block_virtual_size(id: u32, device: &str) -> Option<u64> {
    let ret = qmp_timeout(
        id,
        "{\"execute\":\"query-block\"}",
        Duration::from_secs(10),
    )
    .ok()?;
    if let Json::Arr(list) = &ret {
        for entry in list {
            if entry.get("device").and_then(|v| v.as_str()) == Some(device) {
                let inserted = entry.get("inserted")?;
                return inserted
                    .get("image")
                    .and_then(|i| i.get("virtual-size"))
                    .and_then(|v| v.as_f64())
                    .or_else(|| {
                        inserted.get("virtual-size").and_then(|v| v.as_f64())
                    })
                    .map(|v| v as u64);
            }
        }
    }
    None
}

/// HMP change/eject on cd<unit>, forcing the tray when the
/// guest has the media mounted/locked. A plain change/eject
/// fails with "Device 'cd0' is locked..." whenever the guest
/// mounted the boot/install media (verified with Alpine on
/// scsi-cd: /dev/sr0 mounted as boot media), which made
/// running swaps impossible in exactly the installer case
/// they are for. The user explicitly requested the swap, so
/// eject -f (tray force-open) then change, like pulling a
/// real disc; the guest sees a media-change event.
fn hmp_cd_swap(id: u32, unit: usize, path: Option<&Path>) -> Result<(), String> {
    let cmd = match path {
        None => format!("eject cd{unit}"),
        Some(p) => format!("change cd{unit} {}", hmp_quote(&p.to_string_lossy())),
    };
    let out = hmp(id, &cmd)?;
    if !out.to_lowercase().contains("error") {
        return Ok(());
    }
    if !out.to_lowercase().contains("locked") {
        return Err(format!("CD交換失敗: {}", out.trim()));
    }
    crate::state::log_line(format!(
        "[vm] VM {id} CD{unit} is locked by the guest (mounted); forcing tray open for the requested swap"
    ));
    let out = hmp(id, &format!("eject -f cd{unit}"))?;
    if out.to_lowercase().contains("error") {
        return Err(format!("CD交換失敗（強制イジェクト）: {}", out.trim()));
    }
    if let Some(p) = path {
        let cmd = format!("change cd{unit} {}", hmp_quote(&p.to_string_lossy()));
        let out = hmp(id, &cmd)?;
        if out.to_lowercase().contains("error") {
            return Err(format!("CD交換失敗: {}", out.trim()));
        }
    }
    Ok(())
}

/// Change/eject CD/DVD media, running or stopped (v0.5.0).
/// Running: QMP/HMP change/eject on cd<unit>; a unit that did
/// not exist at start is hot-added (blockdev-add + device_add on
/// the AHCI controller, adding the controller first if needed).
/// The definition is persisted to match. image="" ejects.
pub fn change_cd(id: u32, unit: usize, image: &str) -> Result<String, String> {
    if unit > 1 {
        return Err("CD/DVDユニットは0か1です".into());
    }
    if is_mame_bridge_running(id) || is_pc98_running(id) {
        return Err("レトロ機稼働中のCD交換は未対応です（停止してから設定で交換してください）".into());
    }
    let data_dir = data_dir();
    if !image.is_empty() {
        if !valid_media_filename(image) || !matches!(media_kind(image), "iso" | "disk") {
            return Err(format!("CD/DVDイメージ名が不正です: {image}"));
        }
        if media_path(&data_dir, image).is_none() {
            return Err(format!("イメージ {image} がありません"));
        }
    }
    let _guard = claim_vm(id, "cd")?;
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    if cd_bus_for_arch(&def.arch) == "none" {
        return Err(format!(
            "{}にはCD/DVDを接続するバスがありません（カーネル直接起動のみです）",
            arch_label(&def.arch)
        ));
    }
    let running = is_running(id);
    let previous = cd_media(id).get(unit).cloned().unwrap_or_default();
    // Claim old + new media so delete_media cannot race the swap.
    let mut _media_guards = Vec::new();
    for name in [previous.as_str(), image] {
        if !name.is_empty()
            && !_media_guards
                .iter()
                .any(|g: &KeyGuard| g.key == format!("media:{name}"))
        {
            _media_guards.push(claim_key(&format!("media:{name}"))?);
        }
    }
    // Validate the candidate definition before touching the
    // running guest, so a persist-time validation failure cannot
    // leave runtime and config disagreeing.
    {
        let mut candidate = def.clone();
        while candidate.cdroms.len() <= unit {
            candidate.cdroms.push(String::new());
        }
        candidate.cdroms[unit] = image.to_string();
        candidate.normalize();
        validate_vm(&candidate, &config_snapshot(), Some(id))?;
    }
    if running {
        let existed = unit < cd_units(&def)
            || manager()
                .lock()
                .unwrap()
                .cd_media
                .get(&id)
                .map(|m| unit < m.len())
                .unwrap_or(false);
        if existed {
            let path = if image.is_empty() {
                None
            } else {
                Some(media_path(&data_dir, image).unwrap())
            };
            hmp_cd_swap(id, unit, path.as_deref())?;
            // Verify against query-block: HMP success text alone
            // is not proof the media actually changed.
            if let Some(inserted) = qmp_block_inserted_file(id, &format!("cd{unit}")) {
                let ok = if image.is_empty() {
                    inserted.is_none()
                } else {
                    inserted
                        .as_deref()
                        .map(|f| f.ends_with(image))
                        .unwrap_or(false)
                };
                if !ok {
                    return Err(format!(
                        "CD交換を確認できませんでした（現在: {}）",
                        inserted.unwrap_or_else(|| "空".into())
                    ));
                }
            }
        } else if !image.is_empty() {
            // Hot-add a new CD drive. AHCI unit = sata disks +
            // existing CD units (same numbering as start args).
            let sata = def.disks.iter().filter(|d| d.bus == "sata").count();
            let ahci_unit = sata + unit;
            if ahci_unit > 5 {
                return Err("AHCIポートが不足しています（SATA+CD合計6台まで）".into());
            }
            let path = media_path(&data_dir, image).unwrap();
            let format = match media_kind(image) {
                "disk" if image.to_lowercase().ends_with(".qcow2") => "qcow2",
                "disk" if image.to_lowercase().ends_with(".vmdk") => "vmdk",
                _ => "raw",
            };
            // Controller may not exist yet (no SATA/CD at start).
            let _ = qmp_timeout(
                id,
                "{\"execute\":\"device_add\",\"arguments\":{\"driver\":\"ahci\",\"id\":\"ahci0\"}}",
                Duration::from_secs(10),
            );
            let add_file = format!(
                "{{\"execute\":\"blockdev-add\",\"arguments\":{{\"driver\":\"file\",\"node-name\":\"cd{unit}-file\",\"filename\":{},\"read-only\":true}}}}",
                json::quoted(&path.to_string_lossy())
            );
            qmp_timeout(id, &add_file, Duration::from_secs(10))?;
            let add_fmt = format!(
                "{{\"execute\":\"blockdev-add\",\"arguments\":{{\"driver\":\"{format}\",\"node-name\":\"cd{unit}\",\"file\":\"cd{unit}-file\",\"read-only\":true}}}}"
            );
            if let Err(e) = qmp_timeout(id, &add_fmt, Duration::from_secs(10)) {
                let _ = qmp_timeout(
                    id,
                    &format!(
                        "{{\"execute\":\"blockdev-del\",\"arguments\":{{\"node-name\":\"cd{unit}-file\"}}}}"
                    ),
                    Duration::from_secs(10),
                );
                return Err(format!("CD追加失敗: {e}"));
            }
            let add_dev = format!(
                "{{\"execute\":\"device_add\",\"arguments\":{{\"driver\":\"ide-cd\",\"drive\":\"cd{unit}\",\"id\":\"cd{unit}-dev\",\"bus\":\"ahci0.{ahci_unit}\"}}}}"
            );
            if let Err(e) = qmp_timeout(id, &add_dev, Duration::from_secs(10)) {
                let _ = qmp_timeout(
                    id,
                    &format!(
                        "{{\"execute\":\"blockdev-del\",\"arguments\":{{\"node-name\":\"cd{unit}\"}}}}"
                    ),
                    Duration::from_secs(10),
                );
                let _ = qmp_timeout(
                    id,
                    &format!(
                        "{{\"execute\":\"blockdev-del\",\"arguments\":{{\"node-name\":\"cd{unit}-file\"}}}}"
                    ),
                    Duration::from_secs(10),
                );
                return Err(format!("CD追加失敗: {e}"));
            }
        }
    }
    // Persist definition + runtime state to match reality.
    let persist = save_config_mutated(|cfg| {
        let def = cfg
            .vms
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("VM {id}がありません"))?;
        while def.cdroms.len() <= unit {
            def.cdroms.push(String::new());
        }
        def.cdroms[unit] = image.to_string();
        // Keep empty slots: ejecting unit1 must not renumber unit0
        // media on reload (audit C-M3).
        def.normalize();
        Ok(())
    });
    if let Err(e) = persist {
        // Best-effort runtime rollback to the previous media.
        if running {
            let path = if previous.is_empty() {
                None
            } else {
                media_path(&data_dir, &previous)
            };
            let _ = hmp_cd_swap(id, unit, path.as_deref());
        }
        return Err(format!(
            "CD交換の設定保存に失敗したため元に戻しました: {e}"
        ));
    }
    if running {
        let mut mgr = manager().lock().unwrap();
        let media = mgr.cd_media.entry(id).or_default();
        while media.len() <= unit {
            media.push(String::new());
        }
        media[unit] = image.to_string();
    }
    crate::state::log_line(format!(
        "[vm] VM {id} CD{unit} {}",
        if image.is_empty() {
            "ejected".to_string()
        } else {
            format!("-> {image}")
        }
    ));
    Ok(if image.is_empty() {
        format!("VM {id}のCD/DVD{}をイジェクトしました", unit + 1)
    } else {
        format!("VM {id}のCD/DVD{}に {image} を入れました", unit + 1)
    })
}

/// Grow a disk (v0.5.0). Running virtio/scsi disks resize online
/// via QMP block_resize; stopped disks via qemu-img resize.
/// IDE/SATA online and any shrink are refused honestly.
pub fn grow_disk(id: u32, index: usize, new_gib: u32) -> Result<String, String> {
    let _guard = claim_vm(id, "disk-grow")?;
    let def = get_vm(id).ok_or_else(|| format!("VM {id}がありません"))?;
    let disk = def
        .disks
        .get(index)
        .ok_or_else(|| format!("ディスク{}がありません", index + 1))?;
    if new_gib <= disk.size_gib {
        return Err(format!(
            "拡張先は現在（{}GiB）より大きくしてください（縮小はできません）",
            disk.size_gib
        ));
    }
    if new_gib > 4096 {
        return Err("ディスク容量は4096GiBまでです".into());
    }
    if disk.readonly {
        return Err("読み取り専用ディスクは拡張できません".into());
    }
    if disk.is_attached() {
        // Growing the shared library image in place would change
        // it for every VM/template using it (audit A-M8).
        return Err(format!(
            "接続済みイメージ {} はその場で拡張できません。VM設定で「コピーして専用ディスクにする」を選んでから拡張してください",
            disk.source
        ));
    }
    let running = is_running(id);
    if running && (is_mame_bridge(&def.arch) || def.arch == "pc98") {
        return Err("レトロ機稼働中のHDD拡張は未対応です（停止してから拡張してください）".into());
    }
    // Check the ACTUAL virtual size, not just size_gib in the
    // config: if they disagree (manual resize, restored disk),
    // trusting the config could shrink/truncate (audit A-M8).
    let actual_bytes = if running {
        qmp_block_virtual_size(id, &format!("hd{index}"))
    } else {
        let path = disk_file_path(&data_dir(), &def, index);
        image_info(&path).ok().map(|(_, v)| v)
    };
    if let Some(actual) = actual_bytes {
        let new_bytes = new_gib as u64 * 1024 * 1024 * 1024;
        if new_bytes <= actual {
            return Err(format!(
                "ディスク{}の実際の仮想容量は{}です。拡張先はそれより大きくしてください（縮小はできません）",
                index + 1,
                fmt_bytes(actual)
            ));
        }
    }
    if running {
        if !matches!(disk.bus.as_str(), "virtio" | "scsi") {
            return Err(format!(
                "{}バスのオンライン拡張は未対応です（virtio/scsiのみ。停止してから拡張してください）",
                disk.bus
            ));
        }
        let bytes = new_gib as u64 * 1024 * 1024 * 1024;
        let cmd = format!(
            "{{\"execute\":\"block_resize\",\"arguments\":{{\"node-name\":\"hd{index}\",\"size\":{bytes}}}}}"
        );
        qmp_timeout(id, &cmd, Duration::from_secs(30))
            .map_err(|e| format!("オンライン拡張失敗: {e}"))?;
    } else if raw_own_disk(&def.arch) {
        let path = disk_file_path(&data_dir(), &def, index);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|e| format!("HDD拡大失敗: {e}"))?;
        f.set_len(new_gib as u64 * 1024 * 1024 * 1024)
            .map_err(|e| format!("HDD拡大失敗: {e}"))?;
    } else {
        let path = disk_file_path(&data_dir(), &def, index);
        qemu_img(&[
            "resize".into(),
            path.to_string_lossy().into_owned(),
            format!("{new_gib}G"),
        ])
        .map_err(|e| format!("ディスク拡張失敗: {e}"))?;
    }
    save_config_mutated(|cfg| {
        let def = cfg
            .vms
            .iter_mut()
            .find(|v| v.id == id)
            .ok_or_else(|| format!("VM {id}がありません"))?;
        if let Some(d) = def.disks.get_mut(index) {
            d.size_gib = new_gib;
        }
        def.normalize();
        Ok(())
    })?;
    crate::sys::sync_disks();
    Ok(format!(
        "VM {id}のディスク{}を{}GiBに拡張しました{}",
        index + 1,
        new_gib,
        if running {
            "（ゲスト側でパーティション/FSの拡張が必要です）"
        } else {
            ""
        }
    ))
}

// ------------------------------------------------------- host info ----

#[derive(Clone, Debug, Default)]
pub struct HostInfo {
    pub cpu_model: String,
    pub cpu_count: usize,
    pub load1: f64,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub data_total_bytes: u64,
    pub data_free_bytes: u64,
    pub accel: String,
    pub qemu_version: String,
    pub uptime_secs: i64,
    pub audio_devices: Vec<String>,
    pub serial_devices: Vec<SerialDevice>,
    pub usb_devices: Vec<UsbDevice>,
}

pub fn host_info() -> HostInfo {
    let mut info = HostInfo {
        accel: accel_available().to_string(),
        uptime_secs: crate::state::unix_now() - crate::state::shared().booted_unix,
        ..Default::default()
    };
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        info.cpu_count = cpuinfo.matches("\nprocessor").count()
            + if cpuinfo.starts_with("processor") {
                1
            } else {
                0
            };
        for line in cpuinfo.lines() {
            if let Some(model) = line.strip_prefix("model name") {
                info.cpu_model = model
                    .trim_start_matches([' ', '\t', ':'])
                    .trim()
                    .to_string();
                break;
            }
        }
    }
    if let Ok(load) = std::fs::read_to_string("/proc/loadavg") {
        info.load1 = load
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
    }
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines() {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("MemTotal:"), Some(v)) => {
                    info.mem_total_mib = v.parse::<u64>().unwrap_or(0) / 1024
                }
                (Some("MemAvailable:"), Some(v)) => {
                    info.mem_available_mib = v.parse::<u64>().unwrap_or(0) / 1024
                }
                _ => {}
            }
        }
    }
    let (total, free) = statvfs_bytes(&data_dir());
    info.data_total_bytes = total;
    info.data_free_bytes = free;
    info.qemu_version = qemu_version();
    info.audio_devices = list_audio_devices();
    info.serial_devices = list_serial_devices();
    info.usb_devices = list_usb_devices();
    info
}

fn qemu_version() -> String {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION
        .get_or_init(|| {
            run_tool_timeout(
                &qemu_binary(),
                &["--version".to_string()],
                Duration::from_secs(10),
            )
            .map(|out| out.lines().next().unwrap_or("").trim().to_string())
            .unwrap_or_else(|_| "QEMUが見つかりません".to_string())
        })
        .clone()
}

/// Free bytes on the data partition (statvfs f_bavail). Upload
/// prechecks use this so a live-mode tmpfs is never overfilled.
pub fn data_free_bytes() -> u64 {
    statvfs_bytes(&data_dir()).1
}

pub fn statvfs_free_bytes(path: &Path) -> u64 {
    statvfs_bytes(path).1
}

fn statvfs_bytes(path: &Path) -> (u64, u64) {
    #[repr(C)]
    struct Statvfs {
        f_bsize: u64,
        f_frsize: u64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: u64,
        f_flag: u64,
        f_namemax: u64,
        f_spare: [i32; 6],
    }
    extern "C" {
        fn statvfs(path: *const u8, buf: *mut Statvfs) -> i32;
    }
    let cpath = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(p) => p,
        Err(_) => return (0, 0),
    };
    let mut buf = Statvfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
        f_spare: [0; 6],
    };
    let rc = unsafe { statvfs(cpath.as_ptr() as *const u8, &mut buf) };
    if rc != 0 {
        return (0, 0);
    }
    (buf.f_blocks * buf.f_frsize, buf.f_bavail * buf.f_frsize)
}

pub fn fmt_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.0} MiB", bytes as f64 / MIB)
    } else {
        format!("{bytes} B")
    }
}

// ------------------------------------------------- config export/import ----

pub fn export_config() -> String {
    // External-VNC passwords are stripped from exports: the
    // file is meant to be copied around, and QEMU needs the
    // plaintext only on this host. Import regenerates a fresh
    // password for external-VNC VMs (see import_config_except).
    let mut cfg = config_snapshot();
    let mut stripped = false;
    for vm in &mut cfg.vms {
        if !vm.vnc_password.is_empty() {
            vm.vnc_password.clear();
            stripped = true;
        }
        if !vm.spice_password.is_empty() {
            vm.spice_password.clear();
            stripped = true;
        }
    }
    // Notification secrets (webhook URL/auth, SMTP password)
    // are stripped like VNC passwords (v0.12.0). If that leaves
    // an enabled notify with no destination, disable it in the
    // export so the file still imports cleanly.
    // Peer API tokens (v0.13.0) never leave this host either.
    for peer in &mut cfg.host.peers {
        peer.token.clear();
    }
    let mut notify_stripped = false;
    {
        let n = &mut cfg.host.notify;
        if !n.webhook_url.is_empty() || !n.webhook_auth.is_empty() || !n.smtp_password.is_empty() {
            notify_stripped = true;
        }
        n.webhook_url.clear();
        n.webhook_auth.clear();
        n.smtp_password.clear();
        if n.enabled && !n.has_webhook() && !n.has_smtp() {
            n.enabled = false;
        }
    }
    let mut out = String::new();
    if stripped {
        out.push_str("# 注意: 外部VNCパスワードはエクスポートから除去されています。\n# インポート時に新しいパスワードが自動生成されます（VMページで再生成して確認してください）。\n# ユーザーアカウント（パスワードハッシュ含む）はエクスポートに含まれません。\n");
    }
    if notify_stripped {
        out.push_str("# 注意: 通知の秘密情報（Webhook URL/認証、SMTPパスワード）はエクスポートから除去されています。\n# インポート後に通知設定で再入力してください。\n");
    }
    // NOTIFY_SECRET_KEYS lines are removed entirely, not just
    // blanked, so an export never carries the key names with
    // placeholder values that look configured.
    for line in render_config(&cfg).lines() {
        let key = line.split('=').next().unwrap_or("");
        if crate::ops2::NOTIFY_SECRET_KEYS.contains(&key) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Import a declarative config. VMs/templates whose disks do not
/// exist on this host are kept in the config (they can be restored
/// by copying disks in) but reported in the summary. Running VMs
/// block the import.
pub fn import_config(text: &str) -> Result<String, String> {
    import_config_except(text, None)
}

/// import_config for a caller already holding a busy key
/// (config-backup restore holds "backup").
pub fn import_config_except(text: &str, exempt_busy: Option<&str>) -> Result<String, String> {
    let _maintenance = claim_maintenance_except("config-import", exempt_busy)?;
    let data_dir = data_dir();
    if statuses().iter().any(|s| s.running) {
        return Err("稼働中のVMがあるためインポートできません（全て停止してください）".into());
    }
    // Strict parse: any error (with line numbers) rejects the
    // whole import; nothing is defaulted silently. A malformed
    // VLAN in particular must never become untagged.
    let report = parse_config_report(text);
    if !report.errors.is_empty() {
        return Err(format!(
            "設定ファイルに{}件のエラーがあります:\n{}",
            report.errors.len(),
            report.errors.join("\n")
        ));
    }
    let mut cfg = report.config;
    crate::settings::validate(&cfg.host)?;
    // Exports strip external-VNC passwords; regenerate fresh
    // ones here so the imported VM is never LAN-exposed with an
    // empty/known password. The user reads the new password by
    // regenerating it once from the VM page.
    let mut vnc_regenerated = 0usize;
    for vm in &mut cfg.vms {
        if vm.vnc_external && vm.vnc_password.is_empty() {
            vm.vnc_password = generate_vnc_password();
            if vm.vnc_password.is_empty() {
                return Err("乱数を取得できないため外部VNCパスワードを生成できません".into());
            }
            vnc_regenerated += 1;
        }
        // SPICE passwords are stripped on export too (v0.13.0).
        if vm.spice_enabled && vm.spice_password.is_empty() {
            vm.spice_password = crate::spice::generate_spice_password();
            if vm.spice_password.is_empty() {
                return Err("乱数を取得できないためSPICEパスワードを生成できません".into());
            }
            vnc_regenerated += 1;
        }
    }
    for vm in &cfg.vms {
        validate_vm(vm, &cfg, Some(vm.id))?;
    }
    let mut missing = Vec::new();
    for vm in &cfg.vms {
        if (0..vm.disks.len()).any(|i| !disk_file_path(&data_dir, vm, i).exists()) {
            missing.push(format!("VM {}", vm.id));
        }
    }
    for t in &cfg.templates {
        if !data_dir
            .join("templates")
            .join(format!("{}.qcow2", t.slug))
            .exists()
        {
            missing.push(format!("テンプレート{}", t.slug));
        }
    }
    let bridges_note = if cfg.host.bridges != crate::settings::get().bridges {
        "（ブリッジ設定の変更は再起動後に適用されます）"
    } else {
        ""
    };
    let warnings_note = if report.warnings.is_empty() {
        String::new()
    } else {
        format!("（補完: {}）", report.warnings.join(" / "))
    };
    let summary = format!(
        "設定をインポートしました: VM {}台、テンプレート {}個{}{}{}",
        cfg.vms.len(),
        cfg.templates.len(),
        if missing.is_empty() {
            String::new()
        } else {
            format!("（ディスク未配置: {}）", missing.join(", "))
        },
        bridges_note,
        if vnc_regenerated > 0 {
            format!(
                "{warnings_note}（外部VNCパスワードを{vnc_regenerated}件再生成しました。VMページの「パスワード再生成」で新しいパスワードを確認してください）"
            )
        } else {
            warnings_note
        }
    );
    let host = cfg.host.clone();
    save_config_mutated(|live| {
        *live = cfg;
        Ok(())
    })?;
    // The live host settings must follow the import immediately,
    // not only after reboot.
    crate::settings::adopt(host.clone());
    crate::sys::set_hostname(&host.hostname);
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vncpasswd_matches_x11vnc_storepasswd() {
        // Reference: `x11vnc -storepasswd 424242` (0.9.17).
        let dir = std::env::temp_dir().join("yadoos-vncpasswd-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("passwd");
        write_vncpasswd(&path, "424242").unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            vec![0xc2, 0xdd, 0x1e, 0xda, 0xd9, 0x99, 0xad, 0x08]
        );
    }

    fn full_vm() -> VmDef {
        let mut vm = new_default(101, "SabaOS 本番");
        vm.ram_mib = 4096;
        vm.firmware = "uefi".into();
        vm.autostart = true;
        vm.created = 123;
        vm.cpu_model = "Haswell".into();
        vm.sockets = 2;
        vm.cores = 2;
        vm.threads = 2;
        vm.balloon = false;
        vm.disks = vec![
            DiskDef {
                size_gib: 32,
                bus: "sata".into(),
                cache: "none".into(),
                discard: false,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            },
            DiskDef {
                size_gib: 100,
                bus: "scsi".into(),
                cache: "unsafe".into(),
                discard: true,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            },
            DiskDef {
                size_gib: 8,
                bus: "ide".into(),
                cache: "writethrough".into(),
                discard: true,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            },
        ];
        vm.boot_disk = 1;
        vm.cdroms = vec!["alpine.iso".into(), "tools.iso".into()];
        vm.nics = vec![
            NicDef {
                model: "e1000".into(),
                mac: "52:54:00:12:34:56".into(),
                connected: true,
                forwards: vec![
                    Forward {
                        proto: "tcp".into(),
                        host_port: 18080,
                        guest_port: 80,
                    },
                    Forward {
                        proto: "udp".into(),
                        host_port: 10123,
                        guest_port: 123,
                    },
                ],
                ..NicDef::nat("virtio")
            },
            NicDef {
                model: "rtl8139".into(),
                mac: String::new(),
                connected: false,
                forwards: Vec::new(),
                ..NicDef::nat("virtio")
            },
        ];
        vm.video = "cirrus".into();
        vm.vram_mib = 64;
        vm.vnc_enabled = false;
        vm.sound = "hda".into();
        vm.usb = "ehci".into();
        vm.rtc_base = "localtime".into();
        vm.hpet = false;
        vm.boot_order = "cdrom,network,disk".into();
        vm.boot_menu = false;
        vm.boot_delay_secs = 5;
        vm.autostart_order = 3;
        vm.autostart_delay_secs = 30;
        vm.guest_os = "linux".into();
        vm.notes = "本番用 = 触るな #重要".into();
        vm.serials = vec![
            SerialDef {
                backend: "device".into(),
                target: "/dev/ttyUSB0".into(),
            },
            SerialDef {
                backend: "tcp-listen".into(),
                target: "127.0.0.1:19001".into(),
            },
            SerialDef {
                backend: "file".into(),
                target: "com3.log".into(),
            },
            SerialDef {
                backend: "pty".into(),
                target: String::new(),
            },
        ];
        vm.floppies = vec![
            FloppyDef {
                image: "boot.img".into(),
                write_protect: true,
            },
            FloppyDef {
                image: String::new(),
                write_protect: false,
            },
        ];
        vm.audio_backend = "device".into();
        vm.audio_device = "hw:1,0".into();
        vm.usb_passthrough = vec!["0403:6001".into(), "@2:3".into()];
        vm.normalize();
        vm
    }

    #[test]
    fn config_roundtrip_all_fields() {
        let mut cfg = Config::default();
        cfg.vms.push(full_vm());
        cfg.vms.push(new_default(102, "plain"));
        cfg.templates.push(TemplateDef {
            slug: "sabaos".into(),
            name: "SabaOS".into(),
            file: "sabaos.qcow2".into(),
            virtual_gib: 8,
            created: 456,
        });
        let text = render_config(&cfg);
        let back = parse_config(&text);
        assert_eq!(back, cfg);
        // Mirrors of the full VM.
        let vm = &back.vms[0];
        assert_eq!(vm.vcpu, 8);
        assert_eq!(vm.disk_gib, 32);
        assert_eq!(vm.disk_bus, "sata");
        assert_eq!(vm.nic_model, "e1000");
        assert_eq!(vm.iso, "alpine.iso");
        assert_eq!(vm.boot, "cdrom");
        assert_eq!(vm.forwards.len(), 2);
    }

    #[test]
    fn attached_disk_encoding_and_validation() {
        // Old 4-field encoding still parses; new attached encoding
        // round-trips source/format/readonly.
        let old = parse_disks("16:virtio:writeback:1").unwrap();
        assert_eq!(old[0].source, "");
        assert_eq!(render_disks(&old), "16:virtio:writeback:1");
        let mut vm = new_default(101, "saba");
        vm.disks[0].source = "sabaos.img".into();
        vm.disks[0].format = "raw".into();
        vm.disks[0].readonly = true;
        vm.normalize();
        let text = render_config(&Config {
            vms: vec![vm.clone()],
            ..Default::default()
        });
        assert!(
            text.contains("disks=16:virtio:writeback:1:sabaos.img:raw:1"),
            "{text}"
        );
        let parsed = parse_config(&text);
        assert_eq!(parsed.vms[0].disks[0].source, "sabaos.img");
        assert_eq!(parsed.vms[0].disks[0].format, "raw");
        assert!(parsed.vms[0].disks[0].readonly);
        // Copy-source is transient and never rendered.
        vm.disks[0].copy_source = true;
        let text = render_config(&Config {
            vms: vec![vm.clone()],
            ..Default::default()
        });
        assert!(!text.contains("copy"), "{text}");
        // Duplicate read-write attach across VMs is rejected;
        // read-only sharing and copy-source are allowed.
        let mut a = new_default(101, "a");
        a.disks[0].source = "sabaos.img".into();
        a.disks[0].format = "raw".into();
        a.normalize();
        let cfg = Config {
            vms: vec![a.clone()],
            ..Default::default()
        };
        let mut b = new_default(102, "b");
        b.disks[0].source = "sabaos.img".into();
        b.disks[0].format = "raw".into();
        b.normalize();
        assert!(validate_vm(&b, &cfg, None).is_err(), "dup RW must fail");
        b.disks[0].readonly = true;
        // D10: RO+RW sharing is refused (the RW guest mutates
        // the image under the RO guest); RO+RO is fine.
        assert!(validate_vm(&b, &cfg, None).is_err(), "RO+RW must fail");
        let mut cfg_ro = cfg.clone();
        cfg_ro.vms[0].disks[0].readonly = true;
        assert!(validate_vm(&b, &cfg_ro, None).is_ok(), "RO+RO share ok");
        b.disks[0].readonly = false;
        b.disks[0].copy_source = true;
        assert!(validate_vm(&b, &cfg, None).is_ok(), "copy-source ok");
        // CD/DVD accepts .img but not unknown extensions, and a
        // read-write disk conflicts with a CD attach of same image.
        b.disks[0].copy_source = false;
        b.disks[0].source.clear();
        b.cdroms = vec!["sabaos.img".into()];
        b.normalize();
        assert!(validate_vm(&b, &Config::default(), None).is_ok());
        b.cdroms = vec!["evil.exe".into()];
        b.normalize();
        assert!(validate_vm(&b, &Config::default(), None).is_err());
        assert_eq!(media_kind("a.ISO"), "iso");
        assert_eq!(media_kind("a.img"), "disk");
        assert_eq!(media_kind("a.qcow2"), "disk");
        assert_eq!(media_kind("a.txt"), "");
        assert!(!valid_media_filename("a:b.img"));
        assert!(valid_media_filename("SabaOS v0.7.img"));
    }

    #[test]
    fn strict_config_parse_reports_errors() {
        // Malformed VLAN must not silently become untagged.
        let text = "[vm 101]\nname=a\nnics=e1000||1||bridge|vmbr0|abc\n";
        let report = parse_config_report(text);
        assert!(
            report.errors.iter().any(|e| e.contains("3行目")),
            "{:?}",
            report.errors
        );
        // Unknown key, duplicate key, bad number, unknown section.
        let text = "[host]\nhostname=x\nhostname=y\nbogus=1\n[vm 102]\nname=b\nram_mib=xyz\n[nope]\na=1\n";
        let report = parse_config_report(text);
        assert!(report.errors.len() >= 4, "{:?}", report.errors);
        // Template file must be {slug}.qcow2 on load.
        let text = "[template sabaos]\nname=SabaOS\nfile=../../etc/passwd\nvirtual_gib=8\ncreated=1\n";
        let report = parse_config_report(text);
        assert!(!report.errors.is_empty());
        assert!(report.config.templates.is_empty());
        // Missing detailed keys produce warnings, not silence.
        let text = "[vm 103]\nname=c\n";
        let report = parse_config_report(text);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(!report.warnings.is_empty());
        // Strict booleans.
        assert_eq!(parse_bool_token("1"), Some(true));
        assert_eq!(parse_bool_token("no"), Some(false));
        assert_eq!(parse_bool_token("maybe"), None);
    }

    #[test]
    fn floppy_rom_serial_audio_usb_validation() {
        assert!(valid_floppy_filename("boot.img"));
        assert!(!valid_floppy_filename("a b.img"));
        assert!(!valid_floppy_filename("a|b.img"));
        assert!(!valid_floppy_filename("a;b.img"));
        assert!(!valid_floppy_filename("a\"b.img"));
        assert!(valid_floppy_size(1_474_560));
        assert!(!valid_floppy_size(1_000_000));
        assert!(valid_rom_filename("gtx1060.rom"));
        assert!(!valid_rom_filename("a,b.rom"));
        assert!(!valid_rom_filename("a=b.rom"));
        assert!(!valid_rom_filename("a b.rom"));
        assert!(valid_alsa_device("default"));
        assert!(valid_alsa_device("hw:1,0"));
        assert!(valid_alsa_device("plughw:2"));
        assert!(!valid_alsa_device("hw:1;rm"));
        assert!(!valid_alsa_device("file:/etc/passwd"));
        // Duplicate floppy / serial / USB and root hub rejected.
        let mut vm = new_default(101, "x");
        vm.floppies = vec![
            FloppyDef { image: "a.img".into(), write_protect: false },
            FloppyDef { image: "a.img".into(), write_protect: false },
        ];
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
        let mut vm = new_default(101, "x");
        vm.serials = vec![
            SerialDef { backend: "file".into(), target: "qemu.log".into() },
        ];
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
        let mut vm = new_default(101, "x");
        vm.usb_passthrough = vec!["1d6b:0002".into()];
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
        let mut vm = new_default(101, "x");
        vm.usb_passthrough = vec!["0403:6001".into(), "0403:6001".into()];
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
        // Pin count below vCPU rejected.
        let mut vm = new_default(101, "x");
        vm.sockets = 1; vm.cores = 4; vm.threads = 1;
        vm.cpu_pin = "2,3".into();
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
        // Bridge name in reserved namespace rejected for NIC.
        let mut vm = new_default(101, "x");
        vm.nics[0].mode = "bridge".into();
        vm.nics[0].bridge = "tap101-0".into();
        vm.normalize();
        assert!(validate_vm(&vm, &Config::default(), None).is_err());
    }

    #[test]
    fn pty_paths_parse() {
        let log = "char device redirected to /dev/pts/3 (label serial0)\nnoise\nchar device redirected to /dev/pts/4 (label serial1)\n";
        assert_eq!(parse_pty_paths(log), vec!["/dev/pts/3", "/dev/pts/4"]);
        assert!(parse_pty_paths("").is_empty());
    }

    #[test]
    fn pin_allocation_excludes_running() {
        let mut vm = new_default(102, "b");
        vm.sockets = 1; vm.cores = 2; vm.threads = 1;
        vm.cpu_pin = "auto".into();
        vm.normalize();
        // Cores 0,1 taken by a running VM: auto must avoid them
        // when other cores exist.
        let used: Vec<usize> = vec![0, 1];
        if host_cpu_count() >= 4 {
            let cores = resolve_pin_cores_excluding(&vm, &used, host_cpu_count()).unwrap();
            assert!(cores.iter().all(|c| *c >= 2), "{cores:?}");
        }
    }

    #[test]
    fn wizard_presets_and_validation() {
        // Guest presets set firmware/bus/video/RAM sensibly and
        // preserve identity + media choices.
        let mut vm = new_default(101, "keep-name");
        vm.disks[0].source = "tokios-v0.3.0.img".into();
        vm.disks[0].copy_source = true;
        apply_guest_preset(&mut vm, "tokios").unwrap();
        assert_eq!(vm.name, "keep-name");
        assert_eq!(vm.guest_os, "tokios");
        assert_eq!(vm.firmware, "uefi");
        assert_eq!(vm.ram_mib, 512);
        assert_eq!(vm.disks[0].bus, "virtio");
        assert_eq!(vm.disks[0].source, "tokios-v0.3.0.img");
        assert!(!vm.balloon);
        apply_guest_preset(&mut vm, "windows").unwrap();
        assert_eq!(vm.disks[0].bus, "sata");
        assert_eq!(vm.nics[0].model, "e1000");
        assert_eq!(vm.rtc_base, "localtime");
        assert_eq!(vm.ram_mib, 4096);
        apply_guest_preset(&mut vm, "legacy").unwrap();
        assert_eq!(vm.firmware, "bios");
        assert_eq!(vm.disks[0].bus, "ide");
        assert_eq!(vm.nics[0].model, "rtl8139");
        assert!(apply_guest_preset(&mut vm, "nope").is_err());
        // Quick sizes.
        apply_quick_size(&mut vm, "small").unwrap();
        assert_eq!((vm.cores, vm.ram_mib), (1, 512));
        // Attached image disk size is never shrunk by quick size.
        assert_eq!(vm.disks[0].size_gib, 16);
        apply_quick_size(&mut vm, "large").unwrap();
        assert_eq!((vm.cores, vm.ram_mib), (4, 4096));
        assert!(apply_quick_size(&mut vm, "huge").is_err());
        // Media-name inference.
        assert_eq!(infer_guest_preset("tokios-v0.3.0.img"), Some("tokios"));
        assert_eq!(infer_guest_preset("SabaOS-0.7.img"), Some("sabaos"));
        assert_eq!(infer_guest_preset("ubuntu-24.04.iso"), Some("linux"));
        assert_eq!(infer_guest_preset("mystery.img"), None);
        // Per-step validation.
        let cfg = Config::default();
        let mut vm = new_default(101, "");
        assert!(wizard_validate_step(0, &vm, &cfg, "none", "").is_err());
        vm.name = "wizard-vm".into();
        assert!(wizard_validate_step(0, &vm, &cfg, "none", "").is_ok());
        let cfg_used = Config {
            vms: vec![vm.clone()],
            ..Default::default()
        };
        assert!(wizard_validate_step(0, &vm, &cfg_used, "none", "").is_err());
        assert!(wizard_validate_step(1, &vm, &cfg, "iso", "").is_err());
        assert!(wizard_validate_step(1, &vm, &cfg, "iso", "a.iso").is_ok());
        assert!(wizard_validate_step(1, &vm, &cfg, "img", "a.iso").is_err());
        assert!(wizard_validate_step(1, &vm, &cfg, "template", "ghost").is_err());
        assert!(wizard_validate_step(2, &vm, &cfg, "none", "").is_ok());
        vm.disks[0].size_gib = 0;
        assert!(wizard_validate_step(2, &vm, &cfg, "none", "").is_err());
        vm.disks[0].size_gib = 16;
        vm.cores = 100;
        vm.normalize();
        assert!(wizard_validate_step(3, &vm, &cfg, "none", "").is_err());
        vm.cores = 2;
        vm.ram_mib = 8; // below the 16MiB floor (DOS era)
        vm.normalize();
        assert!(wizard_validate_step(4, &vm, &cfg, "none", "").is_err());
        vm.ram_mib = 32;
        vm.normalize();
        assert!(wizard_validate_step(4, &vm, &cfg, "none", "").is_ok());
        vm.ram_mib = 2048;
        vm.normalize();
        assert!(wizard_validate_step(5, &vm, &cfg, "none", "").is_ok());
        assert!(wizard_validate_step(6, &vm, &cfg, "none", "").is_ok());
        assert!(wizard_validate_step(7, &vm, &cfg, "none", "").is_err());
    }

    #[test]
    fn ops_fields_roundtrip_and_old_config() {
        // v0.5.0 fields survive render/parse; old configs without
        // them load with defaults.
        let mut vm = new_default(101, "ops");
        vm.watchdog = true;
        vm.watchdog_max_retries = 5;
        vm.watchdog_backoff_secs = 30;
        vm.watchdog_health = "tcp".into();
        vm.watchdog_health_port = 8080;
        vm.wol = true;
        let mut settings = crate::settings::Settings::default();
        settings.backup_keep = 7;
        settings.backup_schedule = "03:30".into();
        settings.alert_disk_pct = 85;
        settings.alert_temp_c = 75;
        let cfg = Config {
            host: settings,
            vms: vec![vm],
            ..Default::default()
        };
        let text = render_config(&cfg);
        for needle in [
            "watchdog=1",
            "watchdog_max_retries=5",
            "watchdog_backoff_secs=30",
            "watchdog_health=tcp",
            "watchdog_health_port=8080",
            "wol=1",
            "backup_keep=7",
            "backup_schedule=03:30",
            "alert_disk_pct=85",
            "alert_temp_c=75",
        ] {
            assert!(text.contains(needle), "missing {needle} in:\n{text}");
        }
        let back = parse_config(&text);
        assert_eq!(back.vms.len(), 1);
        assert!(back.vms[0].watchdog && back.vms[0].wol);
        assert_eq!(back.vms[0].watchdog_health_port, 8080);
        assert_eq!(back.host.backup_schedule, "03:30");
        // Old config (no ops keys) -> defaults, no parse errors.
        let old = "[host]\nhostname=yadoos\n\n[vm 101]\nname=old\n";
        let report = parse_config_report(old);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.config.vms.len(), 1);
        assert!(!report.config.vms[0].watchdog);
        assert_eq!(report.config.host.backup_keep, 3);
        // Validation: tcp health without port refused.
        let mut bad = new_default(102, "bad");
        bad.watchdog = true;
        bad.watchdog_health = "tcp".into();
        bad.watchdog_health_port = 0;
        assert!(validate_vm(&bad, &Config::default(), None).is_err());
        // TokiOS/SabaOS presets default watchdog ON.
        let mut toki = new_default(103, "t");
        apply_guest_preset(&mut toki, "tokios").unwrap();
        assert!(toki.watchdog);
        let mut saba = new_default(104, "s");
        apply_guest_preset(&mut saba, "sabaos").unwrap();
        assert!(saba.watchdog);
    }

    #[test]
    fn low_latency_profile() {
        // Pin parsing / auto resolution / all-cores refusal.
        assert_eq!(parse_cpu_pin("").unwrap(), None);
        assert_eq!(parse_cpu_pin("auto").unwrap(), None);
        assert_eq!(parse_cpu_pin("2,3").unwrap(), Some(vec![2, 3]));
        assert!(parse_cpu_pin("x").is_err());
        let mut vm = new_default(101, "toki");
        apply_low_latency_preset(&mut vm);
        assert!(vm.low_latency && !vm.balloon && vm.mem_prealloc && vm.iothread);
        assert_eq!(vm.cpu_pin, "auto");
        assert_eq!(vm.disks[0].cache, "none");
        assert!(vm.autostart && vm.autostart_order == 1);
        // auto on 4 cores, 2 vCPU: top cores, core0 reserved.
        assert_eq!(resolve_pin_cores(&vm, &[], 4).unwrap(), vec![2, 3]);
        // Other VM explicitly on core 3: auto avoids it.
        let mut other = new_default(102, "other");
        other.cpu_pin = "3".into();
        assert_eq!(resolve_pin_cores(&vm, &[other], 4).unwrap(), vec![1, 2]);
        // Single-core host: nothing to spare.
        assert!(resolve_pin_cores(&vm, &[], 1).is_err());
        // 2-core host, 2 vCPU: only core1 spare - pinning both
        // vCPUs onto it starves the guest, so refuse.
        assert!(resolve_pin_cores(&vm, &[], 2).is_err());
        // Config round-trip.
        let text = render_config(&Config {
            vms: vec![vm.clone()],
            ..Default::default()
        });
        assert!(
            text.contains("low_latency=1") && text.contains("cpu_pin=auto"),
            "{text}"
        );
        let back = parse_config(&text);
        assert!(back.vms[0].low_latency);
        assert_eq!(back.vms[0].disk_aio, "io_uring");
        // Validation: all-cores pin and overlap refused.
        let host = host_cpu_count();
        let mut bad = new_default(103, "bad");
        bad.cpu_pin = (0..host)
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(",");
        bad.normalize();
        assert!(validate_vm(&bad, &Config::default(), None).is_err());
        let mut a = new_default(104, "a");
        a.cpu_pin = "1".into();
        a.normalize();
        let cfg = Config {
            vms: vec![a],
            ..Default::default()
        };
        let mut b = new_default(105, "b");
        b.cpu_pin = "1".into();
        b.normalize();
        if host > 1 {
            assert!(
                validate_vm(&b, &cfg, None).is_err(),
                "pin overlap must fail"
            );
        }
        bad.cpu_pin = "999".into();
        assert!(validate_vm(&bad, &Config::default(), None).is_err());
    }

    #[test]
    fn old_v010_config_defaults() {
        let text = "\
[host]
hostname=yadoos
web_port=8080
https_port=8443

[vm 101]
name=old
vcpu=2
ram_mib=1024
disk_gib=16
firmware=bios
disk_bus=ide
nic_model=e1000
iso=alpine.iso
boot=cdrom
autostart=1
forwards=tcp:18080:80
created=42
";
        let cfg = parse_config(text);
        assert_eq!(cfg.vms.len(), 1);
        let vm = &cfg.vms[0];
        // Topology derived from legacy vcpu.
        assert_eq!((vm.sockets, vm.cores, vm.threads, vm.vcpu), (1, 2, 1, 2));
        assert_eq!(vm.disks.len(), 1);
        assert_eq!(vm.disks[0].size_gib, 16);
        assert_eq!(vm.disks[0].bus, "ide");
        assert_eq!(vm.disks[0].cache, "writeback");
        assert!(vm.disks[0].discard);
        assert_eq!(vm.cdroms, vec!["alpine.iso".to_string()]);
        assert_eq!(vm.nics.len(), 1);
        assert_eq!(vm.nics[0].model, "e1000");
        assert_eq!(vm.nics[0].mac, "");
        assert!(vm.nics[0].connected);
        assert_eq!(vm.nics[0].forwards.len(), 1);
        assert_eq!(vm.boot_order, "cdrom,disk,network");
        assert_eq!(vm.cpu_model, "auto");
        assert_eq!(vm.video, "std");
        assert_eq!(vm.vram_mib, 16);
        assert!(vm.vnc_enabled);
        assert_eq!(vm.sound, "none");
        assert_eq!(vm.usb, "xhci");
        assert_eq!(vm.rtc_base, "utc");
        assert!(vm.hpet);
        assert!(vm.balloon);
        assert_eq!(vm.guest_os, "other");
        assert_eq!(vm.notes, "");
        assert!(validate_vm(vm, &Config::default(), None).is_ok());
        // Re-rendering upgrades the file; parsing that is stable.
        let upgraded = parse_config(&render_config(&cfg));
        assert_eq!(upgraded, cfg);
    }

    #[test]
    fn forwards_and_nics_encoding() {
        let f = parse_forwards("tcp:8080:80, 2222:22, udp:5353->53").unwrap();
        assert_eq!(f.len(), 3);
        assert_eq!(f[1].proto, "tcp");
        assert_eq!(f[2].guest_port, 53);
        assert!(parse_forwards("sctp:1:2").is_err());
        assert!(parse_forwards("tcp:0:80").is_err());
        assert_eq!(parse_forwards("").unwrap().len(), 0);

        let nics = vec![
            NicDef {
                model: "virtio".into(),
                mac: String::new(),
                connected: true,
                forwards: vec![
                    Forward {
                        proto: "tcp".into(),
                        host_port: 8080,
                        guest_port: 80,
                    },
                    Forward {
                        proto: "udp".into(),
                        host_port: 5353,
                        guest_port: 53,
                    },
                ],
                ..NicDef::nat("virtio")
            },
            NicDef {
                model: "e1000".into(),
                mac: "52:54:00:aa:bb:cc".into(),
                connected: false,
                forwards: Vec::new(),
                ..NicDef::nat("virtio")
            },
        ];
        let text = render_nics(&nics);
        assert_eq!(
            text,
            "virtio||1|tcp:8080:80+udp:5353:53|nat||0;e1000|52:54:00:aa:bb:cc|0||nat||0"
        );
        assert_eq!(parse_nics(&text).unwrap(), nics);
        assert!(parse_nics("virtio|only-two").is_err());

        let disks = vec![
            DiskDef {
                size_gib: 16,
                bus: "virtio".into(),
                cache: "writeback".into(),
                discard: true,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            },
            DiskDef {
                size_gib: 8,
                bus: "ide".into(),
                cache: "none".into(),
                discard: false,
                source: String::new(),
                format: String::new(),
                readonly: false,
                copy_source: false,
            },
        ];
        assert_eq!(render_disks(&disks), "16:virtio:writeback:1;8:ide:none:0");
        assert_eq!(parse_disks(&render_disks(&disks)).unwrap(), disks);
    }

    #[test]
    fn bridge_pci_virt_config_roundtrip() {
        // v0.4.0 fields round-trip; old 4-field NIC encoding and a
        // config without bridges/machine/pci load as NAT/pc/none.
        let old = parse_nics("virtio||1|tcp:8080:80").unwrap();
        assert_eq!(old[0].mode, "nat");
        assert_eq!(old[0].vlan, 0);

        let mut cfg = Config::default();
        cfg.host.bridges = vec![
            crate::settings::BridgeDef {
                name: "vmbr0".into(),
                uplink: "eth0".into(),
                ip_mode: "dhcp".into(),
                ip: String::new(),
                mask: "255.255.255.0".into(),
                gateway: String::new(),
                dns: String::new(),
                dhcp_server: false,
            },
            crate::settings::BridgeDef {
                name: "vmbr1".into(),
                uplink: String::new(),
                ip_mode: "static".into(),
                ip: "192.168.99.1".into(),
                mask: "255.255.255.0".into(),
                gateway: String::new(),
                dns: "192.168.99.1".into(),
                dhcp_server: true,
            },
        ];
        let mut vm = new_default(101, "gpu");
        vm.machine = "q35".into();
        vm.nested_virt = true;
        vm.hv_enlighten = "on".into();
        vm.nics[0].mode = "bridge".into();
        vm.nics[0].bridge = "vmbr0".into();
        vm.nics[0].vlan = 100;
        vm.nics[0].forwards.clear();
        vm.pci_passthrough = vec![
            PciDef {
                addr: "0000:01:00.0".into(),
                romfile: "gtx1060.rom".into(),
                x_vga: false,
            },
            PciDef {
                addr: "0000:01:00.1".into(),
                romfile: String::new(),
                x_vga: false,
            },
        ];
        vm.pci_acs_ack = true;
        vm.normalize();
        cfg.vms.push(vm);
        let text = render_config(&cfg);
        assert!(text.contains("bridges=vmbr0|eth0|dhcp"), "{text}");
        assert!(text.contains("machine=q35"), "{text}");
        assert!(
            text.contains("pci_passthrough=0000:01:00.0|gtx1060.rom|0;0000:01:00.1||0"),
            "{text}"
        );
        let back = parse_config(&text);
        assert_eq!(back, cfg);
        assert!(validate_vm(&back.vms[0], &back, Some(101)).is_ok());

        // Validation rejections.
        let mut bad = back.vms[0].clone();
        bad.nics[0].forwards = vec![Forward {
            proto: "tcp".into(),
            host_port: 8080,
            guest_port: 80,
        }];
        assert!(
            validate_vm(&bad, &back, Some(101)).is_err(),
            "bridge+forwards"
        );
        let mut bad = back.vms[0].clone();
        bad.nics[0].vlan = 4095;
        assert!(validate_vm(&bad, &back, Some(101)).is_err(), "vlan range");
        let mut bad = back.vms[0].clone();
        bad.disks[0].bus = "ide".into();
        bad.normalize();
        assert!(validate_vm(&bad, &back, Some(101)).is_err(), "q35+ide");
        let mut bad = back.vms[0].clone();
        bad.pci_passthrough[0].x_vga = true; // firmware is uefi
        assert!(validate_vm(&bad, &back, Some(101)).is_err(), "x-vga+uefi");
        let mut bad = back.vms[0].clone();
        bad.pci_passthrough.push(PciDef {
            addr: "0000:01:00.0".into(),
            romfile: String::new(),
            x_vga: false,
        });
        assert!(validate_vm(&bad, &back, Some(101)).is_err(), "pci dup");
        assert!(valid_pci_addr("0000:01:00.0"));
        assert!(!valid_pci_addr("01:00.0"));
        assert!(!valid_pci_addr("0000:01:00.8"));
        assert!(valid_iface_name("vmbr0"));
        assert!(!valid_iface_name("lo"));
        assert!(!valid_iface_name("a b"));
    }

    #[test]
    fn mac_validation_and_auto() {
        assert!(valid_mac("52:54:00:12:34:56"));
        assert!(valid_mac("AA:BB:CC:DD:EE:FF"));
        assert!(!valid_mac("51:54:00:12:34:56")); // multicast
        assert!(!valid_mac("00:00:00:00:00:00"));
        assert!(!valid_mac("ff:ff:ff:ff:ff:ff")); // broadcast
        assert!(!valid_mac("52:54:00:12:34"));
        assert!(!valid_mac("52:54:00:12:34:5g"));
        assert!(!valid_mac("5254.0012.3456"));
        assert!(!valid_mac(""));

        let mut vm = new_default(101, "x");
        assert_eq!(vm.vnc_port(), 5901);
        assert_eq!(vm.room_label(), "101");
        assert_eq!(vm.mac(), "52:54:00:59:41:65");
        vm.nics.push(NicDef {
            model: "virtio".into(),
            mac: String::new(),
            connected: true,
            forwards: Vec::new(),
            ..NicDef::nat("virtio")
        });
        assert_eq!(vm.mac_for(1), "52:54:00:59:42:65");
        assert_ne!(vm.mac_for(0), vm.mac_for(1));
        vm.nics[0].mac = "52:54:00:AA:BB:CC".into();
        assert_eq!(vm.mac(), "52:54:00:aa:bb:cc");
    }

    #[test]
    fn new_default_shape() {
        let vm = new_default(105, "d");
        assert_eq!((vm.sockets, vm.cores, vm.threads, vm.vcpu), (1, 2, 1, 2));
        assert_eq!(vm.ram_mib, 2048);
        assert_eq!(vm.disks.len(), 1);
        assert_eq!(vm.nics.len(), 1);
        assert_eq!(vm.boot_order, "disk,cdrom,network");
        // UEFI default: own-OS images (TokiOS/SabaOS) are GPT/ESP
        // and cannot boot under SeaBIOS at all.
        assert_eq!(vm.firmware, "uefi");
        assert!(validate_vm(&vm, &Config::default(), None).is_ok());
    }

    #[test]
    fn validation_rejects() {
        let cfg = Config::default();
        // Web GUI port clash.
        let mut vm = new_default(101, "ok");
        vm.nics[0].forwards = vec![Forward {
            proto: "tcp".into(),
            host_port: 8443,
            guest_port: 443,
        }];
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        // VNC port clash (own VNC port 5901).
        vm.nics[0].forwards[0].host_port = 5901;
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics[0].forwards[0].host_port = 18080;
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // Duplicate forward across NICs of the same VM.
        vm.nics.push(NicDef {
            model: "virtio".into(),
            mac: String::new(),
            connected: true,
            forwards: vec![Forward {
                proto: "tcp".into(),
                host_port: 18080,
                guest_port: 81,
            }],
            ..NicDef::nat("virtio")
        });
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics.pop();
        // Bad MAC.
        vm.nics[0].mac = "51:54:00:12:34:56".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics[0].mac = String::new();
        // Bad topology: product over 64, and partially zero.
        vm.sockets = 8;
        vm.cores = 8;
        vm.threads = 2;
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.sockets = 1;
        vm.cores = 0;
        vm.threads = 1;
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.cores = 2;
        // Boot order without disk / with duplicates.
        vm.boot_order = "cdrom,network".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.boot_order = "disk,disk".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.boot_order = "disk,cdrom,network".into();
        // Too many disks / boot_disk out of range / bad enums.
        vm.disks = (0..9).map(|_| DiskDef::own(8, "virtio")).collect();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.disks.truncate(1);
        vm.boot_disk = 1;
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.boot_disk = 0;
        vm.video = "bochs".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.video = "std".into();
        vm.notes = "x".repeat(513);
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.notes = "line1\nline2".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.notes = String::new();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        vm.id = 99;
        assert!(validate_vm(&vm, &cfg, None).is_err());
    }

    #[test]
    fn validation_cross_vm() {
        let mut other = new_default(102, "other");
        other.nics[0].mac = "52:54:00:12:34:56".into();
        other.nics[0].forwards = vec![Forward {
            proto: "tcp".into(),
            host_port: 18080,
            guest_port: 80,
        }];
        other.normalize();
        let mut cfg = Config::default();
        cfg.vms.push(other);

        // Same custom MAC as another VM.
        let mut vm = new_default(101, "ok");
        vm.nics[0].mac = "52:54:00:12:34:56".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        // Custom MAC colliding with another VM's auto MAC.
        cfg.vms[0].nics[0].mac = String::new(); // VM 102 back to auto
        vm.nics[0].mac = "52:54:00:59:41:66".into(); // VM 102 auto
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics[0].mac = String::new();
        // Forward port taken by another VM; its VNC port too.
        vm.nics[0].forwards = vec![Forward {
            proto: "tcp".into(),
            host_port: 18080,
            guest_port: 80,
        }];
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics[0].forwards[0].host_port = 5902; // VM 102 VNC
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.nics[0].forwards[0].host_port = 18081;
        vm.normalize();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // Duplicate id in an imported config (self_id == id).
        let mut dup_cfg = Config::default();
        dup_cfg.vms.push(new_default(101, "a"));
        dup_cfg.vms.push(new_default(101, "b"));
        assert!(validate_vm(&dup_cfg.vms[0], &dup_cfg, Some(101)).is_err());
    }

    #[test]
    fn snapshot_list_parse() {
        let text = "Snapshot list:\nID        TAG               VM_SIZE                DATE     VM_CLOCK     ICOUNT\n--        snap1                  0 B 2026-12-16 23:00:00 00:00:01.000          --\n";
        let snaps = parse_snapshot_list(text);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "snap1");
    }

    #[test]
    fn device_validation() {
        let cfg = Config::default();
        let mut vm = new_default(101, "dev");
        // Serial device path shape.
        vm.serials = vec![SerialDef {
            backend: "device".into(),
            target: "/etc/passwd".into(),
        }];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.serials = vec![SerialDef {
            backend: "device".into(),
            target: "/dev/ttyUSB0".into(),
        }];
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // TCP listen port collisions with the Web GUI.
        vm.serials = vec![SerialDef {
            backend: "tcp-listen".into(),
            target: "0.0.0.0:8443".into(),
        }];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.serials = vec![SerialDef {
            backend: "tcp-listen".into(),
            target: "127.0.0.1:19001".into(),
        }];
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // Too many serials / floppies.
        vm.serials = vec![
            SerialDef {
                backend: "null".into(),
                target: String::new()
            };
            5
        ];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.serials.clear();
        vm.floppies = vec![
            FloppyDef {
                image: String::new(),
                write_protect: false
            };
            3
        ];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.floppies = vec![FloppyDef {
            image: "../x.img".into(),
            write_protect: false,
        }];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.floppies.clear();
        // Audio device name charset.
        vm.audio_backend = "device".into();
        vm.audio_device = "hw:0,0; rm".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.audio_device = "plughw:1,0".into();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        vm.audio_backend = "host".into();
        vm.audio_device.clear();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // USB passthrough requires a controller and valid entries.
        vm.usb = "none".into();
        vm.usb_passthrough = vec!["0403:6001".into()];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.usb = "ehci".into();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        vm.usb_passthrough = vec!["zzzz:6001".into()];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.usb_passthrough = vec!["@2:3".into()];
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        // Floppy boot order.
        vm.usb_passthrough.clear();
        vm.boot_order = "floppy,disk,cdrom".into();
        assert!(validate_vm(&vm, &cfg, None).is_ok());
        vm.boot_order = "floppy,cdrom".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
    }

    #[test]
    fn device_cross_vm_conflicts() {
        let mut other = new_default(102, "other");
        other.serials = vec![SerialDef {
            backend: "device".into(),
            target: "/dev/ttyUSB0".into(),
        }];
        other.usb_passthrough = vec!["0403:6001".into()];
        let cfg = Config {
            vms: vec![other],
            ..Default::default()
        };
        let mut vm = new_default(101, "dev");
        vm.serials = vec![SerialDef {
            backend: "device".into(),
            target: "/dev/ttyUSB0".into(),
        }];
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.serials.clear();
        vm.usb_passthrough = vec!["0403:6001".into()];
        assert!(validate_vm(&vm, &cfg, None).is_err());
    }

    #[test]
    fn fat12_blank_images() {
        for (kib, media) in [(720u32, 0xF9u8), (1440, 0xF0), (2880, 0xF0)] {
            let img = fat12_image(kib).unwrap();
            assert_eq!(img.len(), kib as usize * 1024);
            assert_eq!(&img[510..512], &[0x55, 0xAA]);
            assert_eq!(img[21], media);
            assert_eq!(&img[54..62], b"FAT12   ");
            // First FAT starts with media byte + 0xFF 0xFF.
            let reserved = u16::from_le_bytes([img[14], img[15]]) as usize;
            let fat_off = reserved * 512;
            assert_eq!(img[fat_off], media);
            assert_eq!(&img[fat_off + 1..fat_off + 3], &[0xFF, 0xFF]);
        }
        assert!(fat12_image(1000).is_err());
        assert_eq!(floppy_size_label(1474560), "1.44M");
        assert_eq!(floppy_size_label(737280), "720K");
        assert_eq!(floppy_size_label(2949120), "2.88M");
    }

    #[test]
    fn alsa_device_card_parse() {
        assert_eq!(alsa_device_card("hw:0,0"), Some(0));
        assert_eq!(alsa_device_card("plughw:2,0"), Some(2));
        assert_eq!(alsa_device_card("hw:9"), Some(9));
        assert_eq!(alsa_device_card("default"), None);
        assert_eq!(alsa_device_card("dmix"), None);
    }

    #[test]
    fn usb_passthrough_parse() {
        assert_eq!(
            parse_usb_passthrough("0403:6001"),
            Some(("vendor", 0x0403, 0x6001))
        );
        assert_eq!(parse_usb_passthrough("@2:3"), Some(("bus", 2, 3)));
        assert_eq!(parse_usb_passthrough("0000:6001"), None);
        assert_eq!(parse_usb_passthrough("@0:3"), None);
        assert_eq!(parse_usb_passthrough("0403"), None);
    }

    #[test]
    fn external_vnc_config_and_rules() {
        // Round-trip through render/parse.
        let mut vm = new_default(101, "ext-vnc");
        vm.vnc_external = true;
        vm.vnc_bind = "all".into();
        vm.vnc_password = "Ab3!xYz9".into();
        let mut cfg = Config::default();
        cfg.vms = vec![vm.clone()];
        let parsed = parse_config(&render_config(&cfg));
        assert_eq!(parsed.vms[0].vnc_external, true);
        assert_eq!(parsed.vms[0].vnc_bind, "all");
        assert_eq!(parsed.vms[0].vnc_password, "Ab3!xYz9");
        // Old config without the keys: external off, bind host.
        let old = parse_config("[vm 101]\nname=old\n");
        assert!(!old.vms[0].vnc_external);
        assert_eq!(old.vms[0].vnc_bind, "host");
        assert!(old.vms[0].vnc_password.is_empty());
        // Bind resolution: off=loopback, host=host IP (refuse
        // without one), all=0.0.0.0 only when chosen.
        let mut d = new_default(101, "x");
        assert_eq!(d.vnc_bind_addr(Some("10.0.2.30")).unwrap(), "127.0.0.1");
        d.vnc_external = true;
        d.vnc_password = "abcd1234".into();
        assert_eq!(d.vnc_bind_addr(Some("10.0.2.30")).unwrap(), "10.0.2.30");
        assert!(d.vnc_bind_addr(None).is_err());
        d.vnc_bind = "all".into();
        assert_eq!(d.vnc_bind_addr(None).unwrap(), "0.0.0.0");
        // QEMU VNC is loopback-only (proxy owns the LAN port):
        // effective password is always the PIN, internal port
        // shifts +1000 when external is on.
        assert_eq!(d.vnc_effective_password("123456"), "123456");
        assert_eq!(d.vnc_internal_port(), 6901);
        d.vnc_external = false;
        assert_eq!(d.vnc_effective_password("123456"), "123456");
        assert_eq!(d.vnc_internal_port(), 5901);
        assert_eq!(VmDef::vnc_connect_addr(""), "127.0.0.1");
        assert_eq!(VmDef::vnc_connect_addr("0.0.0.0"), "127.0.0.1");
        assert_eq!(VmDef::vnc_connect_addr("10.0.2.30"), "10.0.2.30");
        // Password rule (DES 8-char cap).
        assert!(valid_vnc_password("abcd"));
        assert!(valid_vnc_password("Ab3!xYz9"));
        assert!(!valid_vnc_password("abc"));
        assert!(!valid_vnc_password("abcdefghi"));
        assert!(!valid_vnc_password("ab cd"));
        assert!(!valid_vnc_password("ab=cd"));
        let gen = generate_vnc_password();
        assert!(valid_vnc_password(&gen), "generated: {gen}");
        // Validation: external requires VNC on + password + bind.
        let cfg = Config::default();
        let mut v = new_default(101, "v");
        v.vnc_external = true;
        assert!(validate_vm(&v, &cfg, None).is_err()); // no password
        v.vnc_password = "abcd1234".into();
        assert!(validate_vm(&v, &cfg, None).is_ok());
        v.vnc_enabled = false;
        assert!(validate_vm(&v, &cfg, None).is_err());
        v.vnc_enabled = true;
        v.vnc_bind = "wan".into();
        assert!(validate_vm(&v, &cfg, None).is_err());
    }

    #[test]
    fn ppm_bmp_convert() {
        // 2x1 red, green
        let ppm = b"P6\n2 1\n255\n\xff\x00\x00\x00\xff\x00";
        let bmp = ppm_to_bmp(ppm).unwrap();
        assert_eq!(&bmp[0..2], b"BM");
        // bottom row: BGR red, BGR green, padding 2
        assert_eq!(&bmp[54..60], &[0, 0, 255, 0, 255, 0]);
    }    #[test]
    fn arch_presets_validate_and_roundtrip() {
        for info in ARCHES {
            let mut vm = new_default(150, "arch-test");
            apply_arch_preset(&mut vm, info.id).unwrap();
            assert_eq!(vm.arch, info.id);
            let cfg = Config::default();
            validate_vm(&vm, &cfg, None)
                .unwrap_or_else(|e| panic!("{} preset must validate: {e}", info.id));
            // Config round-trip keeps the architecture (backup too,
            // since backup archives carry this same rendering).
            let mut full = Config::default();
            full.vms.push(vm);
            let text = render_config(&full);
            assert!(text.contains(&format!("arch={}", info.id)), "{text}");
            let parsed = parse_config(&text);
            assert_eq!(parsed.vms[0].arch, info.id);
        }
        // Old configs without arch= load as x86_64.
        let mut full = Config::default();
        full.vms.push(new_default(151, "old"));
        let text = render_config(&full).replace("arch=x86_64\n", "");
        assert_eq!(parse_config(&text).vms[0].arch, "x86_64");
    }

    #[test]
    fn arch_incompatible_settings_refused_with_reasons() {
        let cfg = Config::default();
        let mut vm = new_default(152, "sparc");
        apply_arch_preset(&mut vm, "sparc64").unwrap();
        vm.firmware = "uefi".into();
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("OpenBIOS"));
        vm.firmware = "bios".into();
        vm.cpu_model = "Haswell".into();
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("auto"));
        vm.cpu_model = "auto".into();
        vm.nics[0].model = "lance".into();
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("sunhme"));
        vm.nics[0].model = "sunhme".into();
        vm.ram_mib = 999_999;
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.ram_mib = 512;
        vm.pci_passthrough = vec![PciDef { addr: "0000:01:00.0".into(), romfile: String::new(), x_vga: false }];
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("パススルー"));
        vm.pci_passthrough.clear();
        vm.arch = "vax".into();
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("不明なアーキテクチャ"));
    }


    #[test]
    fn v090_arch_fixes() {
        // CD bus per arch (edk2 AHCI blindness -> virtio-scsi
        // scsi-cd, removable media; arm controller is mmio).
        assert_eq!(cd_bus_for_arch("aarch64"), "scsi");
        assert_eq!(cd_bus_for_arch("loongarch64"), "scsi");
        assert_eq!(cd_bus_for_arch("arm"), "scsi");
        assert_eq!(cd_bus_for_arch("riscv64"), "ahci");
        assert_eq!(cd_bus_for_arch("x86_64"), "ahci");
        assert_eq!(cd_bus_for_arch("ppc"), "ide");
        // riscv64 is UEFI now; sparc RAM cap is the SS-5 limit.
        let riscv = arch_info("riscv64").unwrap();
        assert_eq!(riscv.firmware, "uefi");
        assert_eq!(arch_info("sparc").unwrap().max_ram_mib, 256);
        // ppc USB default none, balloon off on ppc/sparc64.
        for id in ["ppc", "sparc64"] {
            let mut vm = new_default(160, "t");
            apply_arch_preset(&mut vm, id).unwrap();
            assert!(!vm.balloon, "{id} balloon must be off");
        }
        let mut vm = new_default(160, "t");
        apply_arch_preset(&mut vm, "ppc").unwrap();
        assert_eq!(vm.usb, "none");
        apply_arch_preset(&mut vm, "arm").unwrap();
        assert_eq!(vm.usb, "none");
        assert!(vm.balloon, "arm balloon via virtio-balloon-device");
        // sparc 512MiB refused with the cap in the message.
        apply_arch_preset(&mut vm, "sparc").unwrap();
        vm.ram_mib = 512;
        assert!(validate_vm(&vm, &Config::default(), None)
            .unwrap_err()
            .contains("256"));
        // riscv64 UEFI validates; scsi CD always presents 2
        // units (empty second drive is the hot-swap target).
        apply_arch_preset(&mut vm, "riscv64").unwrap();
        assert_eq!(vm.firmware, "uefi");
        validate_vm(&vm, &Config::default(), None).unwrap();
        for arch in ["aarch64", "arm", "loongarch64"] {
            apply_arch_preset(&mut vm, arch).unwrap();
            vm.cdroms.clear();
            assert_eq!(cd_units(&vm), 2, "{arch} cd units");
            vm.cdroms = vec!["alpine.iso".into()];
            assert_eq!(cd_units(&vm), 2, "{arch} cd units with media");
        }
        // Kernel-required notes are on the four arches.
        for id in ["alpha", "mips", "mips64", "m68k"] {
            assert!(
                arch_info(id).unwrap().note.contains("カーネル直接起動が必要"),
                "{id} note"
            );
        }
        // sparc64 OpenBIOS boot-device explicit path (CD after
        // one IDE disk = cdrom@1:f, real-OS verified).
        let mut vm = new_default(161, "sparc64-boot");
        apply_arch_preset(&mut vm, "sparc64").unwrap();
        vm.boot_order = "cdrom,disk,network".into();
        assert_eq!(
            sparc64_boot_device(&vm).unwrap(),
            "/pci@1fe,0/pci@1,1/ide@3/ide@0/cdrom@1:f"
        );
        vm.boot_order = "disk,cdrom".into();
        assert_eq!(
            sparc64_boot_device(&vm).unwrap(),
            "/pci@1fe,0/pci@1,1/ide@3/ide@0/disk@0:a"
        );
        vm.boot_order = "network".into();
        assert_eq!(sparc64_boot_device(&vm).unwrap(), "/pci@1fe,0/network@0");
        vm.disks.clear();
        vm.boot_order = "cdrom".into();
        assert_eq!(
            sparc64_boot_device(&vm).unwrap(),
            "/pci@1fe,0/pci@1,1/ide@3/ide@0/cdrom@0:f"
        );
    }

    #[test]
    fn v090_kernel_direct_boot_fields() {
        assert_eq!(media_kind("netbsd-GENERIC"), "kernel");
        assert_eq!(media_kind("vmlinux"), "kernel");
        assert_eq!(media_kind("openwrt-malta.elf"), "kernel");
        assert_eq!(media_kind("inst-ramdisk.fs"), "kernel");
        assert_eq!(media_kind("netbsd.gz"), "kernel");
        assert_eq!(media_kind("disk.img.gz"), "");
        assert_eq!(media_kind("a.iso"), "iso");
        let cfg = Config::default();
        let mut vm = new_default(161, "m68k");
        apply_arch_preset(&mut vm, "m68k").unwrap();
        vm.kernel = "netbsd-GENERIC".into();
        vm.initrd = "inst-ramdisk.fs".into();
        vm.kernel_append = "root=md0a console=ttyS0".into();
        validate_vm(&vm, &cfg, None).unwrap();
        // Round-trip (export/backup carry the same rendering).
        let mut full = Config::default();
        full.vms.push(vm.clone());
        let text = render_config(&full);
        let parsed = parse_config(&text);
        assert_eq!(parsed.vms[0].kernel, "netbsd-GENERIC");
        assert_eq!(parsed.vms[0].initrd, "inst-ramdisk.fs");
        assert_eq!(parsed.vms[0].kernel_append, "root=md0a console=ttyS0");
        // Old config without the keys loads empty/off/none.
        let old = text
            .replace("kernel=netbsd-GENERIC\n", "")
            .replace("initrd=inst-ramdisk.fs\n", "")
            .replace("kernel_append=root=md0a console=ttyS0\n", "")
            .replace("icount=off\n", "")
            .replace("parallel=none\n", "");
        let parsed = parse_config(&old);
        assert!(parsed.vms[0].kernel.is_empty());
        assert_eq!(parsed.vms[0].icount, "off");
        assert_eq!(parsed.vms[0].parallel, "none");
        // append/initrd without kernel, multiline append refused.
        let mut bad = vm.clone();
        bad.kernel.clear();
        assert!(validate_vm(&bad, &cfg, None).is_err());
        let mut bad = vm.clone();
        bad.kernel_append = "root=md0a\nconsole=ttyS0".into();
        assert!(validate_vm(&bad, &cfg, None).is_err());
        let mut bad = vm.clone();
        bad.kernel = "evil.iso".into();
        assert!(validate_vm(&bad, &cfg, None).is_err());
        // Kernel file in a CD slot refused with guidance.
        let mut bad = new_default(162, "x");
        bad.cdroms = vec!["netbsd-GENERIC".into()];
        assert!(validate_vm(&bad, &cfg, None).unwrap_err().contains("カーネル"));
    }

    #[test]
    fn v090_dos_preset_and_legacy_devices() {
        let cfg = Config::default();
        let mut vm = new_default(163, "dos");
        apply_guest_preset(&mut vm, "dos").unwrap();
        assert_eq!(vm.guest_os, "dos");
        assert_eq!(vm.firmware, "bios");
        assert_eq!(vm.cores, 1);
        assert_eq!(vm.ram_mib, 64);
        assert_eq!(vm.disks[0].bus, "ide");
        assert_eq!(vm.nics[0].model, "ne2k_isa");
        assert_eq!(vm.video, "cirrus");
        assert_eq!(vm.sound, "sb16");
        assert_eq!(vm.usb, "none");
        assert_eq!(vm.rtc_base, "localtime");
        assert!(!vm.hpet && !vm.balloon);
        assert_eq!(vm.cpu_model, "pentium2");
        validate_vm(&vm, &cfg, None).unwrap();
        // Inference.
        assert_eq!(infer_guest_preset("FD14LIVE.iso"), None);
        assert_eq!(infer_guest_preset("freedos-1.4.iso"), Some("dos"));
        assert_eq!(infer_guest_preset("MSDOS622.img"), Some("dos"));
        assert_eq!(infer_guest_preset("dosbox.img"), Some("dos"));
        // Legacy CPUs + icount + parallel validate on x86.
        for cpu in ["486", "pentium", "pentium2", "pentium3", "qemu32"] {
            assert!(is_legacy_cpu_model(cpu));
            vm.cpu_model = cpu.into();
            validate_vm(&vm, &cfg, None).unwrap();
        }
        vm.icount = "5".into();
        vm.parallel = "file".into();
        validate_vm(&vm, &cfg, None).unwrap();
        assert!(valid_icount("off") && valid_icount("4") && !valid_icount("99"));
        vm.icount = "99".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        vm.icount = "off".into();
        // Round-trip of the new fields.
        let mut full = Config::default();
        full.vms.push(vm.clone());
        let parsed = parse_config(&render_config(&full));
        assert_eq!(parsed.vms[0].parallel, "file");
        assert_eq!(parsed.vms[0].cpu_model, "qemu32");
        assert_eq!(parsed.vms[0].sound, "sb16");
        // ne2k_isa/sb16/parallel refused on other arches.
        let mut arm = new_default(164, "arm");
        apply_arch_preset(&mut arm, "arm").unwrap();
        arm.nics[0].model = "ne2k_isa".into();
        assert!(validate_vm(&arm, &cfg, None).is_err());
        arm.nics[0].model = "virtio".into();
        arm.sound = "sb16".into();
        assert!(validate_vm(&arm, &cfg, None).is_err());
        arm.sound = "none".into();
        arm.parallel = "file".into();
        assert!(validate_vm(&arm, &cfg, None).unwrap_err().contains("パラレル"));
        // Two ne2k_isa refused (fixed io/irq).
        let mut two = vm.clone();
        two.nics.push(NicDef::nat("ne2k_isa"));
        assert!(validate_vm(&two, &cfg, None).unwrap_err().contains("ne2k_isa"));
        // RAM floor 16MiB, cirrus on x86_64, 1.2M floppy.
        let mut small = vm.clone();
        small.ram_mib = 16;
        validate_vm(&small, &cfg, None).unwrap();
        small.ram_mib = 15;
        assert!(validate_vm(&small, &cfg, None).is_err());
        assert!(valid_floppy_size(1_228_800));
        assert_eq!(floppy_size_label(1_228_800), "1.2M");
        assert_eq!(fat12_image(1200).unwrap().len(), 1_228_800);
    }

    #[test]
    fn multiarch_expansion_presets_and_refusals() {
        let cfg = Config::default();
        // 31 guest arches: 27 (v0.10.0) + FM TOWNS (v0.11.0) + PC-98/X68000/MSX (v0.12.0).
        assert_eq!(ARCHES.len(), 31);
        assert!(arch_info("fmtowns").is_some());
        for id in ["pc98", "x68000", "msx"] {
            assert!(arch_info(id).is_some(), "{id}");
        }
        for id in ["i386", "riscv32", "mipsel", "mips64el", "hppa", "sh4",
                   "microblaze", "xtensa", "rx", "tricore", "avr",
                   "hexagon", "or1k"] {
            assert!(arch_info(id).is_some(), "{id}");
        }
        // ppc64 is the BE target; guest endian is the OS's choice.
        assert!(arch_info("ppc64").unwrap().note.contains("BE/LE"));
        // i386 keeps the PC device model.
        let mut vm = new_default(170, "i386");
        apply_arch_preset(&mut vm, "i386").unwrap();
        vm.floppies = vec![FloppyDef { image: String::new(), write_protect: false }];
        vm.sound = "sb16".into();
        vm.parallel = "file".into();
        vm.cpu_model = "pentium2".into();
        vm.firmware = "uefi".into();
        validate_vm(&vm, &cfg, None).unwrap();
        assert_eq!(cd_bus_for_arch("i386"), "ahci");
        // Disk-less / NIC-less embedded boards.
        for id in ["rx", "tricore", "avr", "hexagon"] {
            apply_arch_preset(&mut vm, id).unwrap();
            assert_eq!(vm.disks[0].bus, "none", "{id}");
            assert_eq!(vm.nics[0].model, "none", "{id}");
            assert_eq!(cd_units(&vm), 0, "{id}");
            validate_vm(&vm, &cfg, None).unwrap();
            vm.disks[0].bus = "virtio".into();
            assert!(validate_vm(&vm, &cfg, None).is_err(), "{id} disk");
            apply_arch_preset(&mut vm, id).unwrap();
            vm.cdroms = vec!["x.iso".into()];
            assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("CD/DVD"), "{id} cd");
            vm.cdroms.clear();
            vm.ram_mib = arch_info(id).unwrap().max_ram_mib + 16;
            assert!(validate_vm(&vm, &cfg, None).is_err(), "{id} ram cap");
        }
        // microblaze: onboard NIC only, no disk.
        apply_arch_preset(&mut vm, "microblaze").unwrap();
        assert_eq!(vm.nics[0].model, "onboard");
        validate_vm(&vm, &cfg, None).unwrap();
        vm.nics[0].model = "virtio".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        // hppa: SCSI disk only, legacy CD bus.
        apply_arch_preset(&mut vm, "hppa").unwrap();
        assert_eq!(cd_bus_for_arch("hppa"), "scsi-legacy");
        validate_vm(&vm, &cfg, None).unwrap();
        vm.disks[0].bus = "virtio".into();
        assert!(validate_vm(&vm, &cfg, None).is_err());
        // sh4: IDE only, RAM fixed 64MiB, single serial.
        apply_arch_preset(&mut vm, "sh4").unwrap();
        assert_eq!(vm.ram_mib, 64);
        vm.ram_mib = 128;
        assert!(validate_vm(&vm, &cfg, None).is_err());
        apply_arch_preset(&mut vm, "sh4").unwrap();
        vm.serials = vec![
            SerialDef { backend: "file".into(), target: "a.log".into() },
            SerialDef { backend: "file".into(), target: "b.log".into() },
        ];
        assert!(validate_vm(&vm, &cfg, None).unwrap_err().contains("シリアル"));
        // Kernel-required notes.
        for id in ["riscv32", "mipsel", "mips64el", "sh4", "microblaze",
                   "xtensa", "rx", "tricore", "avr", "hexagon", "or1k"] {
            assert!(kernel_required(id), "{id}");
            assert!(
                arch_info(id).unwrap().note.contains("カーネル直接起動が必要"),
                "{id} note"
            );
        }
        assert!(!kernel_required("i386") && !kernel_required("hppa"));
    }
}
