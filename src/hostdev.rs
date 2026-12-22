//! Host devices (v0.4.0): bridge networking, PCI/VFIO passthrough
//! and CPU virtualization capability detection.
//!
//! Honesty rules, same as the rest of YadoOS: when the environment
//! cannot do something (no IOMMU in nested QEMU, no KVM for nested
//! virtualization, bridge DHCP failing), the operation is refused
//! or rolled back with the reason shown - never faked.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::settings::{BridgeDef, Settings};
use crate::sys;
use crate::vm::{valid_iface_name, NicDef, PciDef, VmDef};

// ------------------------------------------------- CPU virtualization ----

#[derive(Clone, Debug, Default)]
pub struct VirtInfo {
    pub vendor: String,               // "GenuineIntel" | "AuthenticAMD" | ""
    pub vmx: bool,                    // VT-x
    pub svm: bool,                    // AMD-V
    pub ept: bool,                    // Intel EPT (second-level paging)
    pub npt: bool,                    // AMD NPT
    pub hypervisor: bool,             // running under a hypervisor ourselves
    pub nested_enabled: Option<bool>, // kvm_intel/kvm_amd nested param
    pub iommu_kind: String,           // "VT-d (DMAR)" | "AMD-Vi (IVRS)" | ""
    pub iommu_groups: usize,
    pub vfio_ready: bool, // /dev/vfio/vfio exists
    pub kvm: bool,
    pub kvm_reason: String,
    /// KVM condition checklist rows (flag/module/dev/create).
    pub kvm_rows: Vec<crate::vm::KvmCheckRow>,
}

impl VirtInfo {
    pub fn summary(&self) -> String {
        let cpu = if self.vmx {
            "VT-x"
        } else if self.svm {
            "AMD-V"
        } else {
            "仮想化命令なし"
        };
        let slat = if self.ept {
            "EPT"
        } else if self.npt {
            "NPT"
        } else {
            "SLATなし"
        };
        let nested = match self.nested_enabled {
            Some(true) => "ゲスト内仮想化: 有効",
            Some(false) => "ゲスト内仮想化: 無効（モジュールパラメータ）",
            None => "ゲスト内仮想化: 不明",
        };
        let iommu = if self.iommu_groups > 0 {
            format!("{} / IOMMUグループ{}個", self.iommu_kind, self.iommu_groups)
        } else if !self.iommu_kind.is_empty() {
            format!(
                "{}（グループなし: BIOS/カーネル設定を確認）",
                self.iommu_kind
            )
        } else {
            "IOMMUなし（PCIパススルー不可）".to_string()
        };
        format!(
            "{cpu} / {slat} / KVM {} / {nested} / {iommu}{}",
            self.kvm_reason,
            if self.hypervisor {
                " / ハイパーバイザ配下で稼働中"
            } else {
                ""
            }
        )
    }
}

pub fn virt_info() -> VirtInfo {
    // 10s TTL cache: the console GUI called this twice per
    // rendered frame (host summary), and kvm_check reads
    // /proc/cpuinfo + /proc/modules and issues KVM ioctls --
    // a real slice of the v0.5.7 GUI heaviness. Capability
    // facts do not change faster than this; the checklist
    // still refreshes within 10s of e.g. a module load.
    static CACHE: OnceLock<Mutex<Option<(Instant, VirtInfo)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((at, info)) = &*guard {
            if at.elapsed() < Duration::from_secs(10) {
                return info.clone();
            }
        }
    }
    let info = virt_info_uncached();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), info.clone()));
    }
    info
}

fn virt_info_uncached() -> VirtInfo {
    let check = crate::vm::kvm_check();
    let mut info = VirtInfo {
        kvm: check.probe == crate::vm::KvmProbe::Ready,
        kvm_reason: check.probe.reason(),
        kvm_rows: check.rows,
        ..Default::default()
    };
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in cpuinfo.lines() {
            if let Some(v) = line.strip_prefix("vendor_id") {
                info.vendor = v.trim_start_matches([' ', '\t', ':']).trim().to_string();
            }
            if let Some(flags) = line.strip_prefix("flags") {
                let flags: Vec<&str> = flags.split_whitespace().collect();
                info.vmx = flags.contains(&"vmx");
                info.svm = flags.contains(&"svm");
                info.ept = flags.contains(&"ept");
                info.npt = flags.contains(&"npt");
                info.hypervisor = flags.contains(&"hypervisor");
                break;
            }
        }
    }
    for module in ["kvm_intel", "kvm_amd"] {
        if let Ok(v) = std::fs::read_to_string(format!("/sys/module/{module}/parameters/nested")) {
            info.nested_enabled = Some(matches!(v.trim(), "Y" | "1" | "y"));
            break;
        }
    }
    if Path::new("/sys/firmware/acpi/tables/DMAR").exists() {
        info.iommu_kind = "VT-d (DMAR)".into();
    } else if Path::new("/sys/firmware/acpi/tables/IVRS").exists() {
        info.iommu_kind = "AMD-Vi (IVRS)".into();
    }
    info.iommu_groups = std::fs::read_dir("/sys/kernel/iommu_groups")
        .map(|d| d.flatten().count())
        .unwrap_or(0);
    info.vfio_ready = Path::new("/dev/vfio/vfio").exists();
    info
}

// ------------------------------------------------------------ PCI/VFIO ----

#[derive(Clone, Debug)]
pub struct PciDevice {
    pub addr: String,
    pub vendor: String,
    pub device: String,
    pub class: String, // "030000"
    pub class_label: String,
    pub driver: String, // "" = unbound
    pub iommu_group: Option<u32>,
    pub group_members: Vec<String>,
    pub boot_vga: bool,
    pub in_use_reason: String, // "" = passthrough candidate
    pub reset_supported: bool, // sysfs reset file (FLR etc.)
    pub preset: String,        // GPU/NIC/NVMe/USB guidance label
    pub note: String,          // preset caution shown in both GUIs
    pub net_ifaces: Vec<String>,
}

impl PciDevice {
    pub fn is_audio(&self) -> bool {
        self.class == "0403"
    }
    pub fn is_gpu(&self) -> bool {
        self.class.starts_with("03")
    }
    /// Network device with no bound driver: a NIC YadoOS cannot
    /// use on the host (unsupported or firmware missing).
    pub fn is_unsupported_nic(&self) -> bool {
        self.class.starts_with("02") && self.driver.is_empty()
    }
    pub fn label(&self) -> String {
        format!(
            "{} {}:{} {} [{}]{}",
            self.addr,
            self.vendor,
            self.device,
            self.class_label,
            if self.driver.is_empty() {
                "ドライバなし"
            } else {
                &self.driver
            },
            match self.iommu_group {
                Some(g) => format!(" IOMMUグループ{g}"),
                None => " IOMMUなし".to_string(),
            },
        ) + if self.reset_supported { " リセット可" } else { " リセット不可" }
    }
}

fn pci_class_label(class: &str) -> String {
    match &class[..2.min(class.len())] {
        "01" => "ストレージ",
        "02" => "ネットワーク",
        "03" => "GPU/ディスプレイ",
        "04" => "マルチメディア（GPU音声等）",
        "05" => "メモリ",
        "06" => "ブリッジ/チップセット",
        "07" => "シリアル/通信",
        "08" => "システム周辺",
        "09" => "入力",
        "0c" => "USB等シリアルバス",
        "0d" => "無線",
        _ => "その他",
    }
    .to_string()
}

fn read_trim(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|t| t.trim().trim_start_matches("0x").to_lowercase())
        .unwrap_or_default()
}

/// Passthrough preset guidance by device class (v0.7.0).
pub fn pci_preset(class: &str, vendor: &str, device: &str) -> (String, String) {
    if class.starts_with("03") {
        let known = if vendor == "10de" && device == "1c03" {
            "GTX 1060 6GB: GPU(.0)+音声(.1)を同じVMへ、q35推奨。"
        } else { "" };
        ("GPU".into(), format!("{known}音声ファンクション(.1)も同じVMへ。UEFI対応GPUはROM不要、レガシーBIOSはx-vga+ROM。リセット不可のGPUはVM再起動で不安定な場合あり"))
    } else if class.starts_with("0403") {
        ("GPU音声".into(), "GPU本体(.0)と同じVMへ渡してください".into())
    } else if class.starts_with("02") {
        ("NIC".into(), "役割をVMネットワーク用/未使用にし、ブリッジから外してから渡してください。管理用NICは渡せません".into())
    } else if class.starts_with("0108") {
        ("NVMe".into(), "ホストの起動/データディスクでないことを確認。ゲスト再起動時のリセット可否に注意".into())
    } else if class.starts_with("01") {
        ("ストレージ".into(), "接続ディスクごとゲストへ移ります。ホスト使用中は渡せません".into())
    } else if class.starts_with("0c03") {
        ("USBコントローラ".into(), "このコントローラ配下のUSBデバイス全部がゲストへ移ります（個別USBパススルーより低遅延）".into())
    } else {
        (String::new(), String::new())
    }
}

/// PCI network devices with no driver bound (unsupported NICs),
/// for display on the network screens of both GUIs.
pub fn unsupported_nics() -> Vec<PciDevice> {
    list_pci_devices().into_iter().filter(|d| d.is_unsupported_nic()).collect()
}

pub fn list_pci_devices() -> Vec<PciDevice> {
    let base = Path::new("/sys/bus/pci/devices");
    let mut addrs: Vec<String> = std::fs::read_dir(base)
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    addrs.sort();
    // IOMMU group membership.
    let mut groups: HashMap<String, (u32, Vec<String>)> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/sys/kernel/iommu_groups") {
        for entry in entries.flatten() {
            let Ok(gid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let members: Vec<String> = std::fs::read_dir(entry.path().join("devices"))
                .map(|d| {
                    d.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            for m in &members {
                groups.insert(m.clone(), (gid, members.clone()));
            }
        }
    }
    addrs
        .iter()
        .map(|addr| {
            let dir = base.join(addr);
            let class = read_trim(&dir.join("class"));
            let class = class.trim_start_matches("0x").to_string();
            let driver = std::fs::read_link(dir.join("driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_default();
            let boot_vga = read_trim(&dir.join("boot_vga")) == "1";
            let net_ifaces: Vec<String> = std::fs::read_dir(dir.join("net"))
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            let has_net = !net_ifaces.is_empty();
            let block_devs: Vec<String> = ["block", "nvme"]
                .iter()
                .flat_map(|sub| {
                    std::fs::read_dir(dir.join(sub))
                        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect::<Vec<_>>())
                        .unwrap_or_default()
                })
                .collect();
            let has_block = !block_devs.is_empty();
            // Storage is host-critical only when a filesystem on it
            // is mounted or it carries the YadoOS partitions; a
            // spare NVMe/SATA controller is a valid passthrough
            // candidate (v0.7.0, previously all storage refused).
            let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
            let storage_in_use = block_devs.iter().any(|b| {
                mounts.lines().any(|l| l.starts_with(&format!("/dev/{b}")))
                    || std::fs::read_dir(format!("/sys/class/block/{b}"))
                        .map(|d| d.flatten().any(|e| {
                            let n = e.file_name().to_string_lossy().into_owned();
                            n.starts_with(b) && std::fs::read_to_string(e.path().join("partition")).is_ok()
                                && mounts.lines().any(|l| l.starts_with(&format!("/dev/{n} ")))
                        }))
                        .unwrap_or(false)
            }) || block_devs.iter().any(|b| {
                // YADODATA/YADOESP labels anywhere under this device.
                std::fs::read_dir("/dev/disk/by-label")
                    .map(|d| d.flatten().any(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        (n == "YADODATA" || n == "YADOESP")
                            && std::fs::canonicalize(e.path())
                                .map(|t| t.to_string_lossy().contains(b.as_str()))
                                .unwrap_or(false)
                    }))
                    .unwrap_or(false)
            });
            // NIC passthrough (v0.7.0): allowed only when the NIC
            // is not carrying the host. Management/shared role,
            // a host address, or bridge-uplink duty all refuse;
            // set the role to VM用/未使用 and detach from bridges
            // first. This is the NIC-role conflict guard.
            let nic_conflict = if has_net {
                let roles = effective_roles();
                let ifaces = list_ifaces();
                let settings = crate::settings::get();
                let mut reason = String::new();
                for name in &net_ifaces {
                    if let Some(info) = ifaces.iter().find(|i| &i.name == name) {
                        let role = role_for_mac(&info.mac, &roles);
                        if role == "mgmt" || role == "both" {
                            reason = format!("ホストNIC {name} は役割「{}」です。パススルー前にNICの役割をVMネットワーク用/未使用へ変更してください", if role == "mgmt" { "管理用" } else { "兼用" });
                        } else if !info.master.is_empty() {
                            reason = format!("ホストNIC {name} はブリッジ {} に収容中です。先にブリッジから外してください", info.master);
                        } else if settings.bridges.iter().any(|b| &b.uplink == name) {
                            reason = format!("ホストNIC {name} はブリッジのアップリンク設定です。先にブリッジ設定を変更してください");
                        } else if !info.addr.is_empty() {
                            reason = format!("ホストNIC {name} にホストIP {} が付いています", info.addr);
                        }
                    }
                }
                reason
            } else {
                String::new()
            };
            // USB controller: refuse only when host input/storage
            // hangs off it; a spare controller (all its devices
            // move to the guest) is a candidate with a caution.
            let usb_children: Vec<String> = std::fs::read_dir(&dir)
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with("usb")).collect())
                .unwrap_or_default();
            let usb_in_use = class.starts_with("0c03") && usb_children.iter().any(|root| {
                // Any HID interface (class 03) under this controller
                // is presumably the console keyboard/mouse.
                fn has_hid(dir: &Path, depth: u32) -> bool {
                    if depth > 4 { return false; }
                    if let Ok(v) = std::fs::read_to_string(dir.join("bInterfaceClass")) {
                        if v.trim() == "03" { return true; }
                    }
                    std::fs::read_dir(dir)
                        .map(|d| d.flatten().any(|e| e.path().is_dir() && has_hid(&e.path(), depth + 1)))
                        .unwrap_or(false)
                }
                has_hid(&dir.join(root), 0)
            });
            let gpu_in_use = class.starts_with("03") && {
                let drm = dir.join("drm");
                std::fs::read_dir(&drm)
                    .map(|d| {
                        d.flatten().any(|e| {
                            let name = e.file_name().to_string_lossy().into_owned();
                            name.starts_with("card")
                                && std::fs::read_dir(drm.join(&name))
                                    .map(|mut it| it.next().is_some())
                                    .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false)
            };
            let (preset, note) = pci_preset(&class, &read_trim(&dir.join("vendor")), &read_trim(&dir.join("device")));
            let in_use_reason = if boot_vga {
                "ホストの表示デバイス（boot_vga）です".to_string()
            } else if has_net && !nic_conflict.is_empty() {
                nic_conflict
            } else if has_block && storage_in_use {
                "ホストが使用中のストレージデバイスです（マウント中/YadoOSパーティション）".to_string()
            } else if class.starts_with("06") {
                "ホストブリッジ/チップセットです".to_string()
            } else if class.starts_with("01") && !driver.is_empty() && has_block {
                "ホストのストレージコントローラです".to_string()
            } else if usb_in_use {
                "ホストのUSBコントローラです（キーボード/マウスが接続中）".to_string()
            } else if gpu_in_use && !driver.is_empty() {
                "ホスト表示に使用中のGPUです".to_string()
            } else {
                String::new()
            };
            let (iommu_group, group_members) = match groups.get(addr) {
                Some((gid, members)) => (Some(*gid), members.clone()),
                None => (None, Vec::new()),
            };
            PciDevice {
                addr: addr.clone(),
                vendor: read_trim(&dir.join("vendor")),
                device: read_trim(&dir.join("device")),
                class_label: pci_class_label(&class),
                class,
                driver,
                iommu_group,
                group_members,
                boot_vga,
                in_use_reason,
                reset_supported: dir.join("reset").exists(),
                preset,
                note,
                net_ifaces,
            }
        })
        .collect()
}

fn load_vfio_modules() {
    for name in ["vfio", "vfio_iommu_type1", "vfio_pci", "vfio_virqfd"] {
        sys::load_module_named(name);
    }
}

fn pci_sysfs(addr: &str) -> PathBuf {
    Path::new("/sys/bus/pci/devices").join(addr)
}

fn bind_vfio(addr: &str) -> Result<(), String> {
    load_vfio_modules();
    let dir = pci_sysfs(addr);
    if !dir.exists() {
        return Err(format!("PCIデバイス {addr} がありません"));
    }
    let current = std::fs::read_link(dir.join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    if current == "vfio-pci" {
        return Ok(());
    }
    std::fs::write(dir.join("driver_override"), "vfio-pci")
        .map_err(|e| format!("{addr} driver_override 書込失敗: {e}"))?;
    if !current.is_empty() {
        let _ = std::fs::write(dir.join("driver/unbind"), addr);
    }
    // drivers_probe re-matches with the override in place.
    let _ = std::fs::write("/sys/bus/pci/drivers_probe", addr);
    let now = std::fs::read_link(dir.join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    if now != "vfio-pci" {
        // Direct bind as a fallback.
        let _ = std::fs::write("/sys/bus/pci/drivers/vfio-pci/bind", addr);
        let now = std::fs::read_link(dir.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default();
        if now != "vfio-pci" {
            return Err(format!(
                "{addr} を vfio-pci にバインドできませんでした（現在: {}）",
                if now.is_empty() { "なし" } else { &now }
            ));
        }
    }
    Ok(())
}

fn pci_driver_of(addr: &str) -> String {
    std::fs::read_link(pci_sysfs(addr).join("driver"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// Return a device to the host and verify the host driver
/// re-bound; retry the probe a few times (some NIC/GPU drivers
/// need a moment after vfio unbind). Failure is logged, never
/// silent, so a device stuck on vfio-pci is visible.
fn restore_pci(addr: &str) {
    let dir = pci_sysfs(addr);
    if !dir.exists() {
        return;
    }
    let _ = std::fs::write(dir.join("driver_override"), "");
    if pci_driver_of(addr) == "vfio-pci" {
        let _ = std::fs::write(dir.join("driver/unbind"), addr);
    }
    for attempt in 0..3 {
        let _ = std::fs::write("/sys/bus/pci/drivers_probe", addr);
        let now = pci_driver_of(addr);
        if !now.is_empty() && now != "vfio-pci" {
            crate::state::log_line(format!("[pci] {addr} ホストへ復帰（ドライバ {now}）"));
            return;
        }
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    crate::state::log_line(format!(
        "[pci] 警告: {addr} がホストドライバへ復帰しませんでした（現在: {}）。再起動で復旧します",
        if pci_driver_of(addr).is_empty() { "なし".into() } else { pci_driver_of(addr) }
    ));
}

/// Validate + bind all passthrough devices of a VM before QEMU
/// starts. On any failure, already-bound devices are restored.
pub fn prepare_passthrough(def: &VmDef) -> Result<(), String> {
    if def.pci_passthrough.is_empty() {
        return Ok(());
    }
    if crate::vm::accel_available() != "kvm" {
        return Err(
            "PCIパススルーはKVMが使える環境でのみ有効にできます（このホストはTCGエミュレーションです）"
                .into(),
        );
    }
    let info = virt_info();
    if info.iommu_groups == 0 {
        return Err(
            "IOMMUグループがありません。BIOS/UEFIで VT-d（Intel）/ IOMMU・AMD-Vi（AMD）を有効化して再起動してください（カーネル引数 intel_iommu=on/amd_iommu=on はYadoOSが付けています）。入れ子QEMU（スターター）では使えません"
                .into(),
        );
    }
    load_vfio_modules();
    if !Path::new("/dev/vfio/vfio").exists() {
        return Err(
            "VFIOデバイス（/dev/vfio/vfio）がありません。vfioモジュールを読み込めませんでした"
                .into(),
        );
    }
    let devices = list_pci_devices();
    let wanted: Vec<&str> = def
        .pci_passthrough
        .iter()
        .map(|p| p.addr.as_str())
        .collect();
    for pci in &def.pci_passthrough {
        let dev = devices
            .iter()
            .find(|d| d.addr == pci.addr)
            .ok_or_else(|| format!("PCIデバイス {} がありません", pci.addr))?;
        if !dev.in_use_reason.is_empty() {
            return Err(format!(
                "PCIデバイス {} はパススルーできません: {}",
                pci.addr, dev.in_use_reason
            ));
        }
        if dev.iommu_group.is_none() {
            return Err(format!(
                "PCIデバイス {} はIOMMUグループに属していません（パススルー不可）",
                pci.addr
            ));
        }
        // Group completeness: every non-bridge member must go to
        // the same guest, unless the user explicitly acknowledged
        // the ACS-override-style risk.
        let missing: Vec<&String> = dev
            .group_members
            .iter()
            .filter(|m| !wanted.contains(&m.as_str()))
            .filter(|m| {
                devices
                    .iter()
                    .find(|d| &d.addr == *m)
                    .map(|d| !d.class.starts_with("06"))
                    .unwrap_or(true)
            })
            .collect();
        // Cross-VM group overlap: a group member already handed
        // to a running VM can never join this guest, ack or not.
        for st in crate::vm::statuses()
            .iter()
            .filter(|st| st.running && st.def.id != def.id)
        {
            for other in &st.def.pci_passthrough {
                if dev.group_members.contains(&other.addr) {
                    return Err(format!(
                        "PCIデバイス {} のIOMMUグループ{}のメンバー {} はVM {}が使用中です",
                        pci.addr,
                        dev.iommu_group.unwrap_or(0),
                        other.addr,
                        st.def.id
                    ));
                }
            }
        }
        // Acknowledgement cannot make a non-viable group viable:
        // members the host itself needs (boot display, NIC,
        // storage, in-use USB/GPU) refuse up front.
        let non_viable: Vec<String> = missing
            .iter()
            .filter_map(|m| {
                devices
                    .iter()
                    .find(|d| &d.addr == *m)
                    .filter(|d| !d.in_use_reason.is_empty())
                    .map(|d| format!("{}（{}）", d.addr, d.in_use_reason))
            })
            .collect();
        if !non_viable.is_empty() {
            return Err(format!(
                "PCIデバイス {} のIOMMUグループにはホストが使用中のデバイス（{}）が含まれます。承知チェックでは回避できません",
                pci.addr,
                non_viable.join(", ")
            ));
        }
        if !missing.is_empty() && !def.pci_acs_ack {
            return Err(format!(
                "PCIデバイス {} のIOMMUグループ{}には他デバイス（{}）が含まれます。グループ単位で同じVMへまとめて渡すのが原則です（ACSがないスロットでは分離できません）。スロットを変えるか、設定で「IOMMUグループ不完全を承知」を有効にしてください",
                pci.addr,
                dev.iommu_group.unwrap_or(0),
                missing
                    .iter()
                    .map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !pci.romfile.is_empty() {
            let rom = crate::vm::data_dir().join("roms").join(&pci.romfile);
            if !rom.exists() {
                return Err(format!(
                    "ROMファイル {} がありません（roms/ に配置してください）",
                    pci.romfile
                ));
            }
        }
    }
    let mut bound: Vec<String> = Vec::new();
    for pci in &def.pci_passthrough {
        match bind_vfio(&pci.addr) {
            Ok(()) => bound.push(pci.addr.clone()),
            Err(e) => {
                for addr in &bound {
                    restore_pci(addr);
                }
                return Err(e);
            }
        }
    }
    crate::state::log_line(format!(
        "[pci] VM {} VFIOバインド: {}",
        def.id,
        bound.join(", ")
    ));
    Ok(())
}

pub fn release_passthrough(def: &VmDef) {
    for pci in &def.pci_passthrough {
        restore_pci(&pci.addr);
    }
    if !def.pci_passthrough.is_empty() {
        crate::state::log_line(format!(
            "[pci] VM {} VFIO解放: {}",
            def.id,
            def.pci_passthrough
                .iter()
                .map(|p| p.addr.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

/// QEMU -device arguments for the passthrough list. Functions of
/// the same slot (GPU + its audio) share a guest slot with
/// multifunction=on, as GTX 1060-class cards require.
pub fn vfio_qemu_args(def: &VmDef) -> Vec<String> {
    let mut args = Vec::new();
    // Group by host slot (domain:bus:device).
    let mut slots: Vec<String> = Vec::new();
    for pci in &def.pci_passthrough {
        let slot = pci.addr[..10].to_string();
        if !slots.contains(&slot) {
            slots.push(slot);
        }
    }
    for pci in &def.pci_passthrough {
        let slot = &pci.addr[..10];
        let guest_slot = 0x10 + slots.iter().position(|s| s == slot).unwrap_or(0);
        let function = &pci.addr[11..];
        let multifunction = def
            .pci_passthrough
            .iter()
            .filter(|p| &p.addr[..10] == slot)
            .count()
            > 1
            && function == "0";
        let mut spec = format!(
            "vfio-pci,host={},addr={:#x}.{}",
            pci.addr, guest_slot, function
        );
        if multifunction {
            spec.push_str(",multifunction=on");
        }
        if pci.x_vga {
            spec.push_str(",x-vga=on");
        }
        if !pci.romfile.is_empty() {
            spec.push_str(&format!(
                ",romfile={}",
                crate::vm::data_dir()
                    .join("roms")
                    .join(&pci.romfile)
                    .to_string_lossy()
            ));
        }
        args.push("-device".into());
        args.push(spec);
    }
    args
}

// ------------------------------------------------------------- bridges ----

#[derive(Clone, Debug)]
pub struct IfaceInfo {
    pub name: String,
    pub mac: String,
    pub carrier: bool,
    pub operstate: String,
    pub master: String, // bridge it is enslaved to, "" = none
    pub is_bridge: bool,
    pub addr: String, // "192.168.1.10/24" or ""
    pub driver: String,
    pub speed_mbps: i64, // sysfs speed; 0 = unknown/down (2500 = 2.5GbE)
    pub duplex: String,  // "full" | "half" | ""
    pub mtu: u32,
    pub usb: bool, // backed by a USB device (e.g. UGREEN CM648)
}

impl IfaceInfo {
    pub fn speed_label(&self) -> String {
        format_speed_mbps(self.speed_mbps)
    }
}

/// Human link-speed label. 2500 must read as 2.5Gbps, not "2500Mbps"
/// buried in a table - that is the whole point of a CM648.
pub fn format_speed_mbps(mbps: i64) -> String {
    match mbps {
        i64::MIN..=0 => "-".to_string(),
        10 | 100 => format!("{mbps}Mbps"),
        1000 => "1Gbps".to_string(),
        2500 => "2.5Gbps".to_string(),
        5000 => "5Gbps".to_string(),
        10000 => "10Gbps".to_string(),
        m if m % 1000 == 0 => format!("{}Gbps", m / 1000),
        m => format!("{m}Mbps"),
    }
}

pub fn list_ifaces() -> Vec<IfaceInfo> {
    let mut names = sys::list_interfaces();
    names.sort();
    names
        .iter()
        .map(|name| {
            let base = format!("/sys/class/net/{name}");
            let mac = sys::iface_mac(name)
                .map(|m| {
                    format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        m[0], m[1], m[2], m[3], m[4], m[5]
                    )
                })
                .unwrap_or_default();
            let carrier = std::fs::read_to_string(format!("{base}/carrier"))
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            let operstate = std::fs::read_to_string(format!("{base}/operstate"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let master = std::fs::read_link(format!("{base}/master"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_default();
            let is_bridge = Path::new(&format!("{base}/bridge")).exists();
            let addr = sys::iface_addr(name)
                .map(|(ip, mask)| {
                    let prefix = mask.iter().map(|b| b.count_ones()).sum::<u32>();
                    format!("{}/{}", sys::fmt_ip(ip), prefix)
                })
                .unwrap_or_default();
            let driver = std::fs::read_link(format!("{base}/device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_default();
            // sysfs speed errors out (-1 / EINVAL) while the link is
            // down; normalise to 0 = unknown.
            let speed_mbps = std::fs::read_to_string(format!("{base}/speed"))
                .ok()
                .and_then(|t| t.trim().parse::<i64>().ok())
                .filter(|v| *v > 0)
                .unwrap_or(0);
            let duplex = std::fs::read_to_string(format!("{base}/duplex"))
                .map(|t| t.trim().to_string())
                .unwrap_or_default();
            let mtu = std::fs::read_to_string(format!("{base}/mtu"))
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let usb = std::fs::canonicalize(format!("{base}/device"))
                .map(|p| p.to_string_lossy().contains("/usb"))
                .unwrap_or(false);
            IfaceInfo {
                name: name.clone(),
                mac,
                carrier,
                operstate,
                master,
                is_bridge,
                addr,
                driver,
                speed_mbps,
                duplex,
                mtu,
                usb,
            }
        })
        .collect()
}


// ------------------------------------------------ NIC roles (v0.6.0) ----
//
// Attack-surface separation. Each physical NIC gets a role by MAC:
//   mgmt   - management only (Web GUI/API/metrics/external VNC/WoL)
//   vm     - VM network only (bridge uplink / NAT egress); no host
//            IP, management ports firewall-dropped
//   both   - shared (default; pre-v0.6.0 behaviour)
//   unused - link down, no address, management dropped
// Management listeners bind only mgmt/both addresses (web.rs /
// vncproxy.rs poll management_ips()), and an nftables input chain
// drops management ports arriving on vm/unused NICs, guest bridges
// and taps, so a guest cannot reach the management plane even by
// routing/ARP through the VM LAN to the management IP.

use crate::settings::NicRoleDef;

/// Runtime role override while a role change awaits its 60s
/// confirm (same safety window as bridge changes). None = use
/// the persisted settings.
fn runtime_roles() -> &'static Mutex<Option<Vec<NicRoleDef>>> {
    static R: OnceLock<Mutex<Option<Vec<NicRoleDef>>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(None))
}

pub fn effective_roles() -> Vec<NicRoleDef> {
    if let Some(r) = runtime_roles().lock().unwrap().clone() {
        return r;
    }
    crate::settings::get().nic_roles
}

pub fn role_for_mac<'a>(mac: &str, roles: &'a [NicRoleDef]) -> &'a str {
    if mac.is_empty() {
        return "both";
    }
    roles
        .iter()
        .find(|r| r.mac.eq_ignore_ascii_case(mac))
        .map(|r| r.role.as_str())
        .unwrap_or("both")
}

pub fn iface_role(info: &IfaceInfo, roles: &[NicRoleDef]) -> String {
    if info.is_bridge {
        // A bridge inherits its uplink's role; internal bridges
        // (no uplink) are guest-facing only.
        let settings = crate::settings::get();
        if let Some(def) = settings.bridges.iter().find(|b| b.name == info.name) {
            if def.uplink.is_empty() {
                return "vm".into();
            }
            if let Some(up) = list_ifaces().into_iter().find(|i| i.name == def.uplink) {
                return role_for_mac(&up.mac, roles).to_string();
            }
        }
        return "vm".into();
    }
    role_for_mac(&info.mac, roles).to_string()
}

pub fn role_is_mgmt(role: &str) -> bool {
    matches!(role, "mgmt" | "both")
}

/// Addresses management services may bind: plain mgmt/both NICs
/// plus bridges whose uplink is mgmt/both. Empty while DHCP has
/// not landed yet (listeners then bind loopback only and retry).

/// Is this bridge the management path? True when its uplink
/// (from the persisted definition OR, during a pending change,
/// the physical member actually enslaved) is mgmt/both role.
/// Pending bridges are not in settings yet; without the member
/// check the firewall would drop management on the very bridge
/// being created and lock the operator out.
fn bridge_is_mgmt(
    bridge: &IfaceInfo,
    ifaces: &[IfaceInfo],
    roles: &[NicRoleDef],
    bridges: &[BridgeDef],
) -> bool {
    if let Some(b) = bridges.iter().find(|b| b.name == bridge.name) {
        if !b.uplink.is_empty() {
            if let Some(u) = ifaces.iter().find(|u| u.name == b.uplink) {
                return role_is_mgmt(role_for_mac(&u.mac, roles));
            }
        }
    }
    ifaces
        .iter()
        .filter(|u| !u.is_bridge && u.master == bridge.name)
        .any(|u| role_is_mgmt(role_for_mac(&u.mac, roles)))
}

pub fn management_ips() -> Vec<String> {
    let roles = effective_roles();
    let ifaces = list_ifaces();
    let settings = crate::settings::get();
    let mut out: Vec<String> = Vec::new();
    for i in &ifaces {
        if i.addr.is_empty() {
            continue;
        }
        let ip = i.addr.split('/').next().unwrap_or("").to_string();
        if ip.is_empty() || out.contains(&ip) {
            continue;
        }
        if i.is_bridge {
            if bridge_is_mgmt(i, &ifaces, &roles, &settings.bridges) {
                out.push(ip);
            }
        } else if i.master.is_empty() && role_is_mgmt(role_for_mac(&i.mac, &roles)) {
            out.push(ip);
        }
    }
    out
}

/// True when any NIC has an explicit non-both role (separation
/// is actually configured; otherwise legacy behaviour).
pub fn role_separation_active() -> bool {
    effective_roles().iter().any(|r| r.role != "both")
}

/// nftables ruleset dropping the management plane on every
/// non-management ingress. Pure (unit-tested); applied by
/// apply_firewall() whenever roles/addresses change.
pub fn firewall_rules(
    ifaces: &[IfaceInfo],
    roles: &[NicRoleDef],
    bridges: &[BridgeDef],
    web_port: u16,
    https_port: u16,
) -> String {
    let mut drop_ifaces: Vec<String> = Vec::new();
    for i in ifaces {
        if i.is_bridge {
            // Guest bridges (internal or vm-uplink) must never
            // deliver guest traffic to host management ports.
            // A mgmt/both-uplink bridge is the management path
            // itself; guests sharing it are the documented
            // "both" compromise.
            if !bridge_is_mgmt(i, ifaces, roles, bridges) {
                drop_ifaces.push(i.name.clone());
            }
        } else if i.master.is_empty() && !role_is_mgmt(role_for_mac(&i.mac, roles)) {
            drop_ifaces.push(i.name.clone());
        }
    }
    drop_ifaces.sort();
    drop_ifaces.dedup();
    let mut s = String::from(
        "table inet yadoos {\n chain input {\n  type filter hook input priority -10; policy accept;\n",
    );
    // Management TCP: Web GUI HTTP/HTTPS (+API/metrics on HTTPS),
    // external VNC 5900-6799, external SPICE 6100-6999 and
    // live-migration incoming+NBD 14400-16299 (v0.13.0, plaintext
    // streams: management LAN only). WoL UDP 7/9: also mgmt.
    let tcp_ports = format!(
        "{{ {web_port}, {https_port}, 5900-6999, 14400-16299 }}"
    );
    for name in &drop_ifaces {
        s.push_str(&format!(
            "  iifname \"{name}\" tcp dport {tcp_ports} drop\n"
        ));
        s.push_str(&format!(
            "  iifname \"{name}\" udp dport {{ 7, 9 }} drop\n"
        ));
    }
    // Guest taps/VLAN bridges by pattern, present and future.
    for pat in ["tap*", "yv*"] {
        s.push_str(&format!(
            "  iifname \"{pat}\" tcp dport {tcp_ports} drop\n"
        ));
        s.push_str(&format!(
            "  iifname \"{pat}\" udp dport {{ 7, 9 }} drop\n"
        ));
    }
    s.push_str(" }\n}\n");
    s
}

fn firewall_state() -> &'static Mutex<(String, bool)> {
    static S: OnceLock<Mutex<(String, bool)>> = OnceLock::new();
    S.get_or_init(|| Mutex::new((String::new(), false)))
}

/// (applied_ok, rule_count) for UI/API honesty display.
pub fn firewall_status() -> (bool, usize) {
    let (rules, ok) = firewall_state().lock().unwrap().clone();
    (ok, rules.matches(" drop").count())
}

/// Apply the management-plane firewall if the ruleset changed.
/// Bind restriction is the primary defence; this is the second
/// layer (guest -> management IP via the VM LAN). Failure is
/// logged and surfaced, never silent.
pub fn apply_firewall() {
    let settings = crate::settings::get();
    let rules = firewall_rules(
        &list_ifaces(),
        &effective_roles(),
        &settings.bridges,
        settings.web_port,
        settings.https_port,
    );
    {
        let state = firewall_state().lock().unwrap();
        if state.0 == rules && state.1 {
            return;
        }
    }
    for m in [
        "nf_tables",
        "nf_conntrack",
        "nft_ct",
        "nft_meta_bridge",
        "nf_conntrack_bridge",
        "nft_reject_bridge",
    ] {
        sys::load_module_named(m);
    }
    // Replace our table atomically: delete (ignore error) + add.
    let script = format!("delete table inet yadoos\n{rules}");
    let result = std::process::Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            if let Some(stdin) = child.stdin.as_mut() {
                let _ = stdin.write_all(script.as_bytes());
            }
            child.wait_with_output()
        });
    // `delete table` fails when the table does not exist yet;
    // retry with the bare ruleset in that case.
    let ok = match &result {
        Ok(out) if out.status.success() => true,
        _ => {
            let retry = std::process::Command::new("/usr/sbin/nft")
                .args(["-f", "-"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write;
                    if let Some(stdin) = child.stdin.as_mut() {
                        let _ = stdin.write_all(rules.as_bytes());
                    }
                    child.wait_with_output()
                });
            matches!(&retry, Ok(out) if out.status.success())
        }
    };
    let changed = firewall_state().lock().unwrap().0 != rules;
    *firewall_state().lock().unwrap() = (rules.clone(), ok);
    if changed || !ok {
        crate::state::log_line(format!(
            "[net] 管理面ファイアウォール（nftables）{}: {} ルール（管理ポートは管理用NIC以外から遮断）",
            if ok { "適用" } else { "適用失敗（バインド制限のみ有効）" },
            rules.matches(" drop").count()
        ));
    }
    // Per-VM firewall lives in its own tables; re-apply after
    // any management-firewall change (network reconfiguration).
    crate::vm::apply_vm_firewall_async();
}

/// Validate a proposed role set against present NICs: at least
/// one present NIC must remain management-capable, or the Web
/// GUI would be unreachable (lockout prevention).
pub fn validate_roles(roles: &[NicRoleDef], ifaces: &[IfaceInfo]) -> Result<(), String> {
    let present: Vec<&IfaceInfo> = ifaces.iter().filter(|i| !i.is_bridge).collect();
    if present.is_empty() {
        return Ok(());
    }
    let any_mgmt = present
        .iter()
        .any(|i| role_is_mgmt(role_for_mac(&i.mac, roles)));
    if !any_mgmt {
        return Err(
            "管理用（または兼用）のNICが1枚も無くなります。Web GUIに接続できなくなるため拒否しました"
                .into(),
        );
    }
    Ok(())
}

/// Apply new NIC roles at runtime with the 60s confirm window.
/// Persistence happens on confirm (confirm_pending).
pub fn apply_roles_change(roles: Vec<NicRoleDef>) -> Result<String, String> {
    let _op = bridge_op_lock().lock().unwrap();
    if pending().lock().unwrap().is_some() {
        return Err("確認待ちのネットワーク変更があります（先に確定か取消をしてください）".into());
    }
    let mut settings = crate::settings::get();
    settings.nic_roles = roles.clone();
    crate::settings::validate(&settings)?;
    validate_roles(&roles, &list_ifaces())?;
    let prev_roles = effective_roles();
    *runtime_roles().lock().unwrap() = Some(roles.clone());
    reconcile_inner(true);
    apply_firewall();
    let summary = format!(
        "NIC役割を適用しました（管理IP: {}）",
        management_ips().join(", ")
    );
    arm_pending_roles(
        prev_roles,
        roles,
        format!("{summary}。60秒以内に「確定」を押してください（押さないと自動で戻ります）"),
    );
    Ok(format!(
        "{summary}。接続できていることを確認して60秒以内に確定してください"
    ))
}

fn arm_pending_roles(prev: Vec<NicRoleDef>, new: Vec<NicRoleDef>, description: String) {
    *pending().lock().unwrap() = Some(Pending {
        description,
        deadline: Instant::now() + Duration::from_secs(60),
        prev: None,
        new: None,
        prev_roles: Some(prev),
        new_roles: Some(new),
    });
    spawn_pending_timer();
}

fn spawn_pending_timer() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(61));
        let expired = {
            let guard = pending().lock().unwrap();
            guard
                .as_ref()
                .map(|p| Instant::now() >= p.deadline)
                .unwrap_or(false)
        };
        if expired {
            crate::state::log_line(
                "[net] ネットワーク変更が60秒以内に確認されなかったため自動で戻します",
            );
            let _ = revert_pending();
        }
    });
}


fn load_net_modules() {
    for name in ["bridge", "tun", "vhost_net", "vhost", "8021q"] {
        sys::load_module_named(name);
    }
}

fn parse_ip(s: &str) -> Option<[u8; 4]> {
    s.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.octets())
}

// ---- DHCP lease registry / central renewal (audit B-H4/B-H5) ----
//
// One registry keyed by the interface that currently owns the
// address (plain NIC or bridge). Renewal resolves the *current
// role* each time: an uplink enslaved after boot renews via its
// bridge, never on the enslaved port; a bridge whose uplink is
// gone is skipped (reconcile provides fallback). Tentative
// addresses (static fallback / migrated old IP) retry DHCP
// frequently and lose to any real lease.

#[derive(Clone)]
struct LeaseRecord {
    lease_secs: u32,
    acquired: Instant,
    tentative: bool,
    next_try: Instant,
}

fn lease_registry() -> &'static Mutex<HashMap<String, LeaseRecord>> {
    static R: OnceLock<Mutex<HashMap<String, LeaseRecord>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register_lease(iface: &str, lease: &sys::Lease) {
    let tentative = lease.lease_secs == 0;
    let renew_after = if tentative {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(((lease.lease_secs / 2).max(30)).min(1800) as u64)
    };
    lease_registry().lock().unwrap().insert(
        iface.to_string(),
        LeaseRecord {
            lease_secs: lease.lease_secs,
            acquired: Instant::now(),
            tentative,
            next_try: Instant::now() + renew_after,
        },
    );
}

pub fn register_tentative(iface: &str) {
    lease_registry().lock().unwrap().insert(
        iface.to_string(),
        LeaseRecord {
            lease_secs: 0,
            acquired: Instant::now(),
            tentative: true,
            next_try: Instant::now() + Duration::from_secs(30),
        },
    );
}

pub fn clear_lease(iface: &str) {
    lease_registry().lock().unwrap().remove(iface);
}

pub fn lease_is_tentative(iface: &str) -> bool {
    lease_registry()
        .lock()
        .unwrap()
        .get(iface)
        .map(|r| r.tentative)
        .unwrap_or(false)
}

fn tentative_ifaces() -> std::collections::HashSet<String> {
    lease_registry()
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, r)| r.tentative)
        .map(|(k, _)| k.clone())
        .collect()
}

/// Apply a lease and register it for central renewal.
fn apply_and_register(iface: &str, lease: &sys::Lease) -> Result<(), String> {
    sys::apply_lease(iface, lease).map_err(|e| e.to_string())?;
    register_lease(iface, lease);
    Ok(())
}

/// Resolve which interface should DHCP for a registry entry now,
/// or None to drop/skip. Pure-ish (settings + iface list inputs).
fn renewal_target(
    iface: &str,
    ifaces: &[IfaceInfo],
    bridges: &[BridgeDef],
) -> Option<String> {
    let info = ifaces.iter().find(|i| i.name == iface)?;
    if !info.master.is_empty() {
        // Enslaved uplink: renew on the bridge if it is DHCP-mode.
        // VM-role uplinks never renew (no host IP on guest LAN).
        let roles = effective_roles();
        if !role_is_mgmt(role_for_mac(&info.mac, &roles)) {
            return None;
        }
        let def = bridges.iter().find(|b| b.name == info.master)?;
        if def.ip_mode == "dhcp" {
            return Some(def.name.clone());
        }
        return None;
    }
    if info.is_bridge {
        let def = bridges.iter().find(|b| b.name == iface);
        match def {
            Some(d) if d.ip_mode == "dhcp" => {
                // Uplink must be present + carrier + enslaved,
                // and management-capable (VM bridges get no IP).
                let up = ifaces.iter().find(|i| i.name == d.uplink)?;
                let roles = effective_roles();
                if !d.uplink.is_empty()
                    && !role_is_mgmt(role_for_mac(&up.mac, &roles))
                {
                    return None;
                }
                if d.uplink.is_empty() || (up.carrier && up.master == d.name) {
                    return Some(iface.to_string());
                }
                None
            }
            _ => None,
        }
    } else {
        let roles = effective_roles();
        if info.carrier && role_is_mgmt(role_for_mac(&info.mac, &roles)) {
            Some(iface.to_string())
        } else {
            None
        }
    }
}

pub fn spawn_lease_renewal() {
    static STARTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(10));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let due: Vec<(String, bool)> = {
                let reg = lease_registry().lock().unwrap();
                reg.iter()
                    .filter(|(_, r)| Instant::now() >= r.next_try)
                    .map(|(k, r)| (k.clone(), r.tentative))
                    .collect()
            };
            for (iface, tentative) in due {
                // Push next_try out first so a slow DHCP cannot
                // be re-entered by the next pass.
                if let Some(r) = lease_registry().lock().unwrap().get_mut(&iface) {
                    r.next_try = Instant::now() + Duration::from_secs(60);
                }
                let ifaces = list_ifaces();
                let bridges = crate::settings::get().bridges;
                // Tentative: also try other carrier-up plain NICs;
                // a real lease anywhere beats the fallback.
                let mut targets: Vec<String> = Vec::new();
                if let Some(t) = renewal_target(&iface, &ifaces, &bridges) {
                    targets.push(t);
                }
                if tentative {
                    let roles = effective_roles();
                    for i in &ifaces {
                        if !i.is_bridge
                            && i.master.is_empty()
                            && i.carrier
                            && role_is_mgmt(role_for_mac(&i.mac, &roles))
                            && !targets.contains(&i.name)
                        {
                            targets.push(i.name.clone());
                        }
                    }
                }
                if targets.is_empty() {
                    // Role gone (static bridge / removed iface):
                    // drop stale entries for vanished interfaces.
                    if !ifaces.iter().any(|i| i.name == iface) {
                        clear_lease(&iface);
                    }
                    continue;
                }
                for target in targets {
                    if let Ok(lease) = sys::dhcp_acquire(&target, Duration::from_secs(5)) {
                        if apply_and_register(&target, &lease).is_ok() {
                            if target != iface {
                                clear_lease(&iface);
                                // Fallback address on the old iface
                                // must not compete with the lease.
                                if sys::iface_addr(&iface).is_some()
                                    && list_ifaces()
                                        .iter()
                                        .find(|i| i.name == iface)
                                        .map(|i| i.master.is_empty() && !i.is_bridge)
                                        .unwrap_or(false)
                                {
                                    sys::clear_iface_config(&iface);
                                }
                            }
                            update_host_identity(&target, lease.addr);
                            crate::state::log_line(format!(
                                "[net] DHCP {}: {} ({target})",
                                if tentative { "取得（仮IPから移行）" } else { "更新" },
                                sys::fmt_ip(lease.addr)
                            ));
                            break;
                        }
                    }
                }
            }
        }));
    });
}

/// Bridge-name collision check (audit B-M1): a bridge named like
/// an existing physical NIC must never down/delete that NIC.
pub fn validate_bridge_name_against(
    name: &str,
    ifaces: &[IfaceInfo],
) -> Result<(), String> {
    if let Some(i) = ifaces.iter().find(|i| i.name == name) {
        if !i.is_bridge {
            return Err(format!(
                "ブリッジ名 {name} は既存のNICと重なっています（別の名前にしてください）"
            ));
        }
    }
    Ok(())
}

/// Apply one bridge definition to the running system (no pending /
/// persistence handling). Returns a human summary.
struct BridgeSnapshot {
    existed: bool,
    bridge_addr: Option<([u8; 4], [u8; 4])>,
    gateway: Option<[u8; 4]>,
    uplink_master: String,
    members: Vec<String>,
    dhcp_server_was_running: bool,
}

fn snapshot_bridge(def: &BridgeDef) -> BridgeSnapshot {
    let ifaces = list_ifaces();
    let existed = ifaces.iter().any(|i| i.name == def.name && i.is_bridge);
    let uplink_master = ifaces
        .iter()
        .find(|i| i.name == def.uplink)
        .map(|i| i.master.clone())
        .unwrap_or_default();
    BridgeSnapshot {
        existed,
        bridge_addr: if existed { sys::iface_addr(&def.name) } else { None },
        gateway: sys::default_gateway()
            .and_then(|(gw, dev)| if dev == def.name { Some(gw) } else { None }),
        uplink_master,
        members: ifaces
            .iter()
            .filter(|i| i.master == def.name)
            .map(|i| i.name.clone())
            .collect(),
        dhcp_server_was_running: dhcp_server_running(&def.name),
    }
}

fn restore_bridge_snapshot(def: &BridgeDef, snap: &BridgeSnapshot) {
    // Best-effort restoration of a previously working bridge:
    // never tear it down because a re-apply failed (audit B-H2).
    let _ = sys::bridge_create(&def.name);
    let _ = sys::iface_up(&def.name);
    for member in &snap.members {
        if Path::new(&format!("/sys/class/net/{member}")).exists() {
            let _ = sys::iface_up(member);
            let _ = sys::bridge_add_if(&def.name, member);
            if member == &def.uplink {
                let _ = sys::clear_iface_addr(member);
            }
        }
    }
    if let Some((ip, mask)) = snap.bridge_addr {
        let lease = sys::Lease {
            addr: ip,
            mask,
            gateway: snap.gateway,
            dns: sys::dns_servers()
                .iter()
                .filter_map(|d| parse_ip(d))
                .collect(),
            lease_secs: 0,
        };
        let _ = apply_and_register(&def.name, &lease);
        if !def.uplink.is_empty() {
            update_host_identity(&def.name, ip);
        }
    }
    if snap.dhcp_server_was_running {
        stop_dhcp_server(&def.name);
        std::thread::sleep(Duration::from_millis(100));
        let _ = start_dhcp_server(def);
    }
    crate::state::log_line(format!(
        "[net] ブリッジ {} の再適用に失敗したため、以前の状態を維持しました",
        def.name
    ));
}

fn apply_bridge_runtime(def: &BridgeDef) -> Result<String, String> {
    if !valid_iface_name(&def.name) {
        return Err(format!("ブリッジ名が不正です: {}", def.name));
    }
    validate_bridge_name_against(&def.name, &list_ifaces())?;
    if def.dhcp_server && !def.uplink.is_empty() {
        return Err(format!(
            "ブリッジ {} は物理NIC接続のためDHCPサーバーを有効にできません",
            def.name
        ));
    }
    let snap = snapshot_bridge(def);
    match apply_bridge_runtime_inner(def) {
        Ok(msg) => Ok(msg),
        Err(e) => {
            if snap.existed {
                restore_bridge_snapshot(def, &snap);
            } else {
                // New bridge half-applied: tear it down so the
                // previous networking can be restored.
                let _ = teardown_bridge_runtime(def);
            }
            Err(e)
        }
    }
}

fn apply_bridge_runtime_inner(def: &BridgeDef) -> Result<String, String> {
    load_net_modules();
    // Role separation: a VM-only uplink bridge carries no host
    // IP even if the definition says dhcp/static; an unused
    // uplink is a contradiction and refused.
    let owned;
    let def = if !def.uplink.is_empty() {
        let roles = effective_roles();
        let uplink_role = list_ifaces()
            .into_iter()
            .find(|i| i.name == def.uplink)
            .map(|i| role_for_mac(&i.mac, &roles).to_string())
            .unwrap_or_else(|| "both".into());
        if uplink_role == "unused" {
            return Err(format!(
                "NIC {} は未使用役割のためブリッジのアップリンクにできません",
                def.uplink
            ));
        }
        if uplink_role == "vm" && def.ip_mode != "none" {
            owned = BridgeDef { ip_mode: "none".into(), dhcp_server: false, ..def.clone() };
            &owned
        } else {
            def
        }
    } else {
        def
    };
    // Snapshot the uplink's current address so DHCP failure can
    // fall back to the migrated lease instead of losing the host.
    let mut saved: Option<([u8; 4], [u8; 4])> = None;
    let mut saved_gw: Option<[u8; 4]> = None;
    if !def.uplink.is_empty() {
        if !Path::new(&format!("/sys/class/net/{}", def.uplink)).exists() {
            return Err(format!("アップリンクNIC {} がありません", def.uplink));
        }
        let master = std::fs::read_link(format!("/sys/class/net/{}/master", def.uplink))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_default();
        if !master.is_empty() && master != def.name {
            return Err(format!(
                "NIC {} は既にブリッジ {} の配下です",
                def.uplink, master
            ));
        }
        saved = sys::iface_addr(&def.uplink);
        if let Some((gw, dev)) = sys::default_gateway() {
            if dev == def.uplink || dev == def.name {
                saved_gw = Some(gw);
            }
        }
    }
    let bridge_addr_before = sys::iface_addr(&def.name);
    sys::bridge_create(&def.name).map_err(|e| format!("ブリッジ {} 作成失敗: {e}", def.name))?;
    // Keep the uplink MAC on the bridge so DHCP leases / switch
    // tables see the same host identity after migration.
    if !def.uplink.is_empty() {
        if let Ok(mac) = sys::iface_mac(&def.uplink) {
            let _ = sys::iface_up(&def.name);
            let _ = sys::set_iface_mac(&def.name, mac);
        }
        sys::iface_up(&def.uplink).map_err(|e| format!("NIC {} 起動失敗: {e}", def.uplink))?;
        sys::bridge_add_if(&def.name, &def.uplink)
            .map_err(|e| format!("NIC {} をブリッジ {} へ接続失敗: {e}", def.uplink, def.name))?;
        // The host IP moves to the bridge; the uplink itself
        // must not keep an address.
        let _ = sys::clear_iface_addr(&def.uplink);
    }
    sys::iface_up(&def.name).map_err(|e| format!("ブリッジ {} 起動失敗: {e}", def.name))?;

    let mut summary = format!("ブリッジ {} を作成しました", def.name);
    match def.ip_mode.as_str() {
        "static" => {
            let ip = parse_ip(&def.ip).ok_or("ブリッジIPが不正です")?;
            let mask = parse_ip(&def.mask).unwrap_or([255, 255, 255, 0]);
            let lease = sys::Lease {
                addr: ip,
                mask,
                gateway: parse_ip(&def.gateway),
                dns: parse_ip(&def.dns).into_iter().collect(),
                lease_secs: 0,
            };
            sys::apply_lease(&def.name, &lease)
                .map_err(|e| format!("ブリッジ {} へIP設定失敗: {e}", def.name))?;
            clear_lease(&def.name); // static: nothing to renew
            summary.push_str(&format!("（{}）", sys::fmt_ip(ip)));
            if !def.uplink.is_empty() {
                update_host_identity(&def.name, ip);
            }
        }
        "dhcp" => {
            let mut lease = None;
            for _ in 0..2 {
                if let Ok(l) = sys::dhcp_acquire(&def.name, Duration::from_secs(4)) {
                    lease = Some(l);
                    break;
                }
            }
            match lease {
                Some(l) => {
                    let ip = l.addr;
                    apply_and_register(&def.name, &l)
                        .map_err(|e| format!("ブリッジ {} へDHCP適用失敗: {e}", def.name))?;
                    summary.push_str(&format!("（DHCP {}）", sys::fmt_ip(ip)));
                    if !def.uplink.is_empty() {
                        update_host_identity(&def.name, ip);
                    }
                }
                None => match saved.or(bridge_addr_before) {
                    Some((ip, mask)) => {
                        // DHCP did not answer (switch learning etc.):
                        // keep the migrated address so the Web GUI
                        // stays reachable at the same IP.
                        let lease = sys::Lease {
                            addr: ip,
                            mask,
                            gateway: saved_gw,
                            dns: Vec::new(),
                            lease_secs: 0,
                        };
                        // Tentative: central renewal keeps
                        // retrying real DHCP (audit B-H2/B-H4).
                        apply_and_register(&def.name, &lease)
                            .map_err(|e| format!("ブリッジ {} へIP移行失敗: {e}", def.name))?;
                        summary.push_str(&format!(
                            "（DHCP無応答のため旧IP {} を移行）",
                            sys::fmt_ip(ip)
                        ));
                        if !def.uplink.is_empty() {
                            update_host_identity(&def.name, ip);
                        }
                    }
                    None => {
                        return Err(format!(
                            "ブリッジ {} でDHCP取得に失敗しました（IPなし）",
                            def.name
                        ));
                    }
                },
            }
        }
        _ => {
            clear_lease(&def.name);
            let _ = sys::clear_iface_addr(&def.name);
            summary.push_str("（ホストIPなし）");
        }
    }
    if def.dhcp_server {
        // Restart so a changed static IP/pool takes effect.
        stop_dhcp_server(&def.name);
        std::thread::sleep(Duration::from_millis(100));
        start_dhcp_server(def)?;
        summary.push_str("（ゲスト向けDHCPサーバー有効）");
    } else {
        stop_dhcp_server(&def.name);
    }
    crate::state::log_line(format!("[net] {summary}"));
    Ok(summary)
}

fn update_host_identity(iface: &str, ip: [u8; 4]) {
    *crate::state::shared().iface.lock().unwrap() = Some(iface.to_string());
    *crate::state::shared().ip.lock().unwrap() = Some(sys::fmt_ip(ip));
    if let Ok(mac) = sys::iface_mac(iface) {
        *crate::state::shared().mac.lock().unwrap() = Some(format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        ));
    }
}

/// Tear a bridge down, restoring the host IP onto the uplink.
fn teardown_bridge_runtime(def: &BridgeDef) -> Result<String, String> {
    // Never down/delete a physical NIC that happens to share the
    // configured bridge name (audit B-M1).
    if Path::new(&format!("/sys/class/net/{}", def.name)).exists()
        && !Path::new(&format!("/sys/class/net/{}/bridge", def.name)).exists()
    {
        return Err(format!(
            "{} はブリッジではなく物理NICのため削除しません",
            def.name
        ));
    }
    stop_dhcp_server(&def.name);
    clear_lease(&def.name);
    let bridge_addr = sys::iface_addr(&def.name);
    let gw =
        sys::default_gateway().and_then(|(gw, dev)| if dev == def.name { Some(gw) } else { None });
    if !def.uplink.is_empty() {
        let _ = sys::bridge_del_if(&def.name, &def.uplink);
    }
    // Detach any guest taps still enslaved (their VMs should be
    // stopped first; the caller checks).
    for iface in list_ifaces() {
        if iface.master == def.name {
            let _ = sys::link_set_master(&iface.name, None);
        }
    }
    let _ = sys::clear_iface_addr(&def.name);
    // SIOCBRDELBR refuses (EBUSY) while the bridge is up.
    let _ = sys::iface_down(&def.name);
    sys::bridge_delete(&def.name).map_err(|e| format!("ブリッジ {} 削除失敗: {e}", def.name))?;
    if !def.uplink.is_empty() {
        let _ = sys::iface_up(&def.uplink);
        match bridge_addr {
            Some((ip, mask)) => {
                let lease = sys::Lease {
                    addr: ip,
                    mask,
                    gateway: gw,
                    dns: Vec::new(),
                    lease_secs: 0,
                };
                let _ = apply_and_register(&def.uplink, &lease);
                update_host_identity(&def.uplink, ip);
            }
            None => {
                if let Ok(l) = sys::dhcp_acquire(&def.uplink, Duration::from_secs(4)) {
                    let ip = l.addr;
                    let _ = apply_and_register(&def.uplink, &l);
                    update_host_identity(&def.uplink, ip);
                }
            }
        }
    }
    let msg = format!("ブリッジ {} を削除しました", def.name);
    crate::state::log_line(format!("[net] {msg}"));
    Ok(msg)
}

/// Apply all configured bridges at boot (already-confirmed config,
/// so no pending/rollback timer). Failures are logged, not fatal:
/// the console GUI remains available to fix networking.
pub fn apply_all_bridges(settings: &Settings) {
    let _op = bridge_op_lock().lock().unwrap();
    for def in &settings.bridges {
        match apply_bridge_runtime(def) {
            Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
            Err(e) => crate::state::log_line(format!(
                "[net] ブリッジ {} の適用に失敗: {e}（本体GUI/シリアルで確認してください）",
                def.name
            )),
        }
    }
    // Boot fallback: a configured host bridge that failed must
    // not leave the host unreachable when a plain NIC could
    // still get an address. The console GUI remains the repair
    // path either way; this only restores management access.
    let host_bridge_failed = settings
        .bridges
        .iter()
        .any(|b| b.ip_mode != "none" && !b.uplink.is_empty() && sys::iface_addr(&b.name).is_none());
    if host_bridge_failed {
        if let Some(iface) = sys::find_interface() {
            crate::state::log_line(format!(
                "[net] ブリッジ適用失敗のため {iface} でDHCPフォールバックを試みます"
            ));
            if let Ok(lease) = sys::dhcp_acquire(&iface, Duration::from_secs(4)) {
                let ip = lease.addr;
                if apply_and_register(&iface, &lease).is_ok() {
                    update_host_identity(&iface, ip);
                    crate::state::log_line(format!(
                        "[net] フォールバックIP {} を {iface} に設定しました",
                        sys::fmt_ip(ip)
                    ));
                }
            }
        }
    }
    crate::vm::apply_vm_firewall_async();
}

/// Re-apply only bridges whose uplink is `uplink` (hotplug):
/// other working bridges are never disturbed (audit B-H2).
pub fn apply_bridges_for_uplink(settings: &Settings, uplink: &str) {
    let _op = bridge_op_lock().lock().unwrap();
    for def in settings.bridges.iter().filter(|b| b.uplink == uplink) {
        match apply_bridge_runtime(def) {
            Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
            Err(e) => crate::state::log_line(format!(
                "[net] ブリッジ {} の再適用に失敗: {e}（以前の状態を維持/フォールバックします）",
                def.name
            )),
        }
    }
    crate::vm::apply_vm_firewall_async();
}

// Pending network change with timeout rollback ---------------------------

struct Pending {
    description: String,
    deadline: Instant,
    prev: Option<BridgeDef>, // None = bridge did not exist
    new: Option<BridgeDef>,  // None = deletion
    prev_roles: Option<Vec<NicRoleDef>>,
    new_roles: Option<Vec<NicRoleDef>>,
}

/// Serializes whole bridge operations (apply/delete/confirm/
/// revert/boot-apply) so the pending check and the runtime
/// change can never interleave with another bridge operation.
fn bridge_op_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn pending() -> &'static Mutex<Option<Pending>> {
    static P: OnceLock<Mutex<Option<Pending>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(None))
}

pub fn pending_description() -> Option<(String, u64)> {
    let guard = pending().lock().unwrap();
    guard.as_ref().map(|p| {
        (
            p.description.clone(),
            p.deadline
                .saturating_duration_since(Instant::now())
                .as_secs(),
        )
    })
}

fn arm_pending(prev: Option<BridgeDef>, new: Option<BridgeDef>, description: String) {
    *pending().lock().unwrap() = Some(Pending {
        description,
        deadline: Instant::now() + Duration::from_secs(60),
        prev,
        new,
        prev_roles: None,
        new_roles: None,
    });
    spawn_pending_timer();
}

/// Create/update a bridge with a 60s confirm-or-revert window.
/// Persistence happens on confirm, so a change that cuts off the
/// Web GUI never becomes permanent.
/// Synchronous pre-validation for the Web GUI: the actual change
/// runs in a background thread after the HTTP response, because
/// moving the host IP between NIC and bridge kills the very TCP
/// connection that requested it.
pub fn validate_bridge_change(def: &BridgeDef) -> Result<(), String> {
    if pending().lock().unwrap().is_some() {
        return Err("確認待ちのネットワーク変更があります（先に確定か取消をしてください）".into());
    }
    validate_bridge_name_against(&def.name, &list_ifaces())?;
    let mut settings = crate::settings::get();
    settings.bridges.retain(|b| b.name != def.name);
    settings.bridges.push(def.clone());
    crate::settings::validate(&settings)
}

pub fn validate_bridge_delete(name: &str) -> Result<(), String> {
    if pending().lock().unwrap().is_some() {
        return Err("確認待ちのネットワーク変更があります（先に確定か取消をしてください）".into());
    }
    for st in crate::vm::statuses() {
        if st.running
            && st
                .def
                .nics
                .iter()
                .any(|n| n.mode == "bridge" && n.bridge == name)
        {
            return Err(format!(
                "VM {} がブリッジ {name} を使用中です（先に停止してください）",
                st.def.id
            ));
        }
    }
    if !crate::settings::get()
        .bridges
        .iter()
        .any(|b| b.name == name)
    {
        return Err(format!("ブリッジ {name} は設定にありません"));
    }
    Ok(())
}

pub fn apply_bridge_change(mut def: BridgeDef) -> Result<String, String> {
    // VM-role uplink: persist ip_mode=none so no later DHCP
    // renewal can put a management address on the guest LAN.
    if !def.uplink.is_empty() {
        let roles = effective_roles();
        if let Some(u) = list_ifaces().iter().find(|i| i.name == def.uplink) {
            if !role_is_mgmt(role_for_mac(&u.mac, &roles)) {
                def.ip_mode = "none".into();
                def.dhcp_server = false;
            }
        }
    }
    let _op = bridge_op_lock().lock().unwrap();
    if pending().lock().unwrap().is_some() {
        return Err("確認待ちのネットワーク変更があります（先に確定か取消をしてください）".into());
    }
    let mut settings = crate::settings::get();
    let prev = settings
        .bridges
        .iter()
        .find(|b| b.name == def.name)
        .cloned();
    // Validate the would-be config before touching the network.
    settings.bridges.retain(|b| b.name != def.name);
    settings.bridges.push(def.clone());
    crate::settings::validate(&settings)?;
    // Update diff: when the uplink changed, detach the old one
    // first (it may still be enslaved with no address), and stop
    // a DHCP server the new definition no longer wants.
    if let Some(prev) = &prev {
        if prev.uplink != def.uplink && !prev.uplink.is_empty() {
            let _ = sys::bridge_del_if(&prev.name, &prev.uplink);
            let _ = sys::iface_up(&prev.uplink);
        }
        if prev.dhcp_server && !def.dhcp_server {
            stop_dhcp_server(&def.name);
        }
    }
    let summary = match apply_bridge_runtime(&def) {
        Ok(msg) => msg,
        Err(e) => {
            // Restore the previous definition's runtime state.
            if let Some(prev) = &prev {
                let _ = apply_bridge_runtime(prev);
            }
            return Err(e);
        }
    };
    arm_pending(
        prev,
        Some(def),
        format!("{summary}。60秒以内に「確定」を押してください（押さないと自動で戻ります）"),
    );
    Ok(format!(
        "{summary}。接続できていることを確認して60秒以内に確定してください"
    ))
}

pub fn delete_bridge_change(name: &str) -> Result<String, String> {
    let _op = bridge_op_lock().lock().unwrap();
    if pending().lock().unwrap().is_some() {
        return Err("確認待ちのネットワーク変更があります（先に確定か取消をしてください）".into());
    }
    // Refuse while a running VM uses this bridge.
    for st in crate::vm::statuses() {
        if st.running
            && st
                .def
                .nics
                .iter()
                .any(|n| n.mode == "bridge" && n.bridge == name)
        {
            return Err(format!(
                "VM {} がブリッジ {name} を使用中です（先に停止してください）",
                st.def.id
            ));
        }
    }
    let settings = crate::settings::get();
    let prev = settings
        .bridges
        .iter()
        .find(|b| b.name == name)
        .cloned()
        .ok_or_else(|| format!("ブリッジ {name} は設定にありません"))?;
    let summary = teardown_bridge_runtime(&prev)?;
    arm_pending(
        Some(prev),
        None,
        format!("{summary}。60秒以内に「確定」を押してください（押さないと自動で戻ります）"),
    );
    Ok(format!(
        "{summary}。接続できていることを確認して60秒以内に確定してください"
    ))
}

pub fn confirm_pending() -> Result<String, String> {
    let _op = bridge_op_lock().lock().unwrap();
    let p = pending()
        .lock()
        .unwrap()
        .take()
        .ok_or("確認待ちのネットワーク変更はありません")?;
    let mut settings = crate::settings::get();
    if let Some(roles) = &p.new_roles {
        settings.nic_roles = roles.clone();
    }
    match &p.new {
        Some(def) => {
            settings.bridges.retain(|b| b.name != def.name);
            settings.bridges.push(def.clone());
        }
        None => {
            if let Some(prev) = &p.prev {
                settings.bridges.retain(|b| b.name != prev.name);
            }
        }
    }
    let saved = crate::settings::update(settings);
    if saved.is_ok() && p.new_roles.is_some() {
        *runtime_roles().lock().unwrap() = None;
    }
    if let Err(e) = saved {
        // Put the pending change back: runtime and config must
        // not silently diverge.
        *pending().lock().unwrap() = Some(p);
        return Err(format!(
            "設定保存に失敗しました（確定は保留のままです）: {e}"
        ));
    }
    Ok("ネットワーク変更を確定し、設定に保存しました".into())
}

pub fn revert_pending() -> Result<String, String> {
    let _op = bridge_op_lock().lock().unwrap();
    let p = pending()
        .lock()
        .unwrap()
        .take()
        .ok_or("確認待ちのネットワーク変更はありません")?;
    // Undo runtime: remove the new state, restore the previous.
    if let Some(prev_roles) = &p.prev_roles {
        *runtime_roles().lock().unwrap() = Some(prev_roles.clone());
        reconcile_inner(true);
        apply_firewall();
        *runtime_roles().lock().unwrap() = None;
        // Persisted settings already hold prev_roles (confirm
        // never happened), so reconcile once more from them.
        reconcile_inner(true);
        apply_firewall();
        return Ok("NIC役割変更を取り消し、元の状態に戻しました".into());
    }
    if let Some(new) = &p.new {
        let _ = teardown_bridge_runtime(new);
    }
    if let Some(prev) = &p.prev {
        apply_bridge_runtime(prev)?;
    }
    Ok("ネットワーク変更を取り消し、元の状態に戻しました".into())
}

// Guest TAP setup ---------------------------------------------------------

pub fn tap_name(vm_id: u32, nic_index: usize) -> String {
    format!("tap{vm_id}-{nic_index}")
}

/// Effective bridge for a NIC, creating the VLAN bridge on demand.
/// VLAN guests get a dedicated bridge enslaving the uplink's VLAN
/// sub-interface (or an isolated bridge when there is no uplink).
fn effective_bridge(nic: &NicDef) -> Result<String, String> {
    let settings = crate::settings::get();
    let def = settings
        .bridges
        .iter()
        .find(|b| b.name == nic.bridge)
        .cloned();
    if !Path::new(&format!("/sys/class/net/{}", nic.bridge)).exists() {
        match &def {
            Some(def) => {
                apply_bridge_runtime(def)?;
            }
            None => {
                return Err(format!(
                    "ブリッジ {} がありません（ホストのネットワーク設定で先に作成してください）",
                    nic.bridge
                ));
            }
        }
    }
    if nic.vlan == 0 {
        return Ok(nic.bridge.clone());
    }
    // yv<vid>-<hash of full bridge name>: two bridges sharing a
    // 4-char tail must not collide on one VLAN bridge.
    let vbridge = vlan_bridge_name(&nic.bridge, nic.vlan);
    load_net_modules();
    sys::bridge_create(&vbridge).map_err(|e| format!("VLANブリッジ {vbridge} 作成失敗: {e}"))?;
    let _ = sys::iface_up(&vbridge);
    if let Some(def) = &def {
        if !def.uplink.is_empty() {
            let vlan_if = format!("{}.{}", def.uplink, nic.vlan);
            if vlan_if.len() > 15 {
                return Err(format!("VLANインターフェース名が長すぎます: {vlan_if}"));
            }
            sys::vlan_create(&vlan_if, &def.uplink, nic.vlan)
                .map_err(|e| format!("VLAN {} 作成失敗: {e}", nic.vlan))?;
            let _ = sys::iface_up(&vlan_if);
            sys::bridge_add_if(&vbridge, &vlan_if)
                .map_err(|e| format!("VLAN {vlan_if} 接続失敗: {e}"))?;
        }
    }
    Ok(vbridge)
}

pub fn vlan_bridge_name(bridge: &str, vlan: u16) -> String {
    // FNV-1a over the full name, 6 hex chars, IFNAMSIZ-safe.
    let mut hash: u32 = 0x811c_9dc5;
    for b in bridge.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("yv{vlan}-{:06x}", hash & 0xff_ffff)
}

/// Create + enslave the TAP for one bridged NIC. Returns tap name.
pub fn prepare_guest_tap(vm_id: u32, nic_index: usize, nic: &NicDef) -> Result<String, String> {
    load_net_modules();
    let bridge = effective_bridge(nic)?;
    let tap = tap_name(vm_id, nic_index);
    sys::tap_create_persist(&tap).map_err(|e| format!("TAP {tap} 作成失敗: {e}"))?;
    sys::link_set_master(&tap, Some(&bridge))
        .map_err(|e| format!("TAP {tap} をブリッジ {bridge} へ接続失敗: {e}"))?;
    sys::iface_up(&tap).map_err(|e| format!("TAP {tap} 起動失敗: {e}"))?;
    Ok(tap)
}

pub fn cleanup_guest_taps(vm_id: u32) {
    for i in 0..4 {
        let tap = tap_name(vm_id, i);
        if Path::new(&format!("/sys/class/net/{tap}")).exists() {
            let _ = sys::link_delete(&tap);
        }
    }
    // VLAN bridges with no remaining members are removed so
    // they do not accumulate (the VLAN sub-interface goes too
    // when nothing else uses it).
    for iface in list_ifaces() {
        if iface.is_bridge && iface.name.starts_with("yv") {
            let members: Vec<IfaceInfo> = list_ifaces()
                .into_iter()
                .filter(|m| m.master == iface.name)
                .collect();
            let only_vlan = members
                .iter()
                .all(|m| m.name.contains('.') && !m.name.starts_with("tap"));
            if only_vlan {
                for m in &members {
                    let _ = sys::bridge_del_if(&iface.name, &m.name);
                    let _ = sys::link_delete(&m.name);
                }
                let _ = sys::iface_down(&iface.name);
                let _ = sys::bridge_delete(&iface.name);
            }
        }
    }
}

// DHCP server for internal bridges ---------------------------------------
//
// Minimal RFC2131 server so guests on an internal bridge (no LAN
// DHCP) still get addresses. Pool derived from the bridge mask
// (offsets 100..=199 in a /24-or-larger net), gateway/DNS =
// bridge address. Leases are collision-free by MAC and shown in
// the UI. Refused on bridges with a physical uplink (settings
// validation) so it can never answer on the real LAN.

/// Address pool offsets (first, last inclusive) inside the
/// subnet for the given mask.
pub fn dhcp_pool_offsets(mask: [u8; 4]) -> (u32, u32) {
    let bits = u32::from_be_bytes(mask).count_ones();
    if bits >= 31 {
        return (0, 0);
    }
    let size: u32 = 1u32 << (32 - bits).min(24);
    if size >= 256 {
        (100, 199)
    } else if size > 4 {
        (2, size - 2)
    } else {
        (0, 0)
    }
}

/// Collision-free lease offset: MAC-hash slot when free, else
/// the next free slot. Existing lease for the MAC wins.
pub fn dhcp_lease_offset(
    mac: &[u8; 6],
    taken: &std::collections::HashMap<[u8; 6], u32>,
    first: u32,
    last: u32,
) -> Option<u32> {
    if first == 0 && last == 0 {
        return None;
    }
    if let Some(existing) = taken.get(mac) {
        return Some(*existing);
    }
    let span = last - first + 1;
    let hash = mac.iter().fold(0u32, |a, b| a.wrapping_mul(31) + *b as u32);
    let start = hash % span;
    let used: std::collections::HashSet<u32> = taken.values().copied().collect();
    for i in 0..span {
        let candidate = first + ((start + i) % span);
        if !used.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct DhcpLease {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub expires_unix: i64,
}

/// Generation tokens: each start gets a fresh generation; a
/// stopping loop from a previous start can never be mistaken for
/// the current server, and two loops never both serve (B-M2).
fn dhcp_servers() -> &'static Mutex<HashMap<String, u64>> {
    static S: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dhcp_server_running(bridge: &str) -> bool {
    dhcp_servers()
        .lock()
        .unwrap()
        .get(bridge)
        .map(|g| *g != 0)
        .unwrap_or(false)
}

/// Drop expired leases and leases outside the current subnet
/// (subnet change must not keep handing out old-network IPs).
pub fn prune_dhcp_leases(
    leases: &mut Vec<DhcpLease>,
    now_unix: i64,
    host_ip: [u8; 4],
    mask: [u8; 4],
) {
    let network = u32::from_be_bytes(host_ip) & u32::from_be_bytes(mask);
    leases.retain(|l| {
        if l.expires_unix > 0 && l.expires_unix <= now_unix {
            return false;
        }
        match l.ip.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => u32::from(ip) & u32::from_be_bytes(mask) == network,
            Err(_) => false,
        }
    });
}

fn dhcp_leases() -> &'static Mutex<HashMap<String, Vec<DhcpLease>>> {
    static S: OnceLock<Mutex<HashMap<String, Vec<DhcpLease>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn leases_for(bridge: &str) -> Vec<DhcpLease> {
    let now = crate::state::unix_now();
    dhcp_leases()
        .lock()
        .unwrap()
        .get(bridge)
        .map(|list| {
            list.iter()
                .filter(|l| l.expires_unix == 0 || l.expires_unix > now)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn stop_dhcp_server(bridge: &str) {
    dhcp_servers()
        .lock()
        .unwrap()
        .insert(bridge.to_string(), 0);
}

fn start_dhcp_server(def: &BridgeDef) -> Result<(), String> {
    let (host_ip, mask) = sys::iface_addr(&def.name).ok_or_else(|| {
        format!(
            "ブリッジ {} にホストIPがないためDHCPサーバーを開始できません（静的IPを設定してください）",
            def.name
        )
    })?;
    // Clear leases from a previous subnet before serving.
    if let Some(list) = dhcp_leases().lock().unwrap().get_mut(&def.name) {
        prune_dhcp_leases(list, crate::state::unix_now(), host_ip, mask);
    }
    let generation = {
        static NEXT: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let mut servers = dhcp_servers().lock().unwrap();
        if servers.get(&def.name).map(|g| *g != 0).unwrap_or(false) {
            return Ok(());
        }
        let gen = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        servers.insert(def.name.clone(), gen);
        gen
    };
    let bridge = def.name.clone();
    std::thread::spawn(move || dhcp_server_loop(bridge, host_ip, mask, generation));
    Ok(())
}

fn dhcp_server_loop(bridge: String, host_ip: [u8; 4], mask: [u8; 4], generation: u64) {
    // SO_BINDTODEVICE before bind: the socket can never receive
    // or answer on another interface, even briefly. Retry while
    // the previous generation's socket is still closing.
    let mut socket = None;
    let mut last_err = String::new();
    for _ in 0..25 {
        if dhcp_servers().lock().unwrap().get(&bridge) != Some(&generation) {
            return;
        }
        match sys::udp_bind_device(&bridge, 67) {
            Ok(s) => {
                socket = Some(s);
                break;
            }
            Err(e) => {
                last_err = e.to_string();
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
    let socket = match socket {
        Some(s) => s,
        None => {
            crate::state::log_line(format!(
                "[net] DHCPサーバー {bridge} bind失敗: {last_err}"
            ));
            let mut servers = dhcp_servers().lock().unwrap();
            if servers.get(&bridge) == Some(&generation) {
                servers.insert(bridge, 0);
            }
            return;
        }
    };
    let _ = socket.set_broadcast(true);
    let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
    crate::state::log_line(format!(
        "[net] DHCPサーバー開始: {bridge} ({})",
        sys::fmt_ip(host_ip)
    ));
    let mut buf = vec![0u8; 2048];
    loop {
        if dhcp_servers().lock().unwrap().get(&bridge) != Some(&generation) {
            break;
        }
        let Ok((n, _peer)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let req = &buf[..n];
        if n < 240 || req[0] != 1 {
            continue;
        }
        // Options: message type (53), hostname (12), requested IP (50).
        let mut msg_type = 0u8;
        let mut hostname = String::new();
        let mut requested_ip: Option<[u8; 4]> = None;
        let mut o = 240;
        while o + 1 < n {
            let code = req[o];
            if code == 255 {
                break;
            }
            if code == 0 {
                o += 1;
                continue;
            }
            let len = req[o + 1] as usize;
            if o + 2 + len > n {
                break;
            }
            let data = &req[o + 2..o + 2 + len];
            match code {
                53 if len >= 1 => msg_type = data[0],
                12 => hostname = String::from_utf8_lossy(data).into_owned(),
                50 if len == 4 => requested_ip = Some([data[0], data[1], data[2], data[3]]),
                _ => {}
            }
            o += 2 + len;
        }
        if msg_type != 1 && msg_type != 3 {
            continue; // DISCOVER / REQUEST only
        }
        let mac: [u8; 6] = req[28..34].try_into().unwrap();
        let mac_text = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        // Collision-free pool assignment from the mask-derived
        // pool, honouring a free requested IP inside the pool.
        let (pool_first, pool_last) = dhcp_pool_offsets(mask);
        let network = u32::from_be_bytes(host_ip) & u32::from_be_bytes(mask);
        let Some(host_offset) = u32::from_be_bytes(host_ip).checked_sub(network) else {
            continue;
        };
        let taken: std::collections::HashMap<[u8; 6], u32> = {
            let mut leases = dhcp_leases().lock().unwrap();
            if let Some(list) = leases.get_mut(&bridge) {
                prune_dhcp_leases(list, crate::state::unix_now(), host_ip, mask);
            }
            leases
                .get(&bridge)
                .map(|list| {
                    list.iter()
                        .filter_map(|l| {
                            let mut m = [0u8; 6];
                            let parts: Vec<&str> = l.mac.split(':').collect();
                            if parts.len() != 6 {
                                return None;
                            }
                            for (i, part) in parts.iter().enumerate() {
                                m[i] = u8::from_str_radix(part, 16).ok()?;
                            }
                            let ip: std::net::Ipv4Addr = l.ip.parse().ok()?;
                            if u32::from(ip) & u32::from_be_bytes(mask) != network {
                                return None;
                            }
                            Some((m, u32::from(ip).checked_sub(network)?))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let offset = match requested_ip {
            Some(req) if u32::from_be_bytes(req) & u32::from_be_bytes(mask) == network => {
                let off = u32::from_be_bytes(req).saturating_sub(network);
                let taken_by_other = taken.iter().any(|(m, o)| *o == off && *m != mac);
                if off >= pool_first && off <= pool_last && off != host_offset && !taken_by_other {
                    Some(off)
                } else {
                    dhcp_lease_offset(&mac, &taken, pool_first, pool_last)
                }
            }
            _ => dhcp_lease_offset(&mac, &taken, pool_first, pool_last),
        };
        let Some(offset) = offset.filter(|o| *o != host_offset) else {
            crate::state::log_line(format!(
                "[net] DHCP {bridge}: プールが満杯のためリースを発行できません"
            ));
            continue;
        };
        let ip = (network + offset).to_be_bytes();
        {
            let mut leases = dhcp_leases().lock().unwrap();
            let list = leases.entry(bridge.clone()).or_default();
            list.retain(|l| l.mac != mac_text);
            list.push(DhcpLease {
                mac: mac_text.clone(),
                ip: sys::fmt_ip(ip),
                hostname: hostname.clone(),
                expires_unix: crate::state::unix_now() + 86400,
            });
        }
        // Build OFFER (2) / ACK (5).
        let mut p = vec![0u8; 300];
        p[0] = 2;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&req[4..8]); // xid
        p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast
        p[16..20].copy_from_slice(&ip); // yiaddr
        p[20..24].copy_from_slice(&host_ip); // siaddr
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&[99, 130, 83, 99]);
        let mut o = 240;
        let mut opt = |p: &mut Vec<u8>, o: &mut usize, code: u8, data: &[u8]| {
            p[*o] = code;
            p[*o + 1] = data.len() as u8;
            p[*o + 2..*o + 2 + data.len()].copy_from_slice(data);
            *o += 2 + data.len();
        };
        opt(&mut p, &mut o, 53, &[if msg_type == 1 { 2 } else { 5 }]);
        opt(&mut p, &mut o, 54, &host_ip);
        opt(&mut p, &mut o, 51, &86400u32.to_be_bytes());
        opt(&mut p, &mut o, 1, &mask);
        opt(&mut p, &mut o, 3, &host_ip);
        opt(&mut p, &mut o, 6, &host_ip);
        p[o] = 255;
        p.truncate(o + 1);
        if p.len() < 300 {
            p.resize(300, 0);
        }
        let _ = socket.send_to(&p, ("255.255.255.255", 68));
        crate::state::log_line(format!(
            "[net] DHCP {} {} -> {} ({})",
            bridge,
            mac_text,
            sys::fmt_ip(ip),
            if msg_type == 1 { "OFFER" } else { "ACK" }
        ));
    }
    crate::state::log_line(format!("[net] DHCPサーバー停止: {bridge}"));
}
// ------------------------------------------------- USB NIC hotplug ----
//
// Real-hardware USB Ethernet (UGREEN CM648 = Realtek RTL8156BG,
// 0bda:8156, r8152 driver) must work when plugged in after boot,
// not only when present during the boot-time modalias scan. There
// is no udev in this OS, so a watcher thread rescans sysfs every
// couple of seconds: fix Realtek mode/config quirks, autoload
// drivers for newly enumerated devices, bring new interfaces up,
// DHCP them when the host has no working address, re-enslave a
// configured bridge uplink that (re)appears, and log removals.

/// What to do with one enumerated USB device, decided purely from
/// its IDs and active configuration (unit-tested without hardware).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbNicAction {
    /// Nothing special; modalias autoload handles the driver.
    None,
    /// Realtek driver-CD / storage mode (0bda:8151, 0bda:1a2b):
    /// eject the fake CD-ROM so it re-enumerates as a NIC.
    EjectCdMode,
    /// Realtek NIC in a non-vendor configuration (CDC-ECM/NCM):
    /// select configuration 1 so r8152 binds instead of cdc_ether
    /// (the known RTL8156 half-duplex / no-carrier trap).
    SelectVendorConfig,
}

pub fn usb_nic_action(vendor: u16, product: u16, config: Option<u8>) -> UsbNicAction {
    if vendor != 0x0bda {
        return UsbNicAction::None;
    }
    match product {
        // Driver-install CD-ROM modes seen on RTL8153/8156 family
        // dongles. 8151 re-enumerates as 8153/8156 after eject;
        // 1a2b is the generic Realtek "DISK" mode.
        0x8151 | 0x1a2b => UsbNicAction::EjectCdMode,
        // RTL8152/8153/8155/8156(BG): vendor-specific config is #1.
        0x8152 | 0x8153 | 0x8155 | 0x8156 => match config {
            Some(c) if c != 1 => UsbNicAction::SelectVendorConfig,
            _ => UsbNicAction::None,
        },
        _ => UsbNicAction::None,
    }
}

/// Interface-set diff for hotplug logging/actions (pure, tested).
pub fn iface_diff(
    before: &std::collections::HashSet<String>,
    after: &std::collections::HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut added: Vec<String> = after.difference(before).cloned().collect();
    let mut removed: Vec<String> = before.difference(after).cloned().collect();
    added.sort();
    removed.sort();
    (added, removed)
}

fn usb_sysfs_u16(dir: &Path, name: &str) -> Option<u16> {
    std::fs::read_to_string(dir.join(name))
        .ok()
        .and_then(|t| u16::from_str_radix(t.trim(), 16).ok())
}

/// Eject a Realtek CD-mode device: find its sr block device and
/// issue CDROMEJECT. Best-effort; failure is logged, never fatal.
fn eject_cd_mode(dev_dir: &Path) -> bool {
    fn find_sr(dir: &Path, depth: usize) -> Option<String> {
        if depth > 6 {
            return None;
        }
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("sr") && name[2..].chars().all(|c| c.is_ascii_digit()) {
                return Some(name);
            }
            if entry.path().is_dir() {
                if let Some(found) = find_sr(&entry.path(), depth + 1) {
                    return Some(found);
                }
            }
        }
        None
    }
    let Some(sr) = find_sr(dev_dir, 0) else {
        return false;
    };
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/dev/{sr}"))
    else {
        return false;
    };
    use std::os::unix::io::AsRawFd;
    const CDROMEJECT: usize = 0x5309;
    extern "C" {
        fn ioctl(fd: i32, request: usize, ...) -> i32;
    }
    let rc = unsafe { ioctl(file.as_raw_fd(), CDROMEJECT, 0usize) };
    rc == 0
}

/// One watcher pass over USB devices: mode/config fixes.
/// Returns how many devices were acted on.
fn fix_usb_nic_modes(backoff: &mut HashMap<String, Instant>) -> usize {
    let mut acted = 0;
    let Ok(entries) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return 0;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let (Some(vendor), Some(product)) =
            (usb_sysfs_u16(&dir, "idVendor"), usb_sysfs_u16(&dir, "idProduct"))
        else {
            continue; // interface entry, not a device
        };
        let config = std::fs::read_to_string(dir.join("bConfigurationValue"))
            .ok()
            .and_then(|t| t.trim().parse::<u8>().ok());
        let action = usb_nic_action(vendor, product, config);
        if action != UsbNicAction::None {
            // Backoff: a device that stays in CD/CDC mode must
            // not be ejected/reconfigured (and logged) every 2s.
            let key = format!(
                "{}:{vendor:04x}:{product:04x}:{:?}",
                entry.file_name().to_string_lossy(),
                action
            );
            if backoff
                .get(&key)
                .map(|t| t.elapsed() < Duration::from_secs(30))
                .unwrap_or(false)
            {
                continue;
            }
            backoff.insert(key, Instant::now());
        }
        match action {
            UsbNicAction::None => {}
            UsbNicAction::EjectCdMode => {
                crate::state::log_line(format!(
                    "[net] USB {vendor:04x}:{product:04x} はドライバCDモードです。イジェクトしてNICモードへ切り替えます"
                ));
                if eject_cd_mode(&dir) {
                    acted += 1;
                } else {
                    crate::state::log_line(
                        "[net] CDモードのイジェクトに失敗しました（抜き差しで直ることがあります）"
                            .to_string(),
                    );
                }
            }
            UsbNicAction::SelectVendorConfig => {
                crate::state::log_line(format!(
                    "[net] USB {vendor:04x}:{product:04x} の構成をベンダー構成(1)へ切り替えます（r8152用）"
                ));
                if std::fs::write(dir.join("bConfigurationValue"), "1").is_ok() {
                    acted += 1;
                }
            }
        }
    }
    acted
}

/// True when the host is actually reachable: a plain NIC with
/// carrier+address, or a host bridge whose configured uplink is
/// present, carrier-up and enslaved. A bridge address alone
/// (guest taps raise carrier) does NOT count (audit B-H3).
fn host_has_working_addr() -> bool {
    let ifaces = list_ifaces();
    let roles = effective_roles();
    if ifaces.iter().any(|i| {
        !i.is_bridge
            && i.master.is_empty()
            && i.carrier
            && !i.addr.is_empty()
            && role_is_mgmt(role_for_mac(&i.mac, &roles))
    }) {
        return true;
    }
    crate::settings::get().bridges.iter().any(|b| {
        b.ip_mode != "none"
            && !b.uplink.is_empty()
            && ifaces
                .iter()
                .any(|i| i.name == b.name && !i.addr.is_empty())
            && ifaces
                .iter()
                .any(|i| i.name == b.uplink && i.carrier && i.master == b.name)
    })
}

fn clear_host_identity() {
    *crate::state::shared().iface.lock().unwrap() = None;
    *crate::state::shared().ip.lock().unwrap() = None;
    *crate::state::shared().mac.lock().unwrap() = None;
}

/// Bring a newly appeared interface into service.
fn on_iface_added(name: &str) {
    let _ = sys::iface_up(name);
    // Give autonegotiation a moment so the log shows real speed.
    std::thread::sleep(Duration::from_millis(800));
    let info = list_ifaces().into_iter().find(|i| i.name == name);
    if let Some(i) = &info {
        crate::state::log_line(format!(
            "[net] インターフェース {name} が現れました（ドライバ {}{}、リンク {} {}、MTU {}）",
            if i.driver.is_empty() { "不明" } else { &i.driver },
            if i.usb { "、USB" } else { "" },
            if i.carrier { "有" } else { "無" },
            i.speed_label(),
            i.mtu
        ));
        if i.is_bridge {
            return;
        }
    }
    let settings = crate::settings::get();
    if let Some(i) = &info {
        let role = role_for_mac(&i.mac, &effective_roles()).to_string();
        if role == "unused" {
            let _ = sys::iface_down(name);
            crate::state::log_line(format!("[net] {name} は未使用役割のためリンクを落とします"));
            return;
        }
        if role == "vm" && !settings.bridges.iter().any(|b| b.uplink == name) {
            crate::state::log_line(format!(
                "[net] {name} はVMネットワーク用役割です（ホストIPなし・管理面遮断）"
            ));
            reconcile_network(false);
            return;
        }
    }
    // Configured bridge whose uplink just (re)appeared: re-apply so
    // the USB NIC is enslaved again (removal drops the enslavement).
    let uplink_of = settings
        .bridges
        .iter()
        .any(|b| b.uplink == name);
    if uplink_of {
        crate::state::log_line(format!(
            "[net] {name} はブリッジのアップリンクです。再適用します"
        ));
        apply_bridges_for_uplink(&settings, name);
        // Bridge working again: drop any fallback plain-NIC
        // address; if it failed, reconcile falls back (B-H3).
        reconcile_network(true);
        return;
    }
    if host_has_working_addr() {
        crate::state::log_line(format!(
            "[net] {name} はブリッジのアップリンク候補として使えます（ホスト設定→ネットワーク）"
        ));
        reconcile_network(false);
        return;
    }
    // Host has no working address (e.g. booted with only an
    // unplugged onboard port, CM648 plugged in later): DHCP here.
    for attempt in 1..=3 {
        match sys::dhcp_acquire(name, Duration::from_secs(4)) {
            Ok(lease) => {
                let ip = lease.addr;
                if apply_and_register(name, &lease).is_ok() {
                    update_host_identity(name, ip);
                    crate::state::log_line(format!(
                        "[net] {name} でDHCP取得: {}（Web GUIはこのアドレス）",
                        sys::fmt_ip(ip)
                    ));
                    return;
                }
            }
            Err(e) => {
                crate::state::log_line(format!(
                    "[net] {name} DHCP試行{attempt}失敗: {e}"
                ));
                std::thread::sleep(Duration::from_millis(600));
            }
        }
    }
}

fn on_iface_removed(name: &str) {
    crate::state::log_line(format!(
        "[net] インターフェース {name} が消えました（USB抜去？）"
    ));
    let settings = crate::settings::get();
    if settings.bridges.iter().any(|b| b.uplink == name) {
        crate::state::log_line(format!(
            "[net] 警告: ブリッジのアップリンク {name} が外れました。再接続で自動復旧します"
        ));
    }
    clear_lease(name);
    let was_host = crate::state::shared()
        .iface
        .lock()
        .unwrap()
        .as_deref()
        == Some(name);
    // Bridge uplink gone (or host NIC gone): fall back to any
    // other carrier-up NIC immediately; bridge config is kept
    // and re-applied when the uplink returns (audit B-H3).
    reconcile_network(true);
    if was_host && !host_has_working_addr() {
        clear_host_identity();
        crate::state::log_line(
            "[net] ホストIPが無くなりました。NICを接続すると自動でDHCPします".to_string(),
        );
    }
}


/// Single-active-host-interface selection (pure, unit-tested):
/// among non-bridge, non-enslaved interfaces with carrier, prefer
/// one already holding an address, then wired over USB, then name.
/// Returns the active interface name, if any has link.
pub fn select_active_iface(ifaces: &[IfaceInfo]) -> Option<String> {
    select_active_iface_tentative(ifaces, &tentative_ifaces())
}

/// Like select_active_iface, but an interface holding only a
/// tentative (fallback/migrated) address loses to a real lease
/// and to a carrier-up interface that could DHCP (audit B-H4).
pub fn select_active_iface_tentative(
    ifaces: &[IfaceInfo],
    tentative: &std::collections::HashSet<String>,
) -> Option<String> {
    let rank = |i: &IfaceInfo| -> u8 {
        if !i.addr.is_empty() && !tentative.contains(&i.name) {
            0 // real lease
        } else if i.addr.is_empty() {
            1 // can DHCP
        } else {
            2 // tentative only
        }
    };
    let roles = effective_roles();
    let mut cands: Vec<&IfaceInfo> = ifaces
        .iter()
        .filter(|i| {
            !i.is_bridge
                && i.master.is_empty()
                && i.carrier
                && role_is_mgmt(role_for_mac(&i.mac, &roles))
        })
        .collect();
    cands.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then(a.usb.cmp(&b.usb))
            .then(a.name.cmp(&b.name))
    });
    cands.first().map(|i| i.name.clone())
}

/// Interfaces holding a stale address: link down (and not a bridge
/// or enslaved port, whose address state is managed elsewhere).
pub fn stale_ifaces(ifaces: &[IfaceInfo]) -> Vec<String> {
    ifaces
        .iter()
        .filter(|i| !i.is_bridge && i.master.is_empty() && !i.carrier && !i.addr.is_empty())
        .map(|i| i.name.clone())
        .collect()
}

/// Enforce the single-active policy. Runs every watcher pass
/// (on the net worker thread, never blocking the watcher):
/// 1. link-down interfaces lose address+routes (the v0.5.2 bug);
/// 2. a working host bridge (uplink carrier+enslaved+address)
///    clears fallback plain-NIC addresses;
/// 3. bridge uplink gone/down -> fallback DHCP on another NIC,
///    bridge config kept for its return (audit B-H3);
/// 4. tentative addresses keep retrying real DHCP (B-H4);
/// 5. bridge operations in progress are never raced (B-M3).
pub fn reconcile_network(allow_dhcp: bool) {
    // Never race a bridge apply/delete/pending operation.
    let Ok(_op) = bridge_op_lock().try_lock() else {
        return;
    };
    reconcile_inner(allow_dhcp);
    apply_firewall();
    crate::vm::apply_vm_firewall_async();
}

fn reconcile_inner(allow_dhcp: bool) {
    let settings = crate::settings::get();
    let roles = effective_roles();
    let ifaces = list_ifaces();
    for name in stale_ifaces(&ifaces) {
        sys::clear_iface_config(&name);
        clear_lease(&name);
    }
    // Role separation: vm/unused plain NICs never hold a host
    // address; unused links go down. VM-uplink bridges never
    // hold a host IP either (guest LAN must not see management).
    for i in &ifaces {
        if i.is_bridge {
            let vm_bridge = settings
                .bridges
                .iter()
                .find(|b| b.name == i.name)
                .map(|b| {
                    !b.uplink.is_empty()
                        && ifaces
                            .iter()
                            .find(|u| u.name == b.uplink)
                            .map(|u| !role_is_mgmt(role_for_mac(&u.mac, &roles)))
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if vm_bridge && !i.addr.is_empty() {
                sys::clear_iface_config(&i.name);
                clear_lease(&i.name);
            }
        } else if i.master.is_empty() {
            let role = role_for_mac(&i.mac, &roles);
            if !role_is_mgmt(role) && !i.addr.is_empty() {
                sys::clear_iface_config(&i.name);
                clear_lease(&i.name);
            }
            if role == "unused" && i.carrier {
                let _ = sys::iface_down(&i.name);
            }
        }
    }
    let host_bridges: Vec<&BridgeDef> = settings
        .bridges
        .iter()
        .filter(|b| {
            !b.uplink.is_empty()
                && ifaces
                    .iter()
                    .find(|u| u.name == b.uplink)
                    .map(|u| role_is_mgmt(role_for_mac(&u.mac, &roles)))
                    .unwrap_or(false)
        })
        .collect();
    let ifaces = list_ifaces();
    // Working host bridge?
    for b in &host_bridges {
        let uplink_ok = ifaces
            .iter()
            .any(|i| i.name == b.uplink && i.carrier && i.master == b.name);
        let bridge_ip = sys::iface_addr(&b.name).map(|(ip, _)| ip);
        if uplink_ok {
            if let Some(ip) = bridge_ip {
                // Clear fallback plain-NIC addresses.
                for other in ifaces.iter().filter(|i| {
                    !i.is_bridge && i.master.is_empty() && !i.addr.is_empty()
                }) {
                    sys::clear_iface_config(&other.name);
                    clear_lease(&other.name);
                }
                update_host_identity(&b.name, ip);
                return;
            }
            // Uplink fine but bridge has no address: DHCP on the
            // bridge (dhcp mode) before falling back elsewhere.
            // ip_mode=none bridges whose uplink just became the
            // management NIC (role swap) must still give the
            // host an address, or management is lost entirely.
            if allow_dhcp
                && (b.ip_mode == "dhcp"
                    || (b.ip_mode == "none" && management_ips().is_empty()))
            {
                if let Ok(lease) = sys::dhcp_acquire(&b.name, Duration::from_secs(4)) {
                    if apply_and_register(&b.name, &lease).is_ok() {
                        update_host_identity(&b.name, lease.addr);
                        crate::state::log_line(format!(
                            "[net] ブリッジ {} でDHCP取得: {}",
                            b.name,
                            sys::fmt_ip(lease.addr)
                        ));
                        return;
                    }
                }
            }
        }
    }
    // Plain-NIC path: no host bridge, or its uplink is gone/down
    // (fallback), or it has no address yet.
    let ifaces = list_ifaces();
    let Some(active) = select_active_iface(&ifaces) else {
        // Nothing with link: identity must not claim a stale IP.
        if !host_has_working_addr() {
            let cur = crate::state::shared().iface.lock().unwrap().clone();
            if let Some(cur) = cur {
                if !ifaces.iter().any(|i| i.name == cur && !i.addr.is_empty()) {
                    clear_host_identity();
                }
            }
        }
        return;
    };
    let info = ifaces.iter().find(|i| i.name == active).unwrap().clone();
    let tentative = lease_is_tentative(&active);
    if !info.addr.is_empty() && !tentative {
        for other in ifaces.iter().filter(|i| {
            i.name != active && !i.is_bridge && i.master.is_empty() && !i.addr.is_empty()
        }) {
            sys::clear_iface_config(&other.name);
            clear_lease(&other.name);
        }
        if let Some((ip, _)) = sys::iface_addr(&active) {
            let cur = crate::state::shared().iface.lock().unwrap().clone();
            if cur.as_deref() != Some(&active) {
                crate::state::log_line(format!(
                    "[net] アクティブインターフェース: {active} {}（Web GUIはこのアドレス）",
                    sys::fmt_ip(ip)
                ));
                sys::gratuitous_arp(&active, ip);
            }
            update_host_identity(&active, ip);
        }
        return;
    }
    if !allow_dhcp {
        // Tentative address still serves as management access
        // until a real lease replaces it.
        if tentative {
            if let Some((ip, _)) = sys::iface_addr(&active) {
                update_host_identity(&active, ip);
            }
        }
        return;
    }
    // DHCP on the active iface; if it only holds a tentative
    // address, also try other carrier-up NICs (B-H4).
    let mut targets = vec![active.clone()];
    if tentative {
        for i in &ifaces {
            if i.name != active
                && !i.is_bridge
                && i.master.is_empty()
                && i.carrier
                && role_is_mgmt(role_for_mac(&i.mac, &roles))
            {
                targets.push(i.name.clone());
            }
        }
    }
    for target in targets {
        match sys::dhcp_acquire(&target, Duration::from_secs(4)) {
            Ok(lease) => {
                for other in list_ifaces().iter().filter(|i| {
                    i.name != target
                        && !i.is_bridge
                        && i.master.is_empty()
                        && !i.addr.is_empty()
                }) {
                    sys::clear_iface_config(&other.name);
                    clear_lease(&other.name);
                }
                if apply_and_register(&target, &lease).is_ok() {
                    update_host_identity(&target, lease.addr);
                    crate::state::log_line(format!(
                        "[net] {target} でDHCP取得: {}（Web GUIはこのアドレス）",
                        sys::fmt_ip(lease.addr)
                    ));
                    return;
                }
            }
            Err(e) => {
                crate::state::log_line(format!("[net] {target} DHCP失敗: {e}"))
            }
        }
    }
}

/// ネットワーク診断: link/IP/route/gateway-ping/ARP self-check,
/// human lines for the console GUI (and log).
pub fn network_diagnosis() -> Vec<String> {
    let mut out = Vec::new();
    let ifaces = list_ifaces();
    let active = select_active_iface(&ifaces);
    for i in &ifaces {
        out.push(format!(
            "{} {}{} リンク:{} {} IP:{}{}",
            i.name,
            if i.is_bridge { "ブリッジ" } else if i.usb { "USB NIC" } else { "NIC" },
            if i.driver.is_empty() { String::new() } else { format!("({})", i.driver) },
            if i.carrier { "有" } else { "無" },
            i.speed_label(),
            if i.addr.is_empty() { "なし" } else { &i.addr },
            if active.as_deref() == Some(&i.name) { " ←アクティブ" } else { "" }
        ));
        if !i.is_bridge {
            out.push(format!(
                "  役割: {}（MAC {}）",
                crate::settings::role_label(role_for_mac(&i.mac, &effective_roles())),
                i.mac
            ));
        }
        if !i.carrier && !i.addr.is_empty() && !i.is_bridge && i.master.is_empty() {
            out.push(format!("  警告: {} はリンク無しなのにIP {} が残っています（古いIP）", i.name, i.addr));
        }
    }
    match sys::default_gateway() {
        Some((gw, dev)) => {
            out.push(format!("デフォルトゲートウェイ: {} ({dev})", sys::fmt_ip(gw)));
            if active.as_deref() != Some(&dev) && !dev.starts_with("vmbr") {
                out.push(format!("  警告: 経路がアクティブでない {dev} を向いています"));
            }
            match sys::ping_once(gw, Duration::from_secs(2)) {
                Ok(d) => out.push(format!("ゲートウェイping: OK ({:.1}ms)", d.as_secs_f64() * 1000.0)),
                Err(e) => out.push(format!("ゲートウェイping: 失敗（{e}）")),
            }
        }
        None => out.push("デフォルトゲートウェイ: なし（経路がありません）".to_string()),
    }
    let dns = sys::dns_servers();
    out.push(format!("DNS: {}", if dns.is_empty() { "なし".into() } else { dns.join(", ") }));
    let arp = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    let entries: Vec<&str> = arp.lines().skip(1).filter(|l| !l.contains("00:00:00:00:00:00")).collect();
    out.push(format!("ARPエントリ: {}件", entries.len()));
    for e in entries.iter().take(4) {
        let f: Vec<&str> = e.split_whitespace().collect();
        if f.len() >= 6 {
            out.push(format!("  {} = {} ({})", f[0], f[3], f[5]));
        }
    }
    out
}

/// Spawn the hotplug watcher (PID 1 / real hardware only).
/// Also covers the boot race: a USB NIC still enumerating when the
/// boot-time modalias scan ran appears here within seconds.
enum NetEvent {
    Added(String),
    Removed(String),
    Reconcile(bool),
}

fn net_queue() -> &'static Mutex<Vec<NetEvent>> {
    static Q: OnceLock<Mutex<Vec<NetEvent>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(Vec::new()))
}

/// Queue network work for the single net worker thread so DHCP
/// retries never block hotplug detection (audit B-M9). Reconcile
/// requests coalesce; add/remove events are never dropped.
fn queue_net_event(ev: NetEvent) {
    let mut q = net_queue().lock().unwrap();
    if let NetEvent::Reconcile(allow) = ev {
        if let Some(NetEvent::Reconcile(existing)) =
            q.iter_mut().find(|e| matches!(e, NetEvent::Reconcile(_)))
        {
            *existing = *existing || allow;
            return;
        }
    }
    q.push(ev);
}

fn spawn_net_worker() {
    static STARTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| loop {
        let ev = {
            let mut q = net_queue().lock().unwrap();
            if q.is_empty() {
                None
            } else {
                Some(q.remove(0))
            }
        };
        match ev {
            Some(ev) => {
                let _ =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match ev {
                        NetEvent::Added(name) => on_iface_added(&name),
                        NetEvent::Removed(name) => on_iface_removed(&name),
                        NetEvent::Reconcile(allow) => reconcile_network(allow),
                    }));
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    });
}

pub fn spawn_hotplug_watcher() {
    spawn_net_worker();
    spawn_lease_renewal();
    std::thread::spawn(|| {
        let mut known: std::collections::HashSet<String> =
            sys::list_interfaces().into_iter().collect();
        // Track link speed per iface to log 1G -> 2.5G renegotiation.
        let mut speeds: HashMap<String, i64> = HashMap::new();
        let mut usb_backoff: HashMap<String, Instant> = HashMap::new();
        let mut pass: u64 = 0;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            pass += 1;
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fix_usb_nic_modes(&mut usb_backoff);
                sys::autoload_modalias();
                let now: std::collections::HashSet<String> =
                    sys::list_interfaces().into_iter().collect();
                let (added, removed) = iface_diff(&known, &now);
                for name in &removed {
                    queue_net_event(NetEvent::Removed(name.clone()));
                    speeds.remove(name);
                }
                for name in &added {
                    queue_net_event(NetEvent::Added(name.clone()));
                }
                known = now;
                // Single-active policy + stale-IP cleanup (v0.5.3).
                // DHCP at most every ~10s to avoid hammering.
                queue_net_event(NetEvent::Reconcile(pass % 5 == 1));
                for i in list_ifaces() {
                    if i.carrier && i.speed_mbps > 0 {
                        let prev = speeds.insert(i.name.clone(), i.speed_mbps);
                        if let Some(prev) = prev {
                            if prev != i.speed_mbps {
                                crate::state::log_line(format!(
                                    "[net] {} リンク速度 {} → {}",
                                    i.name,
                                    format_speed_mbps(prev),
                                    i.speed_label()
                                ));
                            }
                        }
                    }
                }
            }));
        }
    });
}


#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, carrier: bool, addr: &str, usb: bool) -> IfaceInfo {
        IfaceInfo {
            name: name.into(), mac: String::new(), carrier,
            operstate: String::new(), master: String::new(), is_bridge: false,
            addr: addr.into(), driver: String::new(), speed_mbps: 0,
            duplex: String::new(), mtu: 1500, usb,
        }
    }

    #[test]
    fn single_active_and_stale_detection() {
        // Real-hardware photo: eth0 tg3 dead with stale fallback IP,
        // eth2 CM648 link-up with DHCP address.
        let ifaces = vec![
            iface("eth0", false, "10.0.2.15/24", false),
            iface("eth1", false, "", false),
            iface("eth2", true, "10.0.2.30/21", true),
        ];
        assert_eq!(select_active_iface(&ifaces).as_deref(), Some("eth2"));
        assert_eq!(stale_ifaces(&ifaces), vec!["eth0".to_string()]);
        // Wired with address beats USB without; address beats wired.
        let ifaces = vec![iface("eth0", true, "", false), iface("eth2", true, "10.0.2.30/21", true)];
        assert_eq!(select_active_iface(&ifaces).as_deref(), Some("eth2"));
        let ifaces = vec![iface("eth0", true, "10.0.2.10/24", false), iface("eth2", true, "10.0.2.30/21", true)];
        assert_eq!(select_active_iface(&ifaces).as_deref(), Some("eth0"));
        // No link anywhere: no active.
        let ifaces = vec![iface("eth0", false, "10.0.2.15/24", false)];
        assert_eq!(select_active_iface(&ifaces), None);
    }

    #[test]
    fn dhcp_pool_and_lease_no_collision() {
        assert_eq!(dhcp_pool_offsets([255, 255, 255, 0]), (100, 199));
        assert_eq!(dhcp_pool_offsets([255, 255, 255, 240]), (2, 14));
        assert_eq!(dhcp_pool_offsets([255, 255, 255, 254]), (0, 0));
        let mut taken = std::collections::HashMap::new();
        let mut offsets = Vec::new();
        for i in 0..50u8 {
            let mac = [0x52, 0x54, 0, 0, 0, i];
            let off = dhcp_lease_offset(&mac, &taken, 100, 199).unwrap();
            assert!(!offsets.contains(&off), "collision at {off}");
            offsets.push(off);
            taken.insert(mac, off);
        }
        // Same MAC keeps its lease; full pool returns None.
        let mac = [0x52, 0x54, 0, 0, 0, 0];
        assert_eq!(dhcp_lease_offset(&mac, &taken, 100, 199), Some(offsets[0]));
        let full: std::collections::HashMap<[u8; 6], u32> =
            [([1, 1, 1, 1, 1, 1], 100), ([2, 2, 2, 2, 2, 2], 101)]
                .into_iter()
                .collect();
        assert!(dhcp_lease_offset(&[1, 2, 3, 4, 5, 6], &full, 100, 101).is_none());
        // VLAN bridge names differ for same-tail bridges.
        assert_ne!(vlan_bridge_name("vmbr0", 10), vlan_bridge_name("xxbr0", 10));
        assert!(vlan_bridge_name("vmbr0", 4094).len() <= 15);
    }


    #[test]
    fn usb_nic_cm648_actions() {
        // UGREEN CM648 = RTL8156BG, 0bda:8156, vendor config #1.
        assert_eq!(usb_nic_action(0x0bda, 0x8156, Some(1)), UsbNicAction::None);
        assert_eq!(usb_nic_action(0x0bda, 0x8156, None), UsbNicAction::None);
        // CDC-ECM/NCM config selected -> force vendor config for r8152.
        assert_eq!(
            usb_nic_action(0x0bda, 0x8156, Some(2)),
            UsbNicAction::SelectVendorConfig
        );
        assert_eq!(
            usb_nic_action(0x0bda, 0x8153, Some(3)),
            UsbNicAction::SelectVendorConfig
        );
        // Driver-CD modes get ejected.
        assert_eq!(usb_nic_action(0x0bda, 0x8151, Some(1)), UsbNicAction::EjectCdMode);
        assert_eq!(usb_nic_action(0x0bda, 0x1a2b, Some(1)), UsbNicAction::EjectCdMode);
        // Other vendors / Realtek non-NIC devices untouched.
        assert_eq!(usb_nic_action(0x0b95, 0x1790, Some(2)), UsbNicAction::None);
        assert_eq!(usb_nic_action(0x0bda, 0x8771, Some(2)), UsbNicAction::None);
    }

    #[test]
    fn hotplug_diff_and_speed_labels() {
        let before: std::collections::HashSet<String> =
            ["eth0".to_string()].into_iter().collect();
        let after: std::collections::HashSet<String> =
            ["eth0".to_string(), "eth1".to_string()].into_iter().collect();
        let (added, removed) = iface_diff(&before, &after);
        assert_eq!(added, vec!["eth1".to_string()]);
        assert!(removed.is_empty());
        let (added, removed) = iface_diff(&after, &before);
        assert!(added.is_empty());
        assert_eq!(removed, vec!["eth1".to_string()]);
        assert_eq!(format_speed_mbps(2500), "2.5Gbps");
        assert_eq!(format_speed_mbps(1000), "1Gbps");
        assert_eq!(format_speed_mbps(100), "100Mbps");
        assert_eq!(format_speed_mbps(0), "-");
        assert_eq!(format_speed_mbps(-1), "-");
        assert_eq!(format_speed_mbps(10000), "10Gbps");
        assert_eq!(format_speed_mbps(25000), "25Gbps");
        assert_eq!(format_speed_mbps(40000), "40Gbps");
        assert_eq!(format_speed_mbps(100000), "100Gbps");
    }

    #[test]
    fn pci_presets_and_unsupported_nic() {
        assert_eq!(pci_preset("030000", "10de", "1c03").0, "GPU");
        assert!(pci_preset("030000", "10de", "1c03").1.contains("GTX 1060"));
        assert_eq!(pci_preset("020000", "8086", "10fb").0, "NIC");
        assert_eq!(pci_preset("010802", "144d", "a808").0, "NVMe");
        assert_eq!(pci_preset("0c0330", "8086", "a36d").0, "USBコントローラ");
        let dev = PciDevice {
            addr: "0000:03:00.0".into(), vendor: "1234".into(), device: "5678".into(),
            class: "020000".into(), class_label: "ネットワーク".into(), driver: String::new(),
            iommu_group: Some(5), group_members: vec!["0000:03:00.0".into()],
            boot_vga: false, in_use_reason: String::new(), reset_supported: true,
            preset: "NIC".into(), note: String::new(), net_ifaces: vec![],
        };
        assert!(dev.is_unsupported_nic());
        assert!(dev.label().contains("リセット可"));
    }

    #[test]
    fn vfio_args_multifunction() {
        let mut def = crate::vm::new_default(101, "gpu");
        def.pci_passthrough = vec![
            PciDef {
                addr: "0000:01:00.0".into(),
                romfile: String::new(),
                x_vga: false,
            },
            PciDef {
                addr: "0000:01:00.1".into(),
                romfile: String::new(),
                x_vga: false,
            },
            PciDef {
                addr: "0000:02:00.0".into(),
                romfile: "gpu.rom".into(),
                x_vga: true,
            },
        ];
        let args = vfio_qemu_args(&def);
        assert_eq!(args.len(), 6);
        assert!(
            args[1].contains("addr=0x10.0,multifunction=on"),
            "{}",
            args[1]
        );
        assert!(args[3].contains("addr=0x10.1"), "{}", args[3]);
        assert!(args[5].contains("addr=0x11.0"), "{}", args[5]);
        assert!(args[5].contains("x-vga=on"), "{}", args[5]);
        assert!(args[5].contains("romfile="), "{}", args[5]);
    }

    #[test]
    fn bridge_name_collision_and_tentative_selection() {
        let ifaces = vec![iface("eth0", true, "10.0.2.10/24", false)];
        assert!(validate_bridge_name_against("eth0", &ifaces).is_err());
        assert!(validate_bridge_name_against("vmbr0", &ifaces).is_ok());
        let mut br = iface("vmbr0", true, "10.0.2.10/24", false);
        br.is_bridge = true;
        assert!(validate_bridge_name_against("vmbr0", &[br]).is_ok());
        // Tentative fallback loses to a NIC that can DHCP, and to
        // a real lease.
        let ifaces = vec![
            iface("eth0", true, "10.0.2.15/24", false),
            iface("eth2", true, "", true),
        ];
        let tentative: std::collections::HashSet<String> =
            ["eth0".to_string()].into_iter().collect();
        assert_eq!(
            select_active_iface_tentative(&ifaces, &tentative).as_deref(),
            Some("eth2")
        );
        let ifaces = vec![
            iface("eth0", true, "10.0.2.15/24", false),
            iface("eth2", true, "10.0.2.30/21", true),
        ];
        assert_eq!(
            select_active_iface_tentative(&ifaces, &tentative).as_deref(),
            Some("eth2")
        );
    }

    #[test]
    fn dhcp_lease_prune_expiry_and_subnet() {
        let mut leases = vec![
            DhcpLease { mac: "aa".into(), ip: "192.168.99.100".into(), hostname: String::new(), expires_unix: 2000 },
            DhcpLease { mac: "bb".into(), ip: "192.168.99.101".into(), hostname: String::new(), expires_unix: 500 },
            DhcpLease { mac: "cc".into(), ip: "10.0.0.100".into(), hostname: String::new(), expires_unix: 2000 },
        ];
        prune_dhcp_leases(&mut leases, 1000, [192, 168, 99, 1], [255, 255, 255, 0]);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].mac, "aa");
    }

    #[test]
    fn nic_roles_firewall_and_lockout() {
        use crate::settings::NicRoleDef;
        let mut eth0 = iface("eth0", true, "10.0.2.15/24", false);
        eth0.mac = "aa:bb:cc:00:00:01".into();
        let mut eth1 = iface("eth1", true, "", false);
        eth1.mac = "aa:bb:cc:00:00:02".into();
        let mut vmbr1 = iface("vmbr1", true, "192.168.99.1/24", false);
        vmbr1.is_bridge = true;
        let ifaces = vec![eth0, eth1, vmbr1];
        let roles = vec![
            NicRoleDef { mac: "AA:BB:CC:00:00:01".into(), role: "mgmt".into() },
            NicRoleDef { mac: "aa:bb:cc:00:00:02".into(), role: "vm".into() },
        ];
        assert_eq!(role_for_mac("aa:bb:cc:00:00:01", &roles), "mgmt");
        assert_eq!(role_for_mac("aa:bb:cc:00:00:99", &roles), "both");
        assert!(validate_roles(&roles, &ifaces).is_ok());
        // Locking ourselves out is refused.
        let lockout = vec![
            NicRoleDef { mac: "aa:bb:cc:00:00:01".into(), role: "vm".into() },
            NicRoleDef { mac: "aa:bb:cc:00:00:02".into(), role: "unused".into() },
        ];
        assert!(validate_roles(&lockout, &ifaces).is_err());
        let rules = firewall_rules(&ifaces, &roles, &[], 8080, 8443);
        // VM NIC + internal bridge + guest taps dropped; mgmt not.
        assert!(rules.contains("\"eth1\""));
        assert!(rules.contains("\"vmbr1\""));
        assert!(rules.contains("\"tap*\""));
        assert!(!rules.contains("\"eth0\""));
        assert!(rules.contains("8443"));
        assert!(rules.contains("5900-6999"));
        assert!(rules.contains("14400-16299"));
    }

    #[test]
    fn pci_class_labels() {
        assert_eq!(pci_class_label("030000"), "GPU/ディスプレイ");
        assert_eq!(pci_class_label("040300"), "マルチメディア（GPU音声等）");
        assert_eq!(pci_class_label("060000"), "ブリッジ/チップセット");
    }
}
