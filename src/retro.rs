//! Retro machines (v0.12.0, feature 7): PC-98 / X68000 / MSX.
//!
//! Engine choice, from the 2026-12-21 investigation (all runs
//! below were done headless against the exact binaries YadoOS
//! would ship or their closest equivalent):
//!
//! * X68000 and MSX run on the MAME 0.285 binary already bundled
//!   for FM TOWNS (build.py `extract_mame`), so they add no
//!   engine bytes. They reuse the towns Lua frame/input bridge
//!   and its RFB server; this module only generalises the parts
//!   towns.rs hard-codes (driver name, ROM set, mouse ioport
//!   tags, keyboard field names). See "Bridge reuse" below.
//! * PC-98 runs on DOSBox-X (`machine=pc98`): it boots with no
//!   system ROM at all (verified: Ubuntu dosbox-x 2024.03.01,
//!   Xvfb, `machine=pc98`, reached the DOS prompt and ran
//!   `echo`/`ver` from [autoexec] with FONT.ROM/SOUND.ROM
//!   absent; only a font-loading warning in the log). Alpine
//!   v3.25 and edge (main/community/testing) have NO dosbox-x
//!   package (checked APKINDEX 2026-12-21; only dosbox-staging,
//!   which has no PC-98 mode), and upstream publishes no Linux
//!   binary, so build.py must compile it from the pinned source
//!   tarball against Alpine SDL2 headers, or PC-98 falls back
//!   to the MAME `pc9821` driver (ROM bring-your-own, bridge
//!   reuse, zero size) defined as [`PC98_MAME_ALT`]. DOSBox-X
//!   has no Lua bridge and no VNC server, so its console is
//!   Xvfb + x11vnc on the VM's usual internal VNC port (see
//!   [`xvfb_args`] / [`x11vnc_args`]); the existing RFB client
//!   in rfb.rs (`connect_guest`) then covers screenshots, and
//!   the Web/GUI consoles and external-VNC proxy work unchanged.
//!
//! ROM policy (same as FM TOWNS): copyrighted system ROMs are
//! never bundled; the user uploads a ROM zip to the media
//! library and picks it in the VM settings. Two free exceptions:
//!
//! * MSX: C-BIOS 0.29 (BSD-2-Clause style licence, written from
//!   scratch) is bundled by build.py and used by default, so an
//!   MSX VM starts with no user ROM. Verified headless in the
//!   bundled MAME: C-BIOS JP main/sub/disk ROMs renamed to the
//!   `nms8250` (MSX2, FDD + 2 cartridge slots) file names boot
//!   to the C-BIOS screen ("No cartridge found", 544x466 frame
//!   captured through the bridge). C-BIOS has no MSX-BASIC and
//!   no working disk BIOS, so it only starts cartridges; a
//!   user ROM zip with real BIOS ROMs overrides it for
//!   BASIC/FDD software. The MSX2+ driver `fsa1wx` with C-BIOS
//!   substituted produced a black screen in the same test, so
//!   it is NOT the default (see [`MSX2PLUS_VARIANT`]).
//! * X68000: the IPL-ROM (iplrom.dat / iplromxv.dat) was
//!   released free of charge by Sharp's user forum in 2000 and
//!   may be redistributed free of charge under its terms, but
//!   the CG-ROM font (cgrom.dat, 768KiB) was not, and MAME
//!   refuses to start without it. So the whole set stays
//!   bring-your-own; the error message says where the free IPL
//!   comes from. A synthesised CGROM.TMP (XM6 utility) is
//!   accepted as an alias for cgrom.dat.
//!
//! Bridge reuse (integration notes for vm.rs / towns.rs):
//! `towns::bridge_dir(id)`, `towns::send_input(id, ..)` and
//! `towns::frame_bmp(id)` are already machine-agnostic (frame
//! file + input file in /run/yadoos-towns-<id>); keep using
//! that exact directory so the RFB server finds the frame.
//! Two towns.rs pieces are TOWNS-specific and need a parameter
//! when this module is wired in (not done here; existing files
//! are untouched by design):
//!   1. `towns::bridge_lua` hard-codes the TOWNS mouse ioports
//!      (`:pad2:mouse:*`). Use [`bridge_lua`] here instead: it
//!      probes every known mouse port tag and registers key
//!      fields under underscore names (`Cursor_Up`) so multi-
//!      word MAME field names survive the one-token input
//!      protocol. It is a superset of the towns script, so
//!      TOWNS can switch to it too.
//!   2. `towns::spawn_rfb_server` maps keysyms via
//!      `towns::keysym_field`. Parameterise it with the arch id
//!      and dispatch to [`keysym_field`] here (falling back to
//!      the towns table for fmtowns).
//! The RFB server name string ("YadoOS FM TOWNS VM <id>") is
//! cosmetic; parameterise alongside (2).

use std::path::{Path, PathBuf};

/// Which emulator binary runs a retro machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    /// Bundled MAME (`/usr/bin/mame`), Lua bridge + RFB server.
    Mame,
    /// DOSBox-X (`/usr/bin/dosbox-x`), Xvfb + x11vnc console.
    DosBoxX,
}

/// One file of a machine's system ROM set.
#[derive(Clone, Copy, Debug)]
pub struct RomFile {
    /// Canonical (lowercase) file name the engine looks for.
    pub name: &'static str,
    /// Accepted alternative names in a user zip (case-insensitive,
    /// any directory prefix), renamed to `name` on extraction.
    pub aliases: &'static [&'static str],
    /// Exact size in bytes, or 0 for "any non-zero size".
    pub size: usize,
    /// Required to start. Optional files are extracted if present.
    pub required: bool,
    /// What it is, for error messages / UI hints.
    pub note: &'static str,
}

/// A media slot the VM settings can attach an image to.
#[derive(Clone, Copy, Debug)]
pub struct MediaSlot {
    /// Engine option name, e.g. MAME `-flop1`, DOSBox-X `imgmount`.
    pub option: &'static str,
    /// Human label for the settings UI.
    pub label: &'static str,
    /// Accepted image extensions (lowercase, with dot).
    pub extensions: &'static [&'static str],
}

/// Static definition of one retro machine (one future ARCHES row).
#[derive(Clone, Copy, Debug)]
pub struct MachineSpec {
    /// VM arch id (`VmDef.arch`), e.g. "x68000".
    pub arch: &'static str,
    pub label: &'static str,
    pub engine: Engine,
    /// MAME driver name, or DOSBox-X `machine=` value.
    pub driver: &'static str,
    /// MAME `-bios` selection ("" = driver default / DOSBox-X).
    pub bios: &'static str,
    pub cpu: &'static str,
    pub ram_mib: u32,
    pub max_ram_mib: u32,
    /// Sub-directory under `vms/<id>/roms/` the ROM zip is
    /// normalised into; MAME `-rompath` points at its parent
    /// (MAME then looks in `<rompath>/<driver>/` and also in
    /// `<rompath>/x68000/` for clones). For DOSBox-X the files
    /// are copied next to the generated config instead.
    pub rom_dir: &'static str,
    /// True when the machine starts with no user ROM zip
    /// (PC-98/DOSBox-X built-in BIOS, MSX bundled C-BIOS).
    pub rom_optional: bool,
    pub roms: &'static [RomFile],
    pub media: &'static [MediaSlot],
    /// Guidance appended to the missing-ROM error.
    pub rom_hint: &'static str,
    pub note: &'static str,
}

const FLOPPY_X68: &[&str] = &[
    ".xdf", ".d88", ".d77", ".dim", ".hdm", ".2hd", ".dsk", ".mfi", ".dfi", ".mfm",
    ".td0", ".imd", ".86f", ".1dd",
];
const FLOPPY_MSX: &[&str] = &[
    ".dsk", ".d88", ".d77", ".dmk", ".mfi", ".dfi", ".mfm", ".td0", ".imd", ".86f",
    ".1dd",
];
const FLOPPY_PC98: &[&str] = &[
    ".fdi", ".d88", ".d77", ".hdm", ".xdf", ".img", ".ima", ".nfd", ".fdd", ".dcp",
    ".dcu", ".dip", ".ufi", ".360", ".dsk",
];
const HARD_MAME: &[&str] = &[".hdi", ".hd", ".chd", ".hdv", ".2mg"];
const CD_MAME: &[&str] = &[".iso", ".cue", ".chd", ".toc", ".nrg", ".gdi", ".cdr"];

/// PC-98 on DOSBox-X. No system ROM required (built-in BIOS +
/// DOS kernel + internal font fallback; FONT.ROM/SOUND.ROM are
/// optional accuracy upgrades, FREECG98.BMP is the free font
/// DOSBox-X ships and build.py should bundle next to the binary).
pub const PC98: MachineSpec = MachineSpec {
    arch: "pc98",
    label: "PC-98（DOSBox-X pc98）",
    engine: Engine::DosBoxX,
    driver: "pc98",
    bios: "",
    cpu: "80286/386（DOSBox-X）",
    ram_mib: 16,
    max_ram_mib: 64,
    rom_dir: "pc98",
    rom_optional: true,
    roms: &[
        RomFile { name: "font.rom", aliases: &[], size: 288_768, required: false,
                  note: "実機フォントROM（任意。無い場合は内蔵フォント/FREECG98.BMP）" },
        RomFile { name: "sound.rom", aliases: &[], size: 16_384, required: false,
                  note: "FM音源ボードROM（任意。一部ゲームの音に必要）" },
        RomFile { name: "bios.rom", aliases: &[], size: 98_304, required: false,
                  note: "実機BIOS（任意。BOOT -bios用、通常は内蔵BIOSで十分）" },
        RomFile { name: "itf.rom", aliases: &[], size: 32_768, required: false,
                  note: "ITF（任意）" },
    ],
    media: &[
        MediaSlot { option: "floppy1", label: "フロッピー1", extensions: FLOPPY_PC98 },
        MediaSlot { option: "floppy2", label: "フロッピー2", extensions: FLOPPY_PC98 },
        MediaSlot { option: "harddisk", label: "HDD（HDI/NHD）",
                    extensions: &[".hdi", ".nhd", ".hdd", ".hd", ".img"] },
        MediaSlot { option: "cdrom", label: "CD-ROM",
                    extensions: &[".iso", ".cue", ".bin", ".chd"] },
    ],
    rom_hint: "PC-98はDOSBox-X内蔵BIOSでROMなしで起動できます（FONT.ROM/SOUND.ROMは任意の精度向上用）",
    note: "DOSBox-X machine=pc98。ROM不要、HDI/FDI/D88対応。N88-BASIC ROMアプリは不可（DOSアプリ専用）",
};

/// PC-98 fallback on the already-bundled MAME (`pc9821` driver:
/// IDE HDD + CD-ROM, 2x FDD, PC-9801-86 sound). Zero extra size
/// and full bridge reuse, at the cost of a bring-your-own ROM
/// set. ROM list is exactly what MAME 0.285 reports missing
/// with an empty rompath (verified 2026-12-21); upd7220a.bin is
/// NO GOOD DUMP KNOWN in MAME, so it is optional here (MAME
/// still starts without it once the rest is present — to be
/// re-verified with a real set, see module docs).
pub const PC98_MAME_ALT: MachineSpec = MachineSpec {
    arch: "pc98",
    label: "PC-98（MAME pc9821）",
    engine: Engine::Mame,
    driver: "pc9821",
    bios: "",
    cpu: "i486SX（PC-9821）",
    ram_mib: 16,
    max_ram_mib: 64,
    rom_dir: "pc9821",
    rom_optional: false,
    roms: &[
        RomFile { name: "itf.rom", aliases: &[], size: 32_768, required: true, note: "ITF" },
        RomFile { name: "bios.rom", aliases: &[], size: 98_304, required: true, note: "BIOS" },
        RomFile { name: "font.rom", aliases: &[], size: 288_768, required: true, note: "フォントROM" },
        RomFile { name: "24256c-x01.bin", aliases: &[], size: 32_768, required: true, note: "漢字ROM 1/4" },
        RomFile { name: "24256c-x02.bin", aliases: &[], size: 32_768, required: true, note: "漢字ROM 2/4" },
        RomFile { name: "24256c-x03.bin", aliases: &[], size: 32_768, required: true, note: "漢字ROM 3/4" },
        RomFile { name: "24256c-x04.bin", aliases: &[], size: 32_768, required: true, note: "漢字ROM 4/4" },
        RomFile { name: "d8000.rom", aliases: &[], size: 32_768, required: true, note: "拡張ROM" },
        RomFile { name: "sound_rx.rom", aliases: &[], size: 16_384, required: true,
                  note: "PC-9801-86音源ROM（sound.romも可）" },
        RomFile { name: "ym2608_adpcm_rom.bin", aliases: &[], size: 8_192, required: true,
                  note: "YM2608 ADPCM ROM" },
        RomFile { name: "upd7220a.bin", aliases: &["upd7220.bin"], size: 256, required: false,
                  note: "GDC ROM（MAMEではNO GOOD DUMP KNOWN）" },
    ],
    media: &[
        MediaSlot { option: "flop1", label: "フロッピー1", extensions: FLOPPY_PC98 },
        MediaSlot { option: "flop2", label: "フロッピー2", extensions: FLOPPY_PC98 },
        MediaSlot { option: "hard", label: "HDD", extensions: HARD_MAME },
        MediaSlot { option: "cdrm", label: "CD-ROM", extensions: CD_MAME },
    ],
    rom_hint: "MAME pc9821用ROMセットzip（itf.rom/bios.rom/font.rom等）をアップロードしてください。ROMは著作権物のため同梱していません",
    note: "DOSBox-Xを同梱しない場合の代替。ブリッジ再利用可、ROM持ち込み必須",
};

/// X68000 on MAME. Default driver is the XVI (`x68kxvi`,
/// 16MHz, internal SCSI HDD/CD-ROM, 4x FDD) when the ROM zip
/// has the XVI set; [`x68_driver_for`] falls back to the base
/// `x68000` driver (SASI HDD `.hdf` only) for a plain
/// IPLROM.DAT + CGROM.DAT set. `-bios ipl10` matters: the
/// x68000 driver's default BIOS is the CZ-600CE split IPL
/// (rh-ix0897cezz.ic12/.ic11), which almost no user set has;
/// with `-bios ipl10` only iplrom.dat + cgrom.dat are required
/// (verified: empty rompath reports exactly cgrom.dat +
/// rh-ix0897cezz.* missing, and dummy iplrom.dat/cgrom.dat
/// with `-bios ipl10` starts and produces frames).
pub const X68000: MachineSpec = MachineSpec {
    arch: "x68000",
    label: "X68000（MAME x68kxvi/x68000）",
    engine: Engine::Mame,
    driver: "x68kxvi",
    bios: "ipl11",
    cpu: "MC68000 16MHz（XVI）",
    ram_mib: 4,
    max_ram_mib: 12,
    rom_dir: "x68kxvi",
    rom_optional: false,
    roms: &[
        RomFile { name: "cgrom.dat", aliases: &["cgrom.tmp"], size: 786_432, required: true,
                  note: "CG-ROM（フォント768KiB。XM6ユーティリティ合成のCGROM.TMPも可）" },
        RomFile { name: "iplromxv.dat", aliases: &[], size: 131_072, required: false,
                  note: "IPL-ROM V1.1（XVI用。シャープ無償公開）" },
        RomFile { name: "iplrom.dat", aliases: &[], size: 131_072, required: false,
                  note: "IPL-ROM V1.0（初代〜SUPER用。シャープ無償公開）" },
        RomFile { name: "iplromco.dat", aliases: &[], size: 131_072, required: false,
                  note: "IPL-ROM V1.2（Compact用、任意）" },
        RomFile { name: "iplrom30.dat", aliases: &[], size: 131_072, required: false,
                  note: "IPL-ROM V1.3（X68030用、任意）" },
        RomFile { name: "scsiinco.bin", aliases: &["scsiinrom.dat", "scsiinsu.bin"],
                  size: 8_192, required: false,
                  note: "内蔵SCSI ROM（XVI/SUPERのHDD/CDに必要。XM6合成SCSIINROM.DATも可）" },
    ],
    media: &[
        MediaSlot { option: "flop1", label: "フロッピー1", extensions: FLOPPY_X68 },
        MediaSlot { option: "flop2", label: "フロッピー2", extensions: FLOPPY_X68 },
        MediaSlot { option: "flop3", label: "フロッピー3", extensions: FLOPPY_X68 },
        MediaSlot { option: "flop4", label: "フロッピー4", extensions: FLOPPY_X68 },
        MediaSlot { option: "hard", label: "SCSI HDD（XVI）", extensions: HARD_MAME },
        MediaSlot { option: "cdrm", label: "SCSI CD-ROM（XVI）", extensions: CD_MAME },
        MediaSlot { option: "sasi", label: "SASI HDD（初代）", extensions: &[".hdf"] },
    ],
    rom_hint: "X68000のROMセットzip（cgrom.dat＋iplromxv.dat、またはcgrom.dat＋iplrom.dat）をアップロードしてください。IPL-ROMはシャープ無償公開版が使えますが、CG-ROMは著作権物のため同梱していません",
    note: "MAME x68kxvi（16MHz/SCSI）優先、IPL V1.0のみならx68000（SASI）。Human68kはディスクイメージで持ち込み",
};

/// MSX2 on MAME (`nms8250`: Philips NMS 8250, FDD, 2 cartridge
/// slots, cassette). Bundled C-BIOS 0.29 JP is the default ROM
/// set (see [`CBIOS_BUNDLED`]); a user zip with real BIOS ROMs
/// (or C-BIOS files under their original names) overrides it.
pub const MSX: MachineSpec = MachineSpec {
    arch: "msx",
    label: "MSX2（MAME nms8250 / C-BIOS同梱）",
    engine: Engine::Mame,
    driver: "nms8250",
    bios: "v1.08",
    cpu: "Z80A 3.58MHz",
    ram_mib: 1,
    max_ram_mib: 1,
    rom_dir: "nms8250",
    rom_optional: true,
    roms: &[
        RomFile { name: "d23c256eac.ic119",
                  aliases: &["cbios_main_msx2_jp.rom", "cbios_main_msx2.rom", "msx2.rom"],
                  size: 32_768, required: true, note: "MSX2メインBIOS（32KiB）" },
        RomFile { name: "d23128ec.ic118",
                  aliases: &["cbios_sub.rom", "msx2ext.rom"],
                  size: 16_384, required: true, note: "MSX2サブROM（16KiB）" },
        RomFile { name: "v1.08.ic117",
                  aliases: &["cbios_disk.rom", "disk.rom", "msxdos2.rom"],
                  size: 16_384, required: true, note: "ディスクROM（16KiB）" },
    ],
    media: &[
        MediaSlot { option: "cart1", label: "カートリッジ1",
                    extensions: &[".rom", ".mx1", ".bin"] },
        MediaSlot { option: "cart2", label: "カートリッジ2",
                    extensions: &[".rom", ".mx1", ".bin"] },
        MediaSlot { option: "flop", label: "フロッピー", extensions: FLOPPY_MSX },
        MediaSlot { option: "cass", label: "カセット",
                    extensions: &[".cas", ".wav", ".flac", ".tap", ".tsx"] },
    ],
    rom_hint: "MSXは同梱C-BIOSでROMなしで起動できます（カートリッジ専用）。MSX-BASICやフロッピーソフトには実機BIOSのROMセットzip（メイン/サブ/ディスクROM）をアップロードしてください",
    note: "MAME nms8250（MSX2/FDD/カートリッジ2スロット）。既定は同梱C-BIOS（カートリッジ起動のみ）",
};

/// MSX2+ variant, recorded but not the default: substituting
/// C-BIOS into `fsa1wx` (FS-A1WX) booted to a black screen in
/// the 2026-12-21 headless test (dummy firmware/kanji ROMs),
/// and its real ROM set is 8 files including a 2MiB firmware
/// ROM. Revisit only with a real ROM set to test against.
pub const MSX2PLUS_VARIANT: (&str, &str) = (
    "fsa1wx",
    "FS-A1WX (MSX2+): a1wxbios/a1wxext/a1wxdisk/a1wxkdr/a1wxmusp/a1wxfirm(2MiB)/a1wxkfn + ym2413_instruments.bin",
);

/// The three retro machines, one ARCHES row each.
pub const MACHINES: &[MachineSpec] = &[PC98, X68000, MSX];

pub fn spec_for_arch(arch: &str) -> Option<&'static MachineSpec> {
    MACHINES.iter().find(|m| m.arch == arch)
}

pub fn is_retro_arch(arch: &str) -> bool {
    spec_for_arch(arch).is_some()
}

/// C-BIOS files build.py bundles (pinned cbios-0.29.zip from
/// SourceForge, SHA-256 checked like the MAME apk), as
/// (path in rootfs, canonical nms8250 file name). Total 64KiB.
/// The licence text from the zip must be bundled alongside.
pub const CBIOS_BUNDLED: &[(&str, &str)] = &[
    ("/usr/share/yadoos/cbios/cbios_main_msx2_jp.rom", "d23c256eac.ic119"),
    ("/usr/share/yadoos/cbios/cbios_sub.rom", "d23128ec.ic118"),
    ("/usr/share/yadoos/cbios/cbios_disk.rom", "v1.08.ic117"),
];

/// Which X68000 driver a ROM set can run, from the canonical
/// file names present. XVI needs its IPL + SCSI ROM; a plain
/// V1.0 IPL set runs the base machine. Returns
/// (driver, -bios value, rom_dir).
pub fn x68_driver_for(present: &[String]) -> Result<(&'static str, &'static str, &'static str), String> {
    let has = |n: &str| present.iter().any(|p| p == n);
    if !has("cgrom.dat") {
        return Err("X68000のCG-ROM（cgrom.dat）が不足しています".into());
    }
    if has("iplromxv.dat") && has("scsiinco.bin") {
        Ok(("x68kxvi", "ipl11", "x68kxvi"))
    } else if has("iplrom.dat") {
        Ok(("x68000", "ipl10", "x68000"))
    } else if has("iplromxv.dat") {
        Err("X68000 XVIの内蔵SCSI ROM（scsiinco.bin / SCSIINROM.DAT）が不足しています（iplrom.datがあれば初代機として起動できます）".into())
    } else {
        Err("X68000のIPL-ROM（iplromxv.datまたはiplrom.dat）が不足しています".into())
    }
}

// ------------------------------------------------------- ROM zip ----
// Same approach as towns::rom_zip_entries (central directory,
// stored/deflate, CRC checked, only known names kept), generalised
// over the machine spec and alias renaming. When vm.rs is wired,
// towns.rs can delegate to this with a fmtowns spec.

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?]))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(o)?,
        *b.get(o + 1)?,
        *b.get(o + 2)?,
        *b.get(o + 3)?,
    ]))
}

fn canonical_name(spec: &MachineSpec, base: &str) -> Option<&'static RomFile> {
    spec.roms
        .iter()
        .find(|r| r.name == base || r.aliases.contains(&base))
}

/// Entries of a ROM zip for `spec`: (canonical name, data).
/// Unknown files are ignored (a MAME merged set contains ROMs
/// for several variants); duplicates of one canonical name and
/// wrong sizes are errors, so a bad set fails at upload time
/// instead of as a black screen at start.
pub fn rom_zip_entries(
    spec: &MachineSpec,
    bytes: &[u8],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut eocd = None;
    if bytes.len() >= 22 {
        let start = bytes.len().saturating_sub(22 + 65535);
        for i in (start..=bytes.len() - 22).rev() {
            if &bytes[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or("ROM zipではありません（zipファイルを指定してください）")?;
    let count = u16le(bytes, eocd + 10).ok_or("ROM zipが壊れています")? as usize;
    let mut pos = u32le(bytes, eocd + 16).ok_or("ROM zipが壊れています")? as usize;
    if count > 256 {
        return Err("ROM zipのエントリ数が多すぎます".into());
    }
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..count {
        if bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err("ROM zipの中央ディレクトリが壊れています".into());
        }
        let method = u16le(bytes, pos + 10).ok_or("ROM zipが壊れています")?;
        let crc = u32le(bytes, pos + 16).ok_or("ROM zipが壊れています")?;
        let csize = u32le(bytes, pos + 20).ok_or("ROM zipが壊れています")? as usize;
        let usize_ = u32le(bytes, pos + 24).ok_or("ROM zipが壊れています")? as usize;
        let nlen = u16le(bytes, pos + 28).ok_or("ROM zipが壊れています")? as usize;
        let elen = u16le(bytes, pos + 30).ok_or("ROM zipが壊れています")? as usize;
        let clen = u16le(bytes, pos + 32).ok_or("ROM zipが壊れています")? as usize;
        let loff = u32le(bytes, pos + 42).ok_or("ROM zipが壊れています")? as usize;
        let name = String::from_utf8_lossy(
            bytes
                .get(pos + 46..pos + 46 + nlen)
                .ok_or("ROM zipが壊れています")?,
        )
        .into_owned();
        pos += 46 + nlen + elen + clen;
        let base = name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_lowercase();
        let Some(rom) = canonical_name(spec, &base) else {
            continue;
        };
        if usize_ > 4 * 1024 * 1024 {
            return Err(format!("ROM {} が大きすぎます", rom.name));
        }
        if rom.size != 0 && usize_ != rom.size {
            return Err(format!(
                "ROM {} のサイズが違います（{}バイト、期待値{}バイト。{}）",
                base, usize_, rom.size, rom.note
            ));
        }
        if bytes.get(loff..loff + 4) != Some(b"PK\x03\x04") {
            return Err("ROM zipのローカルヘッダが壊れています".into());
        }
        let ln = u16le(bytes, loff + 26).ok_or("ROM zipが壊れています")? as usize;
        let le = u16le(bytes, loff + 28).ok_or("ROM zipが壊れています")? as usize;
        let off = loff + 30 + ln + le;
        let comp = bytes
            .get(off..off + csize)
            .ok_or("ROM zipのデータが途中で切れています")?;
        let data = match method {
            0 => comp.to_vec(),
            8 => crate::gunzip::inflate_raw(comp)
                .map_err(|e| format!("ROM {} の展開失敗: {e}", rom.name))?,
            m => {
                return Err(format!(
                    "ROM zipの圧縮方式 {m} は未対応です（stored/deflateのみ）"
                ))
            }
        };
        if data.len() != usize_ || crate::zip::crc32(&data) != crc {
            return Err(format!(
                "ROM {} のCRC/サイズが一致しません（破損しています）",
                rom.name
            ));
        }
        if out.iter().any(|(n, _)| n == rom.name) {
            return Err(format!("ROM zip内に {} が重複しています", rom.name));
        }
        out.push((rom.name.to_string(), data));
    }
    Ok(out)
}

/// Required ROMs missing from `entries`, as "name（note）".
pub fn missing_roms(spec: &MachineSpec, entries: &[(String, Vec<u8>)]) -> Vec<String> {
    // X68000 requirement is a choice (XVI set or base set), not a
    // fixed list: defer to x68_driver_for's verdict.
    if spec.arch == "x68000" {
        let present: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        return match x68_driver_for(&present) {
            Ok(_) => Vec::new(),
            Err(e) => vec![e],
        };
    }
    spec.roms
        .iter()
        .filter(|r| r.required && !entries.iter().any(|(n, _)| n == r.name))
        .map(|r| format!("{}（{}）", r.name, r.note))
        .collect()
}

/// Upload-time check. Machines with `rom_optional` accept an
/// empty/partial zip (it only overrides the built-in/bundled
/// ROMs), but a zip with no recognised file at all is rejected
/// so a wrong upload fails loudly.
pub fn check_rom_zip(spec: &MachineSpec, path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("ROM zip読み取り失敗: {e}"))?;
    let entries = rom_zip_entries(spec, &bytes)?;
    if entries.is_empty() {
        return Err(format!(
            "{}のROMが1つも入っていません。{}",
            spec.label, spec.rom_hint
        ));
    }
    if !spec.rom_optional {
        let missing = missing_roms(spec, &entries);
        if !missing.is_empty() {
            return Err(format!(
                "{}のシステムROMが不足しています: {}。{}",
                spec.label,
                missing.join(", "),
                spec.rom_hint
            ));
        }
    }
    Ok(())
}

/// Extract/normalise a ROM zip into `<rompath>/<rom_dir>/`.
/// Returns the directory written (MAME rompath is its parent).
/// For X68000 the directory follows the driver the set can run
/// (`x68kxvi` or `x68000`); MAME clone lookup also checks the
/// parent set dir, so writing both names is unnecessary.
pub fn extract_rom_zip(
    spec: &MachineSpec,
    zip_path: &Path,
    rompath: &Path,
) -> Result<PathBuf, String> {
    let bytes = std::fs::read(zip_path).map_err(|e| format!("ROM zip読み取り失敗: {e}"))?;
    let entries = rom_zip_entries(spec, &bytes)?;
    if !spec.rom_optional {
        let missing = missing_roms(spec, &entries);
        if !missing.is_empty() {
            return Err(format!(
                "{}のシステムROMが不足しています: {}",
                spec.label,
                missing.join(", ")
            ));
        }
    }
    let dir_name = if spec.arch == "x68000" {
        let present: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
        x68_driver_for(&present)?.2
    } else {
        spec.rom_dir
    };
    let dir = rompath.join(dir_name);
    std::fs::create_dir_all(&dir).map_err(|e| format!("ROMフォルダ作成失敗: {e}"))?;
    for (name, data) in &entries {
        std::fs::write(dir.join(name), data)
            .map_err(|e| format!("ROM {name} 書き込み失敗: {e}"))?;
    }
    Ok(dir)
}

/// Prepare the MSX ROM directory: user zip if given, otherwise
/// the bundled C-BIOS set. Returns true when C-BIOS is in use
/// (for the start message / degradation note).
pub fn prepare_msx_roms(
    rompath: &Path,
    user_zip: Option<&Path>,
) -> Result<bool, String> {
    if let Some(zip) = user_zip {
        extract_rom_zip(&MSX, zip, rompath)?;
        // A partial user set (rom_optional) still needs the rest:
        // fill gaps from C-BIOS so MAME does not refuse to start.
        let dir = rompath.join(MSX.rom_dir);
        let mut filled = false;
        for (src, name) in CBIOS_BUNDLED {
            if !dir.join(name).exists() {
                copy_bundled(src, &dir.join(name))?;
                filled = true;
            }
        }
        return Ok(filled);
    }
    let dir = rompath.join(MSX.rom_dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("ROMフォルダ作成失敗: {e}"))?;
    for (src, name) in CBIOS_BUNDLED {
        copy_bundled(src, &dir.join(name))?;
    }
    Ok(true)
}

fn copy_bundled(src: &str, dest: &Path) -> Result<(), String> {
    std::fs::copy(src, dest).map_err(|e| {
        format!("同梱C-BIOS {src} がありません（build.pyの同梱漏れ）: {e}")
    })?;
    Ok(())
}

// -------------------------------------------------------- launch ----

/// Everything needed to start one retro VM, resolved by vm.rs
/// from the VmDef (media paths already validated to exist).
#[derive(Clone, Debug, Default)]
pub struct LaunchOpts {
    pub rompath: PathBuf,
    pub cfg_dir: PathBuf,
    pub nvram_dir: PathBuf,
    /// Bridge dir (towns::bridge_dir(id)) for MAME machines;
    /// working/config dir for DOSBox-X.
    pub bridge_dir: PathBuf,
    pub audio_on: bool,
    pub ram_mib: u32,
    /// (media slot option, image path) pairs, e.g. ("flop1", ..).
    pub media: Vec<(String, PathBuf)>,
    /// MSX: plug a mouse into gen1 instead of a joystick.
    pub msx_mouse: bool,
}

/// Validate a media image extension against the slot definition.
pub fn check_media(spec: &MachineSpec, option: &str, path: &Path) -> Result<(), String> {
    let slot = spec
        .media
        .iter()
        .find(|s| s.option == option)
        .ok_or_else(|| format!("{}に{}スロットはありません", spec.label, option))?;
    let lower = path.to_string_lossy().to_lowercase();
    if slot.extensions.iter().any(|e| lower.ends_with(e)) {
        Ok(())
    } else {
        Err(format!(
            "{}の{}は {} 形式にしてください（現在: {}）",
            spec.label,
            slot.label,
            slot.extensions.join("/"),
            path.display()
        ))
    }
}

/// MAME argument vector (program is /usr/bin/mame), mirroring
/// start_towns_vm: headless SDL dummy video, `-video none
/// -noswitchres`, SDL ALSA audio only when the VM asks for it.
/// `driver`/`bios` come from the spec, except X68000 where the
/// caller resolves them from the ROM set via [`x68_driver_for`].
pub fn mame_args(
    spec: &MachineSpec,
    driver: &str,
    bios: &str,
    opts: &LaunchOpts,
) -> Result<Vec<String>, String> {
    if spec.engine != Engine::Mame {
        return Err(format!("{}はMAME機種ではありません", spec.label));
    }
    let mut args: Vec<String> = vec![
        driver.into(),
        "-rompath".into(),
        opts.rompath.to_string_lossy().into_owned(),
        "-cfg_directory".into(),
        opts.cfg_dir.to_string_lossy().into_owned(),
        "-nvram_directory".into(),
        opts.nvram_dir.to_string_lossy().into_owned(),
        "-skip_gameinfo".into(),
        "-video".into(),
        "none".into(),
        "-noswitchres".into(),
        "-sound".into(),
        if opts.audio_on { "sdl".into() } else { "none".into() },
        "-autoboot_script".into(),
        opts.bridge_dir
            .join("bridge.lua")
            .to_string_lossy()
            .into_owned(),
    ];
    if !bios.is_empty() {
        args.push("-bios".into());
        args.push(bios.into());
    }
    // X68000 RAM: MAME ramsize option (1/2/4/6/8/10/12M class).
    // MSX/PC-98 MAME drivers have fixed RAM; do not pass it.
    if spec.arch == "x68000" {
        let mib = opts.ram_mib.clamp(1, spec.max_ram_mib);
        args.push("-ramsize".into());
        args.push(format!("{mib}M"));
    }
    if spec.arch == "msx" && opts.msx_mouse {
        args.push("-gen1".into());
        args.push("mouse".into());
    }
    for (option, path) in &opts.media {
        check_media(spec, option, path)?;
        // X68000 base machine has no SCSI: hard/cdrm slots only
        // exist on the XVI; sasi only on the base machine.
        if spec.arch == "x68000" {
            match (driver, option.as_str()) {
                ("x68000", "hard") | ("x68000", "cdrm") => {
                    return Err("X68000初代機（IPL V1.0）にはSCSI HDD/CDがありません（SASI HDD .hdfか、XVI用ROMセットを使ってください）".into());
                }
                ("x68kxvi", "sasi") => {
                    return Err("X68000 XVIにはSASI HDDがありません（SCSI HDDを使ってください）".into());
                }
                _ => {}
            }
        }
        args.push(format!("-{option}"));
        args.push(path.to_string_lossy().into_owned());
    }
    Ok(args)
}

/// Environment for a MAME retro VM (same as towns).
pub fn mame_env(audio_on: bool, home: &Path) -> Vec<(String, String)> {
    vec![
        ("SDL_VIDEODRIVER".into(), "dummy".into()),
        (
            "SDL_AUDIODRIVER".into(),
            if audio_on { "alsa".into() } else { "dummy".into() },
        ),
        ("HOME".into(), home.to_string_lossy().into_owned()),
    ]
}

/// DOSBox-X config file body for PC-98. Media are IMGMOUNTed in
/// [autoexec]; when `boot` is set the mounted HDD/floppy is
/// booted (`boot -l a` is the PC-98 convention: the first HDD
/// is drive A:). Without media the built-in DOS prompt starts,
/// which is also the smoke test that the engine works.
pub fn dosbox_x_config(opts: &LaunchOpts, boot: bool) -> Result<String, String> {
    let mem = opts.ram_mib.clamp(4, PC98.max_ram_mib);
    let mut autoexec = String::new();
    let mut boot_drive: Option<char> = None;
    for (option, path) in &opts.media {
        check_media(&PC98, option, path)?;
        let p = path.to_string_lossy();
        match option.as_str() {
            "harddisk" => {
                // Raw .img/.raw (our own PC-98 HDD) carries no
                // geometry header and DOSBox-X cannot guess it
                // for arbitrary sizes ("Could not extract drive
                // geometry"), so pass CHS explicitly. HDI/NHD
                // have headers and must not get -size.
                let lower = p.to_lowercase();
                let size_arg = if lower.ends_with(".img") || lower.ends_with(".raw") {
                    std::fs::metadata(path)
                        .map(|m| {
                            let cyl = (m.len() / (512 * 63 * 255)).max(1);
                            format!(" -size 512,63,255,{cyl}")
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                autoexec.push_str(&format!("imgmount a \"{p}\" -t hdd{size_arg}\n"));
                boot_drive = Some('a');
            }
            "floppy1" => {
                autoexec.push_str(&format!("imgmount 0 \"{p}\" -t floppy\n"));
                if boot_drive.is_none() {
                    boot_drive = Some('a');
                }
            }
            "floppy2" => {
                autoexec.push_str(&format!("imgmount 1 \"{p}\" -t floppy\n"));
            }
            "cdrom" => {
                autoexec.push_str(&format!("imgmount d \"{p}\" -t cdrom\n"));
            }
            other => return Err(format!("PC-98に{other}スロットはありません")),
        }
    }
    if boot {
        if let Some(d) = boot_drive {
            autoexec.push_str(&format!("boot -l {d}\n"));
        }
    }
    Ok(format!(
        "[sdl]\nfullscreen=false\nwindowresolution=1280x800\noutput=surface\nautolock=false\n\
         [dosbox]\nmachine=pc98\nmemsize={mem}\n\
         [render]\naspect=false\nscaler=none\n\
         [cpu]\ncore=normal\ncycles=max\n\
         [pc98]\npc-98 BIOS copyright string=true\n\
         [autoexec]\n{autoexec}"
    ))
}

/// DOSBox-X argument vector (program is /usr/bin/dosbox-x).
/// Runs on the Xvfb display; SDL audio goes to ALSA or dummy.
pub fn dosbox_x_args(config_path: &Path) -> Vec<String> {
    vec![
        "-conf".into(),
        config_path.to_string_lossy().into_owned(),
        "-noconsole".into(),
    ]
}

pub fn dosbox_x_env(display: &str, audio_on: bool, home: &Path) -> Vec<(String, String)> {
    vec![
        ("DISPLAY".into(), display.into()),
        // Pin the SDL video driver: without this SDL may pick
        // wayland/kmsdrm (libs pruned) and fail to init.
        ("SDL_VIDEODRIVER".into(), "x11".into()),
        ("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into()),
        (
            "SDL_AUDIODRIVER".into(),
            if audio_on { "alsa".into() } else { "dummy".into() },
        ),
        ("HOME".into(), home.to_string_lossy().into_owned()),
    ]
}

/// Xvfb for one PC-98 VM. Display number is derived from the VM
/// id by the caller (e.g. format!(":{}", 100 + id % 100)).
/// 1280x800 leaves room for the DOSBox-X menu/function-key bars
/// around the 640x400 PC-98 screen (verified layout).
pub fn xvfb_args(display: &str) -> Vec<String> {
    vec![
        display.into(),
        "-screen".into(),
        "0".into(),
        "1280x800x24".into(),
        "-nolisten".into(),
        "tcp".into(),
    ]
}

/// x11vnc serving the Xvfb display on the VM's internal VNC
/// port with the usual PIN password file, so consoles and the
/// external-VNC proxy relay to it exactly like QEMU/MAME.
/// `-forever -shared` matches the towns RFB server behaviour
/// (multiple consoles, survives disconnects).
pub fn x11vnc_args(display: &str, port: u16, passwd_file: &Path) -> Vec<String> {
    vec![
        "-display".into(),
        display.into(),
        "-rfbport".into(),
        port.to_string(),
        "-rfbauth".into(),
        passwd_file.to_string_lossy().into_owned(),
        "-forever".into(),
        "-shared".into(),
        "-localhost".into(),
        "-quiet".into(),
    ]
}

// -------------------------------------------------------- bridge ----

/// Generalised Lua bridge (superset of towns::bridge_lua):
/// dumps the first screen to frame.raw every 3rd frame and
/// polls input.txt for `key <field> <0/1>`, `text <...>`,
/// `mouse <dx> <dy> <buttons>`, pause/resume/reset/exit lines.
/// Mouse ioports are probed across machines (TOWNS pad2,
/// X68000 mouse_port, PC-98 MOUSE_X/Y/B, MSX gen1 mouse).
/// Key fields are registered under their full name with spaces
/// as underscores (`Cursor_Up`, `Tenkey_ENTER`) and, for
/// compatibility, under their first token; keyboard-like ports
/// are registered last so they win name collisions against
/// joystick/pad fields (e.g. "P1 Up" vs "Cursor Up").
pub fn bridge_lua(dir: &Path) -> String {
    let dir = dir.display();
    format!(
        r#"-- YadoOS retro bridge (generated, do not edit)
local dir = "{dir}"
local frame = 0
local input_pos = 0
local fields = {{}}
local function register(want_keyboard)
  for tag, port in pairs(manager.machine.ioport.ports) do
    local t = tag:lower()
    local is_kbd = t:find("key") or t:find("line") or t:find("kbd")
    if (want_keyboard and is_kbd) or (not want_keyboard and not is_kbd) then
      for name, field in pairs(port.fields) do
        fields[name:gsub(" ", "_")] = field
        local first = name:match("^(%S+)")
        if first and fields[first] == nil then fields[first] = field end
      end
    end
  end
end
register(false)
register(true)
local mouse_x, mouse_y = nil, nil
local mouse_btn = {{}}
local mouse_ports = {{
  {{":pad2:mouse:MOUSE_X", ":pad2:mouse:MOUSE_Y", ":pad2:mouse:BUTTONS"}},
  {{":mouse_port:x68k:X", ":mouse_port:x68k:Y", ":mouse_port:x68k:BTN"}},
  {{":MOUSE_X", ":MOUSE_Y", ":MOUSE_B"}},
  {{":gen1:mouse:X", ":gen1:mouse:Y", ":gen1:mouse:BUTTONS"}},
}}
for _, cand in ipairs(mouse_ports) do
  local px = manager.machine.ioport.ports[cand[1]]
  local py = manager.machine.ioport.ports[cand[2]]
  local pb = manager.machine.ioport.ports[cand[3]]
  if px and py then
    for _, f in pairs(px.fields) do mouse_x = f end
    for _, f in pairs(py.fields) do mouse_y = f end
    if pb then for name, f in pairs(pb.fields) do mouse_btn[name] = f end end
    break
  end
end
local function handle(line)
  local cmd, a, b = line:match("^(%S+)%s*(%S*)%s*(%S*)")
  if cmd == "key" then
    local f = fields[a]
    if f then f:set_value(tonumber(b) or 0) end
  elseif cmd == "text" then
    local text = line:sub(6)
    if text ~= "" then manager.machine.natkeyboard:post(text) end
  elseif cmd == "mouse" then
    local dx, dy, btn = line:match("^mouse%s+(-?%d+)%s+(-?%d+)%s+(%d+)")
    if dx then
      if mouse_x then mouse_x:set_value(tonumber(dx)) end
      if mouse_y then mouse_y:set_value(tonumber(dy)) end
      btn = tonumber(btn)
      for name, f in pairs(mouse_btn) do
        if name:find("Button 1") or name:find("Left") then f:set_value((btn & 1) ~= 0 and 1 or 0) end
        if name:find("Button 2") or name:find("Right") then f:set_value((btn & 4) ~= 0 and 1 or 0) end
        if name:find("Middle") then f:set_value((btn & 2) ~= 0 and 1 or 0) end
      end
    end
  elseif cmd == "pause" then
    emu.pause()
  elseif cmd == "resume" then
    emu.unpause()
  elseif cmd == "reset" then
    manager.machine:soft_reset()
  elseif cmd == "exit" then
    manager.machine:exit()
  end
end
local function poll_input()
  local f = io.open(dir .. "/input.txt", "rb")
  if not f then return end
  f:seek("set", input_pos)
  local data = f:read("*a")
  f:close()
  if not data or data == "" then return end
  input_pos = input_pos + #data
  for line in data:gmatch("[^\n]+") do handle(line) end
end
local function on_frame()
  frame = frame + 1
  poll_input()
  if frame % 3 ~= 0 then return end
  for tag, s in pairs(manager.machine.screens) do
    local px, w, h = s:pixels()
    if px and w and h then
      local tmp = dir .. "/frame.tmp"
      local f = io.open(tmp, "wb")
      if f then
        f:write(string.format("%d %d %d\n", frame, w, h))
        f:write(px)
        f:close()
        os.rename(tmp, dir .. "/frame.raw")
      end
    end
    break
  end
end
emu.register_frame_done(on_frame, "yadoos-retro-bridge")
"#
    )
}

/// Map an RFB keysym to a MAME keyboard field name for `arch`
/// (underscore form registered by [`bridge_lua`]), or None to
/// fall back to natural-keyboard text posting. Field names are
/// from the actual ioport dumps of MAME 0.285 drivers
/// x68000 / nms8250 / pc9821 (2026-12-21).
pub fn keysym_field(arch: &str, keysym: u32) -> Option<&'static str> {
    Some(match (arch, keysym) {
        // Shared shape, per-machine spellings.
        ("x68000", 0xff1b) => "ESC",
        ("msx", 0xff1b) => "Esc",
        ("pc98", 0xff1b) => "ESC",
        ("x68000", 0xff0d) | ("x68000", 0xff8d) => "Enter",
        ("msx", 0xff0d) | ("msx", 0xff8d) => "Enter",
        ("pc98", 0xff0d) | ("pc98", 0xff8d) => "ENTER",
        ("x68000", 0xff09) => "TAB",
        ("msx", 0xff09) => "Tab",
        ("pc98", 0xff09) => "TAB",
        ("x68000", 0xff08) => "BS",
        ("msx", 0xff08) => "Backspace",
        ("pc98", 0xff08) => "BACKSPACE",
        (_, 0x0020) if arch == "pc98" => "SPACE",
        (_, 0x0020) => "Space",
        ("x68000", 0xff51) => "Cursor_Left",
        ("x68000", 0xff52) => "Cursor_Up",
        ("x68000", 0xff53) => "Cursor_Right",
        ("x68000", 0xff54) => "Cursor_Down",
        ("msx", 0xff51) => "Cursor_Left",
        ("msx", 0xff52) => "Cursor_Up",
        ("msx", 0xff53) => "Cursor_Right",
        ("msx", 0xff54) => "Cursor_Down",
        ("pc98", 0xff51) => "Left",
        ("pc98", 0xff52) => "Up",
        ("pc98", 0xff53) => "Right",
        ("pc98", 0xff54) => "Down",
        ("x68000", 0xff50) => "HOME",
        ("msx", 0xff50) => "Home",
        ("pc98", 0xff50) => "HOME_/_CLR",
        ("x68000", 0xff9f) => "DEL",
        ("msx", 0xff9f) => "DEL",
        ("pc98", 0xff9f) => "DEL",
        ("x68000", 0xff63) => "INS",
        ("msx", 0xff63) => "Insert",
        ("pc98", 0xff63) => "INS",
        ("x68000", 0xffe1) | ("x68000", 0xffe2) => "SHIFT",
        ("msx", 0xffe1) | ("msx", 0xffe2) => "Shift",
        ("pc98", 0xffe1) | ("pc98", 0xffe2) => "SHIFT",
        ("x68000", 0xffe3) | ("x68000", 0xffe4) => "CTRL",
        ("msx", 0xffe3) | ("msx", 0xffe4) => "Ctrl",
        ("pc98", 0xffe3) | ("pc98", 0xffe4) => "CTRL",
        ("x68000", 0xffe5) => "CAPS",
        ("msx", 0xffe5) => "CAPS",
        ("pc98", 0xffe5) => "CAPS_LOCK",
        ("pc98", 0xff55) => "ROLL_DOWN_/_PgUp",
        ("pc98", 0xff56) => "ROLL_UP_/_PgDn",
        ("x68000", 0xff55) => "ROLL_UP",
        ("x68000", 0xff56) => "ROLL_DOWN",
        // Function keys: MSX F1..F5 double as F6..F10 with Shift
        // (field names "F1  F6" -> "F1__F6"); map F6..F10 onto
        // the same physical keys.
        ("msx", 0xffbe) | ("msx", 0xffc3) => "F1__F6",
        ("msx", 0xffbf) | ("msx", 0xffc4) => "F2__F7",
        ("msx", 0xffc0) | ("msx", 0xffc5) => "F3__F8",
        ("msx", 0xffc1) | ("msx", 0xffc6) => "F4__F9",
        ("msx", 0xffc2) | ("msx", 0xffc7) => "F5__F10",
        (_, 0xffbe) => "F1",
        (_, 0xffbf) => "F2",
        (_, 0xffc0) => "F3",
        (_, 0xffc1) => "F4",
        (_, 0xffc2) => "F5",
        (_, 0xffc3) => "F6",
        (_, 0xffc4) => "F7",
        (_, 0xffc5) => "F8",
        (_, 0xffc6) => "F9",
        (_, 0xffc7) => "F10",
        ("x68000", 0xffc8) => "XF1",
        ("x68000", 0xffc9) => "XF2",
        _ => return None,
    })
}

/// Printable keysym as text for natkeyboard posting.
pub fn keysym_text(keysym: u32) -> Option<char> {
    if (0x20..=0x7e).contains(&keysym) {
        char::from_u32(keysym)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_zip(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        // Minimal stored-entry zip writer for tests.
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let crc = crate::zip::crc32(data);
            let local_off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            for v in [20u16, 20, 0, 0, 0, 0] {
                central.extend_from_slice(&v.to_le_bytes());
            }
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn specs_cover_three_machines() {
        assert_eq!(MACHINES.len(), 3);
        assert_eq!(spec_for_arch("pc98").unwrap().engine, Engine::DosBoxX);
        assert_eq!(spec_for_arch("x68000").unwrap().driver, "x68kxvi");
        assert_eq!(spec_for_arch("msx").unwrap().driver, "nms8250");
        assert!(spec_for_arch("fmtowns").is_none());
        assert!(PC98.rom_optional && MSX.rom_optional && !X68000.rom_optional);
    }

    #[test]
    fn x68_driver_selection() {
        let v = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            x68_driver_for(&v(&["cgrom.dat", "iplromxv.dat", "scsiinco.bin"])).unwrap(),
            ("x68kxvi", "ipl11", "x68kxvi")
        );
        assert_eq!(
            x68_driver_for(&v(&["cgrom.dat", "iplrom.dat"])).unwrap(),
            ("x68000", "ipl10", "x68000")
        );
        assert!(x68_driver_for(&v(&["iplrom.dat"])).is_err());
        assert!(x68_driver_for(&v(&["cgrom.dat", "iplromxv.dat"])).is_err());
        assert!(x68_driver_for(&v(&["cgrom.dat"])).is_err());
    }

    #[test]
    fn rom_zip_aliases_sizes_and_missing() {
        // XM6-style names, in a subfolder, upper case.
        let zip = stored_zip(&[
            ("roms/CGROM.TMP", vec![0u8; 786_432]),
            ("roms/IPLROMXV.DAT", vec![0u8; 131_072]),
            ("roms/SCSIINROM.DAT", vec![0u8; 8_192]),
            ("roms/readme.txt", b"ignored".to_vec()),
        ]);
        let entries = rom_zip_entries(&X68000, &zip).unwrap();
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["cgrom.dat", "iplromxv.dat", "scsiinco.bin"]);
        assert!(missing_roms(&X68000, &entries).is_empty());

        // Wrong size is an upload-time error naming the file.
        let bad = stored_zip(&[("cgrom.dat", vec![0u8; 100])]);
        let err = rom_zip_entries(&X68000, &bad).unwrap_err();
        assert!(err.contains("cgrom.dat") && err.contains("786432"), "{err}");

        // Empty zip: every required MSX ROM named (for the
        // non-optional check path), PC-98 has none required.
        let empty = stored_zip(&[]);
        let e = rom_zip_entries(&MSX, &empty).unwrap();
        assert_eq!(missing_roms(&MSX, &e).len(), 3);
        let e = rom_zip_entries(&PC98, &empty).unwrap();
        assert!(missing_roms(&PC98, &e).is_empty());
        let e = rom_zip_entries(&PC98_MAME_ALT, &empty).unwrap();
        assert_eq!(missing_roms(&PC98_MAME_ALT, &e).len(), 10);
    }

    #[test]
    fn rom_zip_deflate_entry() {
        // Deflate a ROM with the same raw-deflate format zip uses,
        // via a fixed stored-block deflate stream (BTYPE=00).
        let data = vec![0xA5u8; 16_384];
        let mut comp = Vec::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let n = rest.len().min(65_535);
            comp.push(if n == rest.len() { 1 } else { 0 });
            comp.extend_from_slice(&(n as u16).to_le_bytes());
            comp.extend_from_slice(&(!(n as u16)).to_le_bytes());
            comp.extend_from_slice(&rest[..n]);
            rest = &rest[n..];
        }
        // Rebuild a zip by hand with method 8 for one entry.
        let name = "cbios_sub.rom";
        let crc = crate::zip::crc32(&data);
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        for v in [20u16, 0, 8, 0, 0] {
            zip.extend_from_slice(&v.to_le_bytes());
        }
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(&comp);
        let cd_off = zip.len() as u32;
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        for v in [20u16, 20, 0, 8, 0, 0] {
            central.extend_from_slice(&v.to_le_bytes());
        }
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        for v in [0u16, 0, 0, 0] {
            central.extend_from_slice(&v.to_le_bytes());
        }
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(&central);
        zip.extend_from_slice(b"PK\x05\x06");
        for v in [0u16, 0, 1, 1] {
            zip.extend_from_slice(&v.to_le_bytes());
        }
        zip.extend_from_slice(&(central.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let entries = rom_zip_entries(&MSX, &zip).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "d23128ec.ic118");
        assert_eq!(entries[0].1, data);
    }

    #[test]
    fn extract_and_check_rom_zip() {
        let dir = std::env::temp_dir().join(format!("yadoos-retro-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("x68000.zip");
        std::fs::write(
            &zip_path,
            stored_zip(&[
                ("cgrom.dat", vec![1u8; 786_432]),
                ("iplrom.dat", vec![2u8; 131_072]),
            ]),
        )
        .unwrap();
        check_rom_zip(&X68000, &zip_path).unwrap();
        let rompath = dir.join("roms");
        let written = extract_rom_zip(&X68000, &zip_path, &rompath).unwrap();
        assert_eq!(written, rompath.join("x68000"));
        assert_eq!(
            std::fs::read(written.join("iplrom.dat")).unwrap().len(),
            131_072
        );
        // A zip with no recognised ROM is rejected even for MSX.
        let bad = dir.join("bad.zip");
        std::fs::write(&bad, stored_zip(&[("hello.txt", b"x".to_vec())])).unwrap();
        assert!(check_rom_zip(&MSX, &bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mame_args_shape() {
        let opts = LaunchOpts {
            rompath: PathBuf::from("/data/vms/201/roms"),
            cfg_dir: PathBuf::from("/data/vms/201/mame-cfg"),
            nvram_dir: PathBuf::from("/data/vms/201/mame-nvram"),
            bridge_dir: PathBuf::from("/run/yadoos-towns-201"),
            audio_on: true,
            ram_mib: 4,
            media: vec![("flop1".into(), PathBuf::from("/data/floppy/human302.xdf"))],
            msx_mouse: false,
        };
        let args = mame_args(&X68000, "x68000", "ipl10", &opts).unwrap();
        assert_eq!(args[0], "x68000");
        assert!(args.windows(2).any(|w| w == ["-bios", "ipl10"]));
        assert!(args.windows(2).any(|w| w == ["-ramsize", "4M"]));
        assert!(args.windows(2).any(|w| w[0] == "-flop1"));
        assert!(args.iter().any(|a| a.ends_with("bridge.lua")));
        // SCSI HDD on the base machine is refused with guidance.
        let mut bad = opts.clone();
        bad.media = vec![("hard".into(), PathBuf::from("/data/vms/201/disk.hdi"))];
        assert!(mame_args(&X68000, "x68000", "ipl10", &bad).is_err());
        assert!(mame_args(&X68000, "x68kxvi", "ipl11", &bad).is_ok());
        // MSX cartridge + mouse slot.
        let mut msx = opts.clone();
        msx.media = vec![("cart1".into(), PathBuf::from("/data/iso/game.rom"))];
        msx.msx_mouse = true;
        let args = mame_args(&MSX, MSX.driver, MSX.bios, &msx).unwrap();
        assert!(args.windows(2).any(|w| w == ["-gen1", "mouse"]));
        assert!(!args.iter().any(|a| a == "-ramsize"));
        // Wrong extension refused.
        let mut bad = opts.clone();
        bad.media = vec![("cart1".into(), PathBuf::from("/data/iso/game.iso"))];
        assert!(mame_args(&MSX, MSX.driver, MSX.bios, &bad).is_err());
    }

    #[test]
    fn dosbox_x_config_and_console_args() {
        let opts = LaunchOpts {
            ram_mib: 16,
            media: vec![
                ("harddisk".into(), PathBuf::from("/data/vms/202/disk.hdi")),
                ("floppy1".into(), PathBuf::from("/data/floppy/game.fdi")),
            ],
            ..Default::default()
        };
        let conf = dosbox_x_config(&opts, true).unwrap();
        assert!(conf.contains("machine=pc98"));
        assert!(conf.contains("memsize=16"));
        assert!(conf.contains("imgmount a \"/data/vms/202/disk.hdi\" -t hdd"));
        assert!(conf.contains("imgmount 0 \"/data/floppy/game.fdi\" -t floppy"));
        assert!(conf.contains("boot -l a"));
        // No media: still a valid config (built-in DOS prompt).
        let conf = dosbox_x_config(&LaunchOpts::default(), true).unwrap();
        assert!(conf.contains("machine=pc98") && !conf.contains("boot -l"));
        let vnc = x11vnc_args(":201", 59201, Path::new("/run/yadoos-pc98-201/passwd"));
        assert!(vnc.windows(2).any(|w| w == ["-rfbport", "59201"]));
        assert!(vnc.iter().any(|a| a == "-localhost"));
        assert_eq!(xvfb_args(":201")[0], ":201");
    }

    #[test]
    fn bridge_lua_and_keysyms() {
        let lua = bridge_lua(Path::new("/run/yadoos-towns-201"));
        assert!(lua.contains("/run/yadoos-towns-201"));
        assert!(lua.contains("pixels()"));
        assert!(lua.contains(":mouse_port:x68k:X"));
        assert!(lua.contains(":MOUSE_X"));
        assert!(lua.contains("gsub"));
        assert_eq!(keysym_field("x68000", 0xff52), Some("Cursor_Up"));
        assert_eq!(keysym_field("msx", 0xff0d), Some("Enter"));
        assert_eq!(keysym_field("msx", 0xffc3), Some("F1__F6"));
        assert_eq!(keysym_field("pc98", 0xff08), Some("BACKSPACE"));
        assert_eq!(keysym_field("x68000", 0x61), None);
        assert_eq!(keysym_text(0x61), Some('a'));
    }
}
