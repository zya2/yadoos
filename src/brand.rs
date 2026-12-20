//! Centralized naming. "YadoOS (宿OS)" is a tentative name chosen
//! 2026-12-16; renaming the product should only require editing this
//! file plus the on-disk labels below (which are format constants:
//! changing them makes existing disks unrecognizable, so they are
//! listed separately and deliberately NOT derived from NAME).

/// Product name (Latin).
pub const NAME: &str = "YadoOS";
/// Product name (Japanese).
pub const NAME_JP: &str = "宿OS";
/// One-line description used in banners and the web GUI.
pub const TAGLINE: &str = "アップデートで吹っ飛ばない仮想化OS";
/// Default hostname.
pub const HOSTNAME: &str = "yadoos";
/// Kernel command-line prefix (yadoos.slot=a, yadoos.disk=<guid>).
pub const CMDLINE_PREFIX: &str = "yadoos";
/// ESP directory holding update state (ESP:/yadoos/).
pub const ESP_DIR: &str = "yadoos";
/// Declarative config file name on the data partition.
pub const CONFIG_FILE: &str = "yadoos.conf";
/// Environment-variable prefix for developer-mode overrides.
pub const ENV_PREFIX: &str = "YADOOS";

/// Partition labels (format constants, max 11 chars for FAT32).
pub const ESP_LABEL: &str = "YADOESP";
pub const DATA_LABEL: &str = "YADODATA";
