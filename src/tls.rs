//! Web GUI HTTPS: rustls TLS 1.2/1.3 with a persisted
//! self-signed certificate in /data/tls/{cert,key}.pem (key 0600).
//! The SHA-256 fingerprint is shown on the local GUI and the web
//! GUI so the operator can verify the browser warning is really
//! this machine. The certificate survives A/B updates and
//! rollbacks because it lives on the data partition, not a slot.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub fingerprint: String, // SHA-256, colon hex
    pub sans: Vec<String>,
}

struct TlsState {
    data_dir: PathBuf,
    config: Option<Arc<rustls::ServerConfig>>,
    info: Option<CertInfo>,
}

static STATE: OnceLock<Mutex<TlsState>> = OnceLock::new();

fn state() -> &'static Mutex<TlsState> {
    STATE.get_or_init(|| {
        Mutex::new(TlsState {
            data_dir: PathBuf::from("/data"),
            config: None,
            info: None,
        })
    })
}

fn sans() -> Vec<String> {
    let s = crate::settings::get();
    let mut v = vec![
        s.hostname.clone(),
        crate::brand::HOSTNAME.to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ];
    if let Some(ip) = crate::state::shared().ip.lock().unwrap().clone() {
        if !v.contains(&ip) {
            v.push(ip);
        }
    }
    v
}

/// Load the persisted certificate (generating it on first boot)
/// and build the rustls server config. Called after settings and
/// network are up so the SANs can include hostname + LAN IP.
pub fn init(data_dir: PathBuf) {
    {
        let mut st = state().lock().unwrap();
        st.data_dir = data_dir;
    }
    reload();
}

pub fn reload() {
    let data_dir = state().lock().unwrap().data_dir.clone();
    match load_or_generate(&data_dir) {
        Ok((config, info)) => {
            println!("[tls] web GUI certificate sha256={}", info.fingerprint);
            let mut st = state().lock().unwrap();
            st.config = Some(config);
            st.info = Some(info);
        }
        Err(e) => eprintln!("[tls] certificate unavailable: {e}"),
    }
}

pub fn server_config() -> Option<Arc<rustls::ServerConfig>> {
    state().lock().unwrap().config.clone()
}

pub fn cert_info() -> Option<CertInfo> {
    state().lock().unwrap().info.clone()
}

pub fn fingerprint() -> String {
    cert_info()
        .map(|i| i.fingerprint)
        .unwrap_or_else(|| "(証明書なし)".into())
}

/// Regenerate the self-signed certificate (browsers will see a
/// new fingerprint; the GUI shows the new value immediately).
pub fn regenerate() -> Result<CertInfo, String> {
    let data_dir = state().lock().unwrap().data_dir.clone();
    let (cert_pem, key_pem) = generate_self_signed()?;
    store(&data_dir, &cert_pem, &key_pem)?;
    reload();
    crate::state::log_line("[tls] self-signed certificate regenerated");
    cert_info().ok_or_else(|| "証明書の再生成に失敗しました".to_string())
}

fn load_or_generate(data_dir: &Path) -> Result<(Arc<rustls::ServerConfig>, CertInfo), String> {
    let dir = data_dir.join("tls");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(&cert_path)
            .map_err(|e| format!("cert.pem を読めません: {e}"))?;
        let key_pem =
            std::fs::read_to_string(&key_path).map_err(|e| format!("key.pem を読めません: {e}"))?;
        match build_config(&cert_pem, &key_pem) {
            Ok(pair) => return Ok(pair),
            Err(e) => eprintln!("[tls] stored certificate invalid ({e}); regenerating"),
        }
    }
    let (cert_pem, key_pem) = generate_self_signed()?;
    store(data_dir, &cert_pem, &key_pem)?;
    build_config(&cert_pem, &key_pem)
}

fn store(data_dir: &Path, cert_pem: &str, key_pem: &str) -> Result<(), String> {
    let dir = data_dir.join("tls");
    std::fs::create_dir_all(&dir).map_err(|e| format!("tlsフォルダを作成できません: {e}"))?;
    write_atomic(&dir.join("cert.pem"), cert_pem.as_bytes(), 0o644)?;
    write_atomic(&dir.join("key.pem"), key_pem.as_bytes(), 0o600)?;
    crate::sys::sync_disks();
    Ok(())
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    // Unique tmp created O_EXCL with the final mode from the start:
    // the private key must never exist world-readable, even briefly
    // (audit v0.5.3 low C).
    let tmp = path.with_extension(format!("pem.tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("保存できません: {e}"))?;
        f.write_all(data)
            .map_err(|e| format!("保存できません: {e}"))?;
        f.sync_all().map_err(|e| format!("保存できません: {e}"))?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(|e| format!("保存できません: {e}"))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn generate_self_signed() -> Result<(String, String), String> {
    let sans = sans();
    let cn = crate::settings::get().hostname;
    let mut params =
        rcgen::CertificateParams::new(sans).map_err(|e| format!("証明書パラメータ不正: {e}"))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, crate::brand::NAME);
    let now = crate::state::unix_now();
    params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 86_400)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.not_after = time::OffsetDateTime::from_unix_timestamp(now + 825 * 86_400)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let key_pair = rcgen::KeyPair::generate().map_err(|e| format!("鍵生成失敗: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("自己署名証明書の生成失敗: {e}"))?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

/// Decode one PEM block of the given label to DER bytes.
fn pem_block(pem: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin)? + begin.len();
    let stop = pem[start..].find(&end)? + start;
    let b64: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        let mut n = 0;
        for &c in chunk {
            if c == b'=' {
                break;
            }
            acc = (acc << 6) | val(c)?;
            n += 1;
        }
        match n {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]),
            2 => out.push((acc >> 4) as u8),
            _ => return None,
        }
    }
    Some(out)
}

fn build_config(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Arc<rustls::ServerConfig>, CertInfo), String> {
    let cert_der =
        pem_block(cert_pem, "CERTIFICATE").ok_or("cert.pem に CERTIFICATE ブロックがありません")?;
    let fingerprint = Sha256::digest(&cert_der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let key_der = pem_block(key_pem, "PRIVATE KEY")
        .or_else(|| pem_block(key_pem, "EC PRIVATE KEY"))
        .or_else(|| pem_block(key_pem, "RSA PRIVATE KEY"))
        .ok_or("key.pem に PRIVATE KEY ブロックがありません")?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS設定エラー: {e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::try_from(key_der).map_err(|e| format!("秘密鍵が不正です: {e}"))?,
        )
        .map_err(|e| format!("証明書と鍵が合いません: {e}"))?;
    Ok((
        Arc::new(config),
        CertInfo {
            fingerprint,
            sans: sans(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_values() {
        assert_eq!(base64_decode("TWFu").unwrap(), b"Man");
        assert_eq!(base64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(base64_decode("TQ==").unwrap(), b"M");
        assert!(base64_decode("!!").is_none());
    }

    #[test]
    fn pem_block_extraction() {
        let pem = "-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_block(pem, "CERTIFICATE").unwrap(), b"Man");
        assert!(pem_block(pem, "PRIVATE KEY").is_none());
    }
}
