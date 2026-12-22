//! Live migration + replication between YadoOS hosts (v0.13.0).
//!
//! A peer is another YadoOS host registered with its management
//! address and an rw API token issued *by that peer* (ops.rs
//! tokens; the plaintext lives in this host's declarative config
//! percent-encoded inside `peers=`, and config export strips it -
//! see vm::export_config). All peer traffic is HTTPS to the
//! peer's web GUI port (8443 by default); there is no plaintext
//! fallback, not even on the management NIC, because the bearer
//! token and whole VM disks cross this channel.
//!
//! TLS: tls.rs is server-side only, but the crates it already
//! uses (rustls + ring, in Cargo.toml since v0.5) include a full
//! client. ops.rs/ops2.rs already build rustls clients verified
//! against webpki roots for internet endpoints; a peer's
//! certificate is self-signed, so webpki verification can never
//! pass. This module therefore uses a custom
//! `rustls::client::danger::ServerCertVerifier` that checks the
//! handshake signature properly (rustls::crypto::
//! verify_tls12/13_signature) and pins the peer certificate by
//! SHA-256 fingerprint, trust-on-first-use: the first successful
//! connection records the fingerprint in
//! `<data>/peer-pins.conf` (peer_id|fingerprint|first_seen) and
//! every later connection must present the same certificate.
//! The operator can compare the fingerprint with the one shown
//! on the peer's GUI (`peer_cert_fingerprint`) and reset it with
//! `forget_peer_pin` after the peer regenerates its certificate.
//! First contact is the only unauthenticated moment; register
//! peers on a trusted LAN segment, like the browser warning.
//!
//! ---------------------------------------------------------------
//! Peer protocol (implemented by the receiving side in web.rs;
//! this module is the sending side and the spec):
//!
//! Common: HTTPS, `Authorization: Bearer <rw token>`,
//! HTTP/1.1, `Connection: close`, no redirects followed.
//! Errors are non-2xx with a plain-text or JSON
//! `{"ok":false,"error":"..."}` body; the sender surfaces the
//! body text (truncated) as the failure reason.
//!
//! 1. GET /api/status            (existing endpoint, read scope)
//!    -> 200 application/json, the api_status() document:
//!       {"name":..,"version":"0.13.0","accel":"kvm","ip":..,
//!        "host":{"cpu_count":N,"mem_total_mib":N,
//!                "mem_available_mib":N,"data_free_bytes":N,
//!                "data_total_bytes":N, ...},
//!        "vms":[{"id":101,"name":..,"running":true,
//!                "ram_mib":N,"arch":"x86_64", ...}], ...}
//!    Optional fields the sender also reads when present:
//!    top-level "hostname", host."cpu_model". Adding them to
//!    api_status() improves the pre-flight checks (CPU model
//!    mismatch refusal); absence is not an error.
//!
//! 2. POST /api/migrate/prepare  (rw scope)
//!    Content-Type: application/x-www-form-urlencoded
//!    Fields (all values percent-encoded):
//!      vm_id          destination VM id (same id as source)
//!      name, arch, ram_mib, disk_gib_total   summary for checks
//!      config         declarative config fragment: a default
//!                     [host] section (NO secrets, ignore it)
//!                     plus exactly one [vm <id>] section.
//!                     migrated_to/autostart/watchdog/wol/pool/
//!                     external-VNC/SPICE/passwords are already
//!                     cleared by the sender.
//!      nvram_b64      base64 UEFI nvram.fd ("" when BIOS/none)
//!      source_host, source_version
//!      end=1          trailing field (form decoder quirk guard)
//!    Receiver duties: verify rw scope; parse the fragment with
//!    vm::parse_config_report and reject on any error; refuse if
//!    a VM with this id is running on the receiver; install or
//!    replace the *stopped* definition; create empty own disks
//!    at the configured sizes (block migration fills them);
//!    write nvram.fd when supplied; allocate a migration TCP
//!    port, vm::set_incoming(id, port), start the VM (QEMU
//!    -incoming tcp:0.0.0.0:<port>); open that port in the
//!    management firewall for the sender's IP only and close it
//!    when the incoming migration finishes/fails/times out.
//!    -> 200 application/json {"ok":true,"port":NNNN,
//!       "message":"..."}  (a plain-text `port=NNNN` line is
//!       also accepted by the sender, JSON is canonical)
//!
//! 3. QEMU migration stream (not HTTP): the source runs QMP
//!    migrate uri=tcp:<peer-ip>:<port> blk=true, so RAM, device
//!    state and the full contents of every own disk cross on
//!    that one TCP connection (no shared storage). NOTE: this
//!    stream is plaintext QEMU migration protocol - it is not
//!    TLS-wrapped. It must stay on the management LAN; the
//!    receiver-side firewall rule above is what keeps it from
//!    being reachable by anything but the sending host.
//!
//! 4. POST /api/migrate/cancel   (rw scope, form field vm_id)
//!    Best-effort cleanup after a failed/aborted migration: if
//!    the destination VM is still waiting for incoming (guest
//!    never resumed), force-stop it and close the firewall
//!    opening. If the guest already resumed, do nothing and say
//!    so - cancelling must never kill a migrated guest.
//!    -> 200 {"ok":true,"message":"..."}
//!
//! 5. POST /api/migrate/replica  (rw scope)
//!    Content-Type: application/octet-stream, raw body = one
//!    `.yadobak.tar` backup archive (backup.rs format), headers:
//!      X-YadoOS-VM-Id:      source VM id
//!      X-YadoOS-Backup-Name: vm<id>-<unix>-<seq>.yadobak.tar
//!      X-YadoOS-Sha256:     hex SHA-256 of the body
//!    Receiver duties: verify rw scope and the SHA-256 while
//!    streaming to tmp/ (never buffer a whole archive in RAM);
//!    refuse if that VM id is running on the receiver; move the
//!    archive into backups/ and restore it under the same id
//!    (backup::restore_backup), leaving the replica *stopped*
//!    with autostart cleared, ready to start manually if the
//!    source host dies. A replica is a crash-consistent backup
//!    copy, not a running mirror: failover is a manual start
//!    on the peer, and the operator must make sure the source
//!    VM is really down first (split-brain is theirs to avoid).
//!    -> 200 {"ok":true,"message":"..."} after the restore
//!       completes (this can take minutes for large disks; the
//!       sender's read timeout accounts for it).
//!
//! Version rule: live migration requires the same YadoOS
//! major.minor on both hosts (the bundled QEMU/machine types
//! are only guaranteed to match within a release line);
//! replication only needs the backup format, but the same rule
//! is applied so a replica is known-restorable.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::backup;
use crate::json::{self, Json};
use crate::ops2::{pct_decode, pct_encode};
use crate::state;
use crate::vm::{self, VmDef};

// ------------------------------------------------------------ peers ----

/// One registered peer host. `token` is the peer's rw API token
/// (plaintext `yado_...`); in the config file it is stored
/// percent-encoded inside the `peers=` line and config export
/// strips it (vm::export_config), so an exported config never
/// carries another host's credential.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerDef {
    pub id: String,      // valid_peer_id, unique on this host
    pub name: String,    // display name, single line
    pub address: String, // "192.168.1.10" or "192.168.1.10:8443" (https fixed)
    pub token: String,   // peer's rw API token; "" after import until re-entered
    pub created: i64,
}

/// Peer id: short slug used in config lines, URLs and the pin
/// file, so keep it to a conservative charset.
pub fn valid_peer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Parse a peer address into (host, https port). Accepts an
/// IPv4 address or a DNS hostname, with an optional :port
/// (default 8443). Schemes, paths, userinfo and IPv6 literals
/// are rejected: the stored form is deliberately just
/// host[:port] so it can never smuggle a different endpoint.
pub fn parse_peer_address(address: &str) -> Result<(String, u16), String> {
    let address = address.trim();
    if address.is_empty() {
        return Err("ピアのアドレスが空です".into());
    }
    if address.contains("://") || address.contains('/') || address.contains('@') {
        return Err(format!(
            "ピアのアドレスは IP またはホスト名[:ポート] の形式にしてください: {address}"
        ));
    }
    let (host, port) = match address.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            if h.contains(':') {
                return Err(format!(
                    "IPv6アドレスには対応していません（IPv4かホスト名を使ってください）: {address}"
                ));
            }
            let port: u16 = p
                .parse()
                .map_err(|_| format!("ピアのポートが不正です: {address}"))?;
            if port == 0 {
                return Err(format!("ピアのポートが不正です: {address}"));
            }
            (h.to_string(), port)
        }
        _ => {
            if address.contains(':') {
                return Err(format!("ピアのアドレスが不正です: {address}"));
            }
            (address.to_string(), 8443)
        }
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        if host == "0.0.0.0" {
            return Err("ピアのアドレスに 0.0.0.0 は使えません".into());
        }
        return Ok((host, port));
    }
    // Hostname: dot-separated labels of [a-zA-Z0-9-].
    let valid_host = host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if !valid_host {
        return Err(format!(
            "ピアのアドレスが不正です（IPv4かホスト名[:ポート]）: {address}"
        ));
    }
    Ok((host.to_ascii_lowercase(), port))
}

pub fn valid_peer_address(address: &str) -> bool {
    parse_peer_address(address).is_ok()
}

/// Config-level validation (an imported peer may legitimately
/// have an empty token until the operator re-enters it).
pub fn validate_peer(peer: &PeerDef) -> Result<(), String> {
    if !valid_peer_id(&peer.id) {
        return Err(format!(
            "ピアIDが不正です: {}（小文字英数字・-・_、32文字以内）",
            peer.id
        ));
    }
    let name = peer.name.trim();
    // '|' and ';' are fine: the config encoding percent-encodes
    // the name, so they can never break the peers= line.
    if name.is_empty() || name.chars().count() > 48 || name.chars().any(|c| c.is_control()) {
        return Err("ピア名は48文字以内の1行にしてください".into());
    }
    parse_peer_address(&peer.address)?;
    Ok(())
}

/// Use-level validation: everything validate_peer checks plus a
/// plausible rw token (ops::verify_token's exact format).
fn validate_peer_for_use(peer: &PeerDef) -> Result<(String, u16), String> {
    validate_peer(peer)?;
    let secret = peer.token.strip_prefix("yado_").unwrap_or("");
    if secret.len() != 64 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "ピア「{}」のAPIトークンが未設定か不正です（相手ホストで発行した読み書きトークンを登録してください）",
            peer.name
        ));
    }
    parse_peer_address(&peer.address)
}

/// `peers=` config value: `id|name|address|token|created`
/// entries joined by `;`, free-text fields percent-encoded
/// (ops2::pct_encode, the v0.12 config convention).
pub fn render_peers(peers: &[PeerDef]) -> String {
    peers
        .iter()
        .map(|p| {
            format!(
                "{}|{}|{}|{}|{}",
                p.id,
                pct_encode(&p.name),
                pct_encode(&p.address),
                pct_encode(&p.token),
                p.created
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_peers(text: &str) -> Result<Vec<PeerDef>, String> {
    let mut out: Vec<PeerDef> = Vec::new();
    if text.trim().is_empty() {
        return Ok(out);
    }
    for part in text.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let f: Vec<&str> = part.split('|').collect();
        if f.len() != 5 {
            return Err(format!(
                "ピア定義の書式が不正です: {part}（id|name|address|token|created）"
            ));
        }
        let peer = PeerDef {
            id: f[0].trim().to_string(),
            name: pct_decode(f[1].trim())?,
            address: pct_decode(f[2].trim())?,
            token: pct_decode(f[3].trim())?,
            created: f[4]
                .trim()
                .parse()
                .map_err(|_| format!("ピア {} の作成時刻が不正です: {}", f[0], f[4]))?,
        };
        validate_peer(&peer)?;
        if out.iter().any(|p| p.id == peer.id) {
            return Err(format!("ピアID {} が重複しています", peer.id));
        }
        out.push(peer);
    }
    if out.len() > 16 {
        return Err("ピアは16台までです".into());
    }
    Ok(out)
}

pub fn find_peer(peer_id: &str) -> Option<PeerDef> {
    vm::config_snapshot()
        .host
        .peers
        .into_iter()
        .find(|p| p.id == peer_id)
}

// ------------------------------------------------- certificate pins ----

fn pins_path() -> PathBuf {
    vm::data_dir().join("peer-pins.conf")
}

fn load_pins() -> HashMap<String, (String, i64)> {
    let mut out = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(pins_path()) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('|').collect();
            if f.len() == 3 && valid_peer_id(f[0]) {
                out.insert(
                    f[0].to_string(),
                    (f[1].to_string(), f[2].parse().unwrap_or(0)),
                );
            }
        }
    }
    out
}

/// The pinned certificate fingerprint for a peer, once first
/// contact has recorded it. Show this next to the peer so the
/// operator can compare it with the peer GUI's fingerprint.
pub fn peer_cert_fingerprint(peer_id: &str) -> Option<String> {
    load_pins().get(peer_id).map(|(fp, _)| fp.clone())
}

/// Forget a peer's pinned certificate (after the peer
/// regenerated it). The next connection re-pins trust-on-first
/// -use, so only do this when the change is expected.
pub fn forget_peer_pin(peer_id: &str) -> Result<String, String> {
    let mut pins = load_pins();
    if pins.remove(peer_id).is_none() {
        return Err(format!("ピア {peer_id} の証明書ピンはありません"));
    }
    save_pins(&pins)?;
    state::log_line(format!(
        "[migrate] ピア {peer_id} の証明書ピンを削除しました（次回接続で再登録）"
    ));
    Ok(format!(
        "ピア {peer_id} の証明書ピンを削除しました。次回接続時に新しい証明書を登録します"
    ))
}

fn save_pins(pins: &HashMap<String, (String, i64)>) -> Result<(), String> {
    let mut lines: Vec<String> = pins
        .iter()
        .map(|(id, (fp, seen))| format!("{id}|{fp}|{seen}"))
        .collect();
    lines.sort();
    let text = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    crate::ops2::write_atomic(&pins_path(), text.as_bytes())
}

fn record_pin(peer_id: &str, fingerprint: &str) {
    let mut pins = load_pins();
    if pins.contains_key(peer_id) {
        return;
    }
    pins.insert(
        peer_id.to_string(),
        (fingerprint.to_string(), state::unix_now()),
    );
    match save_pins(&pins) {
        Ok(()) => state::log_line(format!(
            "[migrate] ピア {peer_id} の証明書を初回登録しました sha256={fingerprint}（相手GUIの表示と一致するか確認してください）"
        )),
        Err(e) => state::log_line(format!(
            "[migrate] ピア {peer_id} の証明書ピンを保存できませんでした: {e}"
        )),
    }
}

/// SHA-256 fingerprint in tls.rs's display format (colon hex).
fn cert_fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Pin check, split out for tests: Ok(()) when there is no pin
/// yet (first use) or the observed fingerprint matches.
fn check_pin(expected: Option<&str>, observed: &str) -> Result<(), String> {
    match expected {
        None => Ok(()),
        Some(fp) if fp.eq_ignore_ascii_case(observed) => Ok(()),
        Some(fp) => Err(format!(
            "ピアの証明書が登録済みのものと違います（登録: {fp} / 提示: {observed}）。相手が証明書を再生成した場合は、相手GUIのフィンガープリントと一致することを確認してからピンを削除してください"
        )),
    }
}

/// rustls verifier for a peer's self-signed certificate: the
/// chain is not webpki-verified (it cannot be), but the
/// handshake signature is verified for real and the certificate
/// itself must match the pinned fingerprint when one exists.
#[derive(Debug)]
struct PinVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    expected: Option<String>,
    observed: Arc<Mutex<Option<String>>>,
}

impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let observed = cert_fingerprint(end_entity.as_ref());
        *self.observed.lock().unwrap() = Some(observed.clone());
        check_pin(self.expected.as_deref(), &observed).map_err(rustls::Error::General)?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ------------------------------------------------------ peer HTTP ----

struct PeerResponse {
    status: u16,
    body: Vec<u8>,
    cert_fingerprint: String,
}

enum PeerBody<'a> {
    Empty,
    Bytes(&'a [u8]),
    /// Streamed from disk so a multi-GB replica archive never
    /// sits in RAM.
    File(PathBuf, u64),
}

impl PeerBody<'_> {
    fn len(&self) -> u64 {
        match self {
            PeerBody::Empty => 0,
            PeerBody::Bytes(b) => b.len() as u64,
            PeerBody::File(_, n) => *n,
        }
    }
}

/// One HTTPS request to a peer. No redirects, no plaintext, the
/// bearer token only ever crosses the pinned TLS connection.
fn peer_request(
    peer: &PeerDef,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    extra_headers: &[(String, String)],
    body: PeerBody<'_>,
    read_timeout: Duration,
    max_response: usize,
) -> Result<PeerResponse, String> {
    let (host, port) = validate_peer_for_use(peer)?;
    let addr = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("ピア {}（{host}）の名前解決に失敗しました: {e}", peer.name))?
        .next()
        .ok_or_else(|| format!("ピア {}（{host}）のアドレスが見つかりません", peer.name))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| {
        format!(
            "ピア {}（{}）へ接続できません: {e}（相手の電源・管理NIC・HTTPSポートを確認してください）",
            peer.name, peer.address
        )
    })?;
    tcp.set_read_timeout(Some(read_timeout)).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(300))).ok();
    tcp.set_nodelay(true).ok();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let observed = Arc::new(Mutex::new(None));
    let verifier = Arc::new(PinVerifier {
        provider: provider.clone(),
        expected: peer_cert_fingerprint(&peer.id),
        observed: observed.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| format!("TLS設定エラー: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| format!("ピアのホスト名が不正です: {e}"))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS初期化失敗: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);

    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: YadoOS/{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n",
        state::VERSION,
        peer.token
    );
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    for (name, value) in extra_headers {
        if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err("不正なHTTPヘッダです".into());
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    // The first write drives the TLS handshake; a pin mismatch
    // surfaces here with the verifier's message.
    stream
        .write_all(head.as_bytes())
        .map_err(|e| format!("ピア {} への送信に失敗しました: {e}", peer.name))?;
    match &body {
        PeerBody::Empty => {}
        PeerBody::Bytes(bytes) => stream
            .write_all(bytes)
            .map_err(|e| format!("ピア {} への送信に失敗しました: {e}", peer.name))?,
        PeerBody::File(path, _) => {
            let mut file = std::fs::File::open(path)
                .map_err(|e| format!("{} を開けません: {e}", path.display()))?;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = file
                    .read(&mut buf)
                    .map_err(|e| format!("{} の読み取りに失敗しました: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                stream
                    .write_all(&buf[..n])
                    .map_err(|e| format!("ピア {} への転送に失敗しました: {e}", peer.name))?;
            }
        }
    }
    stream
        .flush()
        .map_err(|e| format!("ピア {} への送信に失敗しました: {e}", peer.name))?;

    let fingerprint = observed.lock().unwrap().clone().unwrap_or_default();
    if !fingerprint.is_empty() {
        record_pin(&peer.id, &fingerprint);
    }

    // Response head, then exactly Content-Length body bytes
    // (web.rs respond() always sends it). Chunked is decoded
    // too so a future receiver change cannot break the sender.
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    let head_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            return Err(format!("ピア {} の応答ヘッダが大きすぎます", peer.name));
        }
        match stream.read(&mut buf) {
            Ok(0) => return Err(format!("ピア {} が応答せずに接続を閉じました", peer.name)),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => {
                return Err(format!(
                    "ピア {} の応答読み取りに失敗しました: {e}",
                    peer.name
                ))
            }
        }
    };
    let head_text = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let status: u16 = head_text
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("ピア {} の応答が不正です", peer.name))?;
    let header = |name: &str| -> Option<String> {
        head_text.lines().skip(1).find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case(name) {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
    };
    let mut body_bytes: Vec<u8> = raw.split_off(head_end);
    if header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        loop {
            match decode_chunked(&body_bytes) {
                Some(decoded) => {
                    body_bytes = decoded;
                    break;
                }
                None => match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        body_bytes.extend_from_slice(&buf[..n]);
                        if body_bytes.len() > max_response + 64 * 1024 {
                            return Err(format!("ピア {} の応答が大きすぎます", peer.name));
                        }
                    }
                    Err(e) => {
                        return Err(format!(
                            "ピア {} の応答読み取りに失敗しました: {e}",
                            peer.name
                        ))
                    }
                },
            }
        }
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if len > max_response {
            return Err(format!("ピア {} の応答が大きすぎます", peer.name));
        }
        while body_bytes.len() < len {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => body_bytes.extend_from_slice(&buf[..n]),
                Err(e) => {
                    return Err(format!(
                        "ピア {} の応答読み取りに失敗しました: {e}",
                        peer.name
                    ))
                }
            }
        }
        body_bytes.truncate(len);
    } else {
        // No length: read to close, capped.
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    body_bytes.extend_from_slice(&buf[..n]);
                    if body_bytes.len() > max_response {
                        return Err(format!("ピア {} の応答が大きすぎます", peer.name));
                    }
                }
                // Abrupt TLS close after a complete-looking body
                // is how some stacks end Connection: close.
                Err(_) if !body_bytes.is_empty() => break,
                Err(e) => {
                    return Err(format!(
                        "ピア {} の応答読み取りに失敗しました: {e}",
                        peer.name
                    ))
                }
            }
        }
    }
    if body_bytes.len() > max_response {
        return Err(format!("ピア {} の応答が大きすぎます", peer.name));
    }
    Ok(PeerResponse {
        status,
        body: body_bytes,
        cert_fingerprint: fingerprint,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode a complete chunked body; None = need more bytes.
fn decode_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = find_subslice(rest, b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Turn a peer response into Ok(body text) or an error carrying
/// the peer's own message. 401/403 get token guidance because
/// that is the failure operators actually hit.
fn peer_ok(peer: &PeerDef, resp: PeerResponse) -> Result<String, String> {
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    if (200..300).contains(&resp.status) {
        // A 200 with {"ok":false,...} is still a failure.
        if let Ok(v) = json::parse(text.trim()) {
            if v.get("ok").and_then(|o| o.as_bool()) == Some(false) {
                let msg = v
                    .get("error")
                    .and_then(|e| e.as_str())
                    .unwrap_or("相手が失敗を返しました");
                return Err(format!("ピア「{}」: {msg}", peer.name));
            }
        }
        return Ok(text);
    }
    let detail = json::parse(text.trim())
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| text.trim().chars().take(300).collect());
    let hint = match resp.status {
        401 => "（APIトークンが無効です。相手ホストで読み書きトークンを発行し直して登録してください）",
        403 => "（読み取り専用トークンでは実行できません。相手ホストで読み書きトークンを発行してください）",
        404 => "（相手のYadoOSが古く、この機能に対応していない可能性があります）",
        _ => "",
    };
    Err(format!(
        "ピア「{}」が HTTP {} を返しました: {detail}{hint}",
        peer.name, resp.status
    ))
}

/// Extract the "message" field of a JSON peer reply, or the raw
/// text when the reply is not JSON.
fn peer_message(text: &str) -> String {
    if let Ok(v) = json::parse(text.trim()) {
        if let Some(m) = v.get("message").and_then(|m| m.as_str()) {
            return m.to_string();
        }
    }
    text.trim().to_string()
}

// ----------------------------------------------------- peer status ----

#[derive(Clone, Debug, PartialEq)]
pub struct PeerVm {
    pub id: u32,
    pub name: String,
    pub running: bool,
    pub ram_mib: u32,
    pub arch: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PeerStatus {
    pub peer_id: String,
    pub hostname: String, // "" when the peer does not report it
    pub version: String,
    pub ip: String,
    pub accel: String, // "kvm" | "tcg" | ""
    pub cpu_count: u64,
    pub cpu_model: String, // "" when not reported
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub data_free_bytes: u64,
    pub data_total_bytes: u64,
    pub vms: Vec<PeerVm>,
    pub cert_fingerprint: String,
}

impl PeerStatus {
    pub fn vm(&self, id: u32) -> Option<&PeerVm> {
        self.vms.iter().find(|v| v.id == id)
    }
}

fn json_u64(v: Option<&Json>) -> u64 {
    v.and_then(|n| n.as_f64())
        .map(|n| if n > 0.0 { n as u64 } else { 0 })
        .unwrap_or(0)
}

fn parse_peer_status(peer_id: &str, text: &str, fingerprint: &str) -> Result<PeerStatus, String> {
    let v = json::parse(text.trim()).map_err(|e| format!("ピアの状態応答を解析できません: {e}"))?;
    let host = v.get("host");
    let get = |key: &str| v.get(key).and_then(|x| x.as_str()).unwrap_or("");
    let hget = |key: &str| {
        host.and_then(|h| h.get(key))
            .and_then(|x| x.as_str())
            .unwrap_or("")
    };
    let vms = v
        .get("vms")
        .and_then(|a| a.as_arr())
        .map(|arr| {
            arr.iter()
                .filter_map(|vm| {
                    Some(PeerVm {
                        id: json_u64(vm.get("id")) as u32,
                        name: vm
                            .get("name")
                            .and_then(|n| n.as_str())
                            .unwrap_or("")
                            .to_string(),
                        running: vm.get("running").and_then(|r| r.as_bool()).unwrap_or(false),
                        ram_mib: json_u64(vm.get("ram_mib")) as u32,
                        arch: vm
                            .get("arch")
                            .and_then(|a| a.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .filter(|vm| vm.id != 0)
                .collect()
        })
        .unwrap_or_default();
    Ok(PeerStatus {
        peer_id: peer_id.to_string(),
        hostname: get("hostname").to_string(),
        version: get("version").to_string(),
        ip: get("ip").to_string(),
        accel: get("accel").to_string(),
        cpu_count: json_u64(host.and_then(|h| h.get("cpu_count"))),
        cpu_model: hget("cpu_model").to_string(),
        mem_total_mib: json_u64(host.and_then(|h| h.get("mem_total_mib"))),
        mem_available_mib: json_u64(host.and_then(|h| h.get("mem_available_mib"))),
        data_free_bytes: json_u64(host.and_then(|h| h.get("data_free_bytes"))),
        data_total_bytes: json_u64(host.and_then(|h| h.get("data_total_bytes"))),
        vms,
        cert_fingerprint: fingerprint.to_string(),
    })
}

/// GET /api/status on the peer (protocol step 1).
pub fn peer_status(peer: &PeerDef) -> Result<PeerStatus, String> {
    let resp = peer_request(
        peer,
        "GET",
        "/api/status",
        None,
        &[],
        PeerBody::Empty,
        Duration::from_secs(30),
        4 * 1024 * 1024,
    )?;
    let fingerprint = resp.cert_fingerprint.clone();
    let text = peer_ok(peer, resp)?;
    parse_peer_status(&peer.id, &text, &fingerprint)
}

/// POST /api/migrate/prepare with a form payload built by
/// build_prepare_payload (protocol step 2). Returns the raw
/// reply body; parse_prepare_port extracts the migration port.
pub fn peer_prepare(peer: &PeerDef, payload: &str) -> Result<String, String> {
    let resp = peer_request(
        peer,
        "POST",
        "/api/migrate/prepare",
        Some("application/x-www-form-urlencoded"),
        &[],
        PeerBody::Bytes(payload.as_bytes()),
        // The receiver creates disks and starts QEMU before
        // replying; give it room.
        Duration::from_secs(300),
        1024 * 1024,
    )?;
    peer_ok(peer, resp)
}

/// Migration TCP port from a prepare reply: JSON {"port":N}
/// canonically, a `port=N` line also accepted.
pub fn parse_prepare_port(reply: &str) -> Result<u16, String> {
    if let Ok(v) = json::parse(reply.trim()) {
        if let Some(port) = v.get("port").and_then(|p| p.as_f64()) {
            if (1.0..=65535.0).contains(&port) {
                return Ok(port as u16);
            }
        }
    }
    for line in reply.lines() {
        if let Some(value) = line.trim().strip_prefix("port=") {
            if let Ok(port) = value.trim().parse::<u16>() {
                if port != 0 {
                    return Ok(port);
                }
            }
        }
    }
    Err(format!(
        "相手の準備応答から移行ポートを取得できませんでした: {}",
        reply.trim().chars().take(300).collect::<String>()
    ))
}


/// NBD port from a prepare reply (disk mirror target).
pub fn parse_prepare_nbd_port(reply: &str) -> Result<u16, String> {
    if let Ok(v) = json::parse(reply.trim()) {
        if let Some(port) = v.get("nbd_port").and_then(|p| p.as_f64()) {
            if (1.0..=65535.0).contains(&port) {
                return Ok(port as u16);
            }
        }
    }
    Err(
        "相手の準備応答にNBDポートがありません（相手のYadoOSが古い可能性があります）"
            .into(),
    )
}

fn mirror_job_ids(def: &VmDef) -> Vec<String> {
    def.disks
        .iter()
        .enumerate()
        .filter(|(_, d)| !d.is_attached())
        .map(|(i, _)| format!("mig-hd{i}"))
        .collect()
}

fn cancel_mirrors(vm_id: u32, def: &VmDef) {
    for job in mirror_job_ids(def) {
        let _ = vm::qmp_timeout(
            vm_id,
            &format!(
                "{{\"execute\":\"block-job-cancel\",\"arguments\":{{\"device\":{}}}}}",
                json::quoted(&job)
            ),
            Duration::from_secs(30),
        );
    }
}

/// Start NBD mirror jobs for every own disk and wait until all
/// are ready (target in sync). QEMU 11 removed blk= block
/// migration, so disks move with blockdev-mirror to the
/// destination's NBD exports while the guest keeps running.
fn start_mirrors_and_wait(
    def: &VmDef,
    peer_ip: &str,
    nbd_port: u16,
    peer_name: &str,
) -> Result<(), String> {
    let vm_id = def.id;
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.is_attached() {
            continue;
        }
        vm::qmp(
            vm_id,
            &format!(
                "{{\"execute\":\"blockdev-add\",\"arguments\":{{\"driver\":\"nbd\",\"node-name\":\"mig-target-hd{i}\",\"server\":{{\"type\":\"inet\",\"host\":{},\"port\":\"{nbd_port}\"}},\"export\":\"hd{i}\"}}}}",
                json::quoted(peer_ip)
            ),
        )
        .map_err(|e| format!("ディスク{}のNBD接続に失敗しました: {e}", i + 1))?;
        vm::qmp(
            vm_id,
            &format!("{{\"execute\":\"blockdev-mirror\",\"arguments\":{{\"job-id\":\"mig-hd{i}\",\"device\":\"hd{i}\",\"target\":\"mig-target-hd{i}\",\"sync\":\"full\"}}}}"),
        )
        .map_err(|e| format!("ディスク{}のミラー開始に失敗しました: {e}", i + 1))?;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(6 * 3600);
    let mut last_percent = 0u32;
    let mut last_progress = std::time::Instant::now();
    loop {
        if cancelled() {
            cancel_mirrors(vm_id, def);
            return Err("中止されました".into());
        }
        let reply = vm::qmp_timeout(
            vm_id,
            "{\"execute\":\"query-jobs\"}",
            Duration::from_secs(30),
        )
        .map_err(|e| format!("ミラー状態の確認に失敗しました: {e}"))?;
        let jobs = match &reply {
            Json::Arr(items) => items.clone(),
            _ => Vec::new(),
        };
        let want = mirror_job_ids(def);
        let mut ready = 0usize;
        let mut done_bytes = 0u64;
        let mut total_bytes = 0u64;
        for job in &jobs {
            let id = job.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if !want.iter().any(|w| w == id) {
                continue;
            }
            let status = job.get("status").and_then(|v| v.as_str()).unwrap_or("");
            if status == "ready" {
                ready += 1;
            }
            if let Some(err) = job.get("error").and_then(|v| v.as_str()) {
                if !err.is_empty() {
                    cancel_mirrors(vm_id, def);
                    return Err(format!("ディスクミラーに失敗しました: {err}"));
                }
            }
            done_bytes += json_u64(job.get("offset"));
            total_bytes += json_u64(job.get("len"));
        }
        let percent = if total_bytes > 0 {
            ((done_bytes.min(total_bytes) as u128 * 90) / total_bytes as u128) as u32
        } else {
            0
        };
        if percent > last_percent {
            last_percent = percent;
            last_progress = std::time::Instant::now();
        }
        set_job(
            "migrating",
            percent,
            format!(
                "VM {vm_id} のディスクをピア「{peer_name}」へミラー中です（{percent}%）"
            ),
        );
        if ready >= want.len() {
            return Ok(());
        }
        if std::time::Instant::now() > deadline
            || last_progress.elapsed() > Duration::from_secs(30 * 60)
        {
            cancel_mirrors(vm_id, def);
            return Err("ディスクミラーが進まないため中止しました".into());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn complete_mirrors(vm_id: u32, def: &VmDef) {
    for job in mirror_job_ids(def) {
        let _ = vm::qmp_timeout(
            vm_id,
            &format!(
                "{{\"execute\":\"block-job-complete\",\"arguments\":{{\"device\":{}}}}}",
                json::quoted(&job)
            ),
            Duration::from_secs(60),
        );
    }
}

/// POST /api/migrate/cancel (protocol step 4). Best effort:
/// callers log and continue on error.
pub fn peer_migrate_cancel(peer: &PeerDef, vm_id: u32) -> Result<String, String> {
    let payload = format!("vm_id={vm_id}&end=1");
    let resp = peer_request(
        peer,
        "POST",
        "/api/migrate/cancel",
        Some("application/x-www-form-urlencoded"),
        &[],
        PeerBody::Bytes(payload.as_bytes()),
        Duration::from_secs(120),
        1024 * 1024,
    )?;
    Ok(peer_message(&peer_ok(peer, resp)?))
}

/// POST /api/migrate/replica with an in-memory archive
/// (protocol step 5). replicate_now streams from disk instead;
/// this form exists for small archives and tests.
pub fn peer_replicate(
    peer: &PeerDef,
    vm_id: u32,
    backup_name: &str,
    data: &[u8],
) -> Result<String, String> {
    if !backup::valid_backup_name(backup_name) {
        return Err(format!("バックアップ名が不正です: {backup_name}"));
    }
    let sha = crate::ops::sha256_hex(data);
    let headers = replica_headers(vm_id, backup_name, &sha);
    let resp = peer_request(
        peer,
        "POST",
        "/api/migrate/replica",
        Some("application/octet-stream"),
        &headers,
        PeerBody::Bytes(data),
        Duration::from_secs(3600),
        1024 * 1024,
    )?;
    Ok(peer_message(&peer_ok(peer, resp)?))
}

fn replica_headers(vm_id: u32, backup_name: &str, sha256: &str) -> Vec<(String, String)> {
    vec![
        ("X-YadoOS-VM-Id".into(), vm_id.to_string()),
        ("X-YadoOS-Backup-Name".into(), backup_name.to_string()),
        ("X-YadoOS-Sha256".into(), sha256.to_string()),
    ]
}

fn peer_replicate_file(
    peer: &PeerDef,
    vm_id: u32,
    backup_name: &str,
    path: &Path,
) -> Result<String, String> {
    if !backup::valid_backup_name(backup_name) {
        return Err(format!("バックアップ名が不正です: {backup_name}"));
    }
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{} を確認できません: {e}", path.display()))?
        .len();
    let sha = crate::ops::sha256_file(path)?;
    let headers = replica_headers(vm_id, backup_name, &sha);
    let resp = peer_request(
        peer,
        "POST",
        "/api/migrate/replica",
        Some("application/octet-stream"),
        &headers,
        PeerBody::File(path.to_path_buf(), size),
        // Upload time is bounded per socket write; this timeout
        // covers the receiver's restore after the upload.
        Duration::from_secs(3600),
        1024 * 1024,
    )?;
    Ok(peer_message(&peer_ok(peer, resp)?))
}

// -------------------------------------------------- compatibility ----

/// Same major.minor release line (see module docs). Versions
/// are "0.13.0" style; anything unparsable is incompatible.
pub fn version_compatible(ours: &str, peer: &str) -> bool {
    fn major_minor(v: &str) -> Option<(u32, u32)> {
        let mut parts = v.trim().trim_start_matches('v').split('.');
        let major: u32 = parts.next()?.parse().ok()?;
        let minor_text = parts.next()?;
        let minor: u32 = minor_text
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .ok()?;
        Some((major, minor))
    }
    match (major_minor(ours), major_minor(peer)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Why this VM cannot live-migrate, as operator-readable
/// reasons (empty = migratable). Pure over the definition plus
/// the running flag so it is unit-testable and the GUI can show
/// the reasons before the operator commits.
pub fn migration_compat_errors(def: &VmDef, running: bool) -> Vec<String> {
    let mut errors: Vec<String> = Vec::new();
    if !running {
        errors.push(format!(
            "VM {} は稼働していません（ライブマイグレーションは稼働中VM専用です。停止中はレプリケーションを使ってください）",
            def.id
        ));
    }
    if !def.migrated_to.is_empty() {
        errors.push(format!(
            "VM {} は {} へ移行済みマークが付いています（二重起動防止のため移行できません）",
            def.id, def.migrated_to
        ));
    }
    if !vm::is_x86_family(&def.arch) {
        errors.push(format!(
            "アーキテクチャ {} はライブマイグレーション非対応です（x86_64 / i386 のみ。レトロ機・FM TOWNS・他アーキはレプリケーションを使ってください）",
            def.arch
        ));
    }
    if !def.pci_passthrough.is_empty() {
        errors
            .push("PCIパススルー（VFIO）使用中は移行できません（デバイス状態を移せません）".into());
    }
    if !def.usb_passthrough.is_empty() {
        errors.push(
            "USBパススルー使用中は移行できません（相手側の同じデバイスへは繋ぎ替えられません）"
                .into(),
        );
    }
    if def.tpm != "none" {
        errors.push("TPM使用中は移行できません（swtpmの状態＝TPMの同一性を移せません）".into());
    }
    if def.secure_boot {
        errors.push(
            "Secure Boot有効時は移行できません（NVRAMの信頼チェーンを保証できません）".into(),
        );
    }
    if def.disks.is_empty() {
        errors.push("ディスクがありません".into());
    }
    for (i, disk) in def.disks.iter().enumerate() {
        if disk.is_attached() {
            errors.push(format!(
                "ディスク{}はメディアライブラリのイメージ接続（{}）のため移行できません（自前ディスクのみ移行できます）",
                i + 1,
                disk.source
            ));
        }
        if disk.bus == "none" {
            errors.push(format!("ディスク{}のバスが none です", i + 1));
        }
    }
    if def.cdroms.iter().any(|iso| !iso.is_empty()) || !def.iso.is_empty() {
        errors.push(
            "CD/DVDにISOが入っています（相手ホストに同じISOがある保証がないため、排出してから移行してください）"
                .into(),
        );
    }
    if def.floppies.iter().any(|f| !f.image.is_empty()) {
        errors.push("フロッピーイメージが入っています（排出してから移行してください）".into());
    }
    if !def.kernel.is_empty() || !def.initrd.is_empty() {
        errors.push("カーネル直接起動（-kernel/-initrd）は移行できません".into());
    }
    for serial in &def.serials {
        if matches!(
            serial.backend.as_str(),
            "device" | "tcp-listen" | "tcp-connect" | "pty"
        ) {
            errors.push(format!(
                "シリアルポートのバックエンド {} は移行できません（file/null/none のみにしてください）",
                serial.backend
            ));
            break;
        }
    }
    if def.audio_backend == "device" {
        errors.push("音声出力先デバイス指定は移行できません".into());
    }
    if def.nested_virt {
        errors.push("ゲスト内仮想化（nested virt）有効時は移行できません".into());
    }
    if vm::is_legacy_cpu_model(&def.cpu_model) || def.icount != "off" {
        errors.push("レガシーCPUモデル / icount（TCG専用）は移行できません".into());
    }
    if !def.cpu_pin.is_empty() {
        errors.push(
            "CPUピン留め指定は移行できません（相手ホストのコア構成が違うため解除してください）"
                .into(),
        );
    }
    if def.hugepages {
        errors.push("hugepages使用時は移行できません".into());
    }
    errors
}

pub fn check_migration_compat(def: &VmDef, running: bool) -> Result<(), String> {
    let errors = migration_compat_errors(def, running);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" / "))
    }
}

/// Peer-side pre-flight: version line, same-id collision, RAM
/// and disk headroom, accelerator and (when both sides report
/// it) CPU model. Disk headroom uses full virtual size because
/// block migration can grow the destination qcow2 to whatever
/// the source actually holds, up to virtual size.
pub fn check_peer_capacity(
    def: &VmDef,
    source_accel: &str,
    source_cpu_model: &str,
    status: &PeerStatus,
) -> Result<(), String> {
    if !version_compatible(state::VERSION, &status.version) {
        return Err(format!(
            "相手のYadoOSバージョン {} はこのホスト（{}）と移行互換がありません（同じメジャー.マイナーが必要です）",
            if status.version.is_empty() {
                "不明"
            } else {
                &status.version
            },
            state::VERSION
        ));
    }
    if let Some(existing) = status.vm(def.id) {
        if existing.running {
            return Err(format!(
                "相手ホストでVM {}「{}」が既に稼働しています（二重起動を防ぐため移行できません）",
                def.id, existing.name
            ));
        }
    }
    if status.mem_available_mib == 0 {
        return Err("相手ホストの空きメモリを確認できませんでした".into());
    }
    let ram_needed = def.ram_mib as u64 + 512;
    if status.mem_available_mib < ram_needed {
        return Err(format!(
            "相手ホストの空きメモリ不足です（必要 {} MiB＝VM {} MiB＋予備512 MiB、空き {} MiB）",
            ram_needed, def.ram_mib, status.mem_available_mib
        ));
    }
    let disk_gib: u64 = def.disks.iter().map(|d| d.size_gib as u64).sum();
    let disk_needed = (disk_gib + 1) * 1024 * 1024 * 1024;
    if status.data_free_bytes < disk_needed {
        return Err(format!(
            "相手ホストの空き容量不足です（必要 {}＝ディスク仮想容量 {} GiB＋予備1 GiB、空き {}）",
            vm::fmt_bytes(disk_needed),
            disk_gib,
            vm::fmt_bytes(status.data_free_bytes)
        ));
    }
    if !source_accel.is_empty() && !status.accel.is_empty() && source_accel != status.accel {
        return Err(format!(
            "アクセラレーションが違います（このホスト: {} / 相手: {}）。KVMとTCGの間では移行できません",
            source_accel.to_uppercase(),
            status.accel.to_uppercase()
        ));
    }
    if matches!(def.cpu_model.as_str(), "auto" | "host")
        && !source_cpu_model.is_empty()
        && !status.cpu_model.is_empty()
        && source_cpu_model != status.cpu_model
    {
        return Err(format!(
            "CPUモデルが違います（このホスト: {source_cpu_model} / 相手: {}）。CPUモデル auto/host は同じCPU同士でのみ移行できます（qemu64等の固定モデルに変えると移行できます）",
            status.cpu_model
        ));
    }
    Ok(())
}

/// The VM definition as the destination should install it:
/// identity and hardware shape preserved, everything that is
/// host-local or dangerous to copy cleared.
fn destination_def(def: &VmDef) -> VmDef {
    let mut dest = def.clone();
    dest.migrated_to.clear();
    dest.autostart = false;
    // A watchdog on the destination would restart the VM from
    // its still-empty disks if the incoming QEMU exits.
    dest.watchdog = false;
    dest.wol = false;
    dest.pool = "default".into();
    dest.vnc_external = false;
    dest.vnc_accounts.clear();
    dest.vnc_password.clear();
    // Keep spice_enabled: vdagent/usb-redir devices are part
    // of the migrated device shape; removing them makes the
    // destination reject the migration stream. External
    // exposure and the password do not carry over (the
    // destination regenerates a password in prepare).
    dest.spice_external = false;
    dest.spice_password.clear();
    dest.cpu_pin.clear();
    dest.normalize();
    dest
}

/// Build the /api/migrate/prepare form payload. The config
/// fragment carries a *default* [host] section: rendering the
/// live host section would send this host's peer tokens and
/// notification secrets to the destination.
pub fn build_prepare_payload_with_nvram(
    def: &VmDef,
    nvram: Option<&[u8]>,
) -> Result<String, String> {
    if let Some(bytes) = nvram {
        if bytes.len() > 8 * 1024 * 1024 {
            return Err("NVRAMが大きすぎます（8 MiB超）".into());
        }
    }
    let dest = destination_def(def);
    let fragment = vm::Config {
        host: crate::settings::Settings::default(),
        vms: vec![dest.clone()],
        templates: Vec::new(),
    };
    let config_text = vm::render_config(&fragment);
    let disk_gib_total: u64 = dest.disks.iter().map(|d| d.size_gib as u64).sum();
    let fields: Vec<(&str, String)> = vec![
        ("vm_id", dest.id.to_string()),
        ("name", dest.name.clone()),
        ("arch", dest.arch.clone()),
        ("ram_mib", dest.ram_mib.to_string()),
        ("disk_gib_total", disk_gib_total.to_string()),
        ("config", config_text),
        (
            "nvram_b64",
            nvram.map(crate::ops2::base64_encode).unwrap_or_default(),
        ),
        ("source_host", crate::settings::get().hostname),
        ("source_version", state::VERSION.to_string()),
        // Trailing field: web.rs url_decode historically drops a
        // %XX escape at the very end of the body.
        ("end", "1".to_string()),
    ];
    Ok(fields
        .iter()
        .map(|(k, v)| format!("{k}={}", pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&"))
}

/// build_prepare_payload_with_nvram plus reading this VM's
/// nvram.fd when it has one (UEFI boot entries travel with the
/// guest; block migration itself does not carry NVRAM).
pub fn build_prepare_payload(def: &VmDef) -> Result<String, String> {
    let nvram_path = vm::vm_dir(&vm::data_dir(), def.id).join("nvram.fd");
    let nvram = match std::fs::read(&nvram_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("NVRAMを読めません: {e}")),
    };
    build_prepare_payload_with_nvram(def, nvram.as_deref())
}

// ------------------------------------------- migration job ----

#[derive(Clone, Debug, PartialEq)]
pub struct MigrationJob {
    pub vm_id: u32,
    pub peer_id: String,
    /// checking | preparing | migrating | finishing |
    /// done | failed | cancelled
    pub phase: String,
    pub percent: u32,
    pub message: String,
    pub started: i64,
    pub finished: i64, // 0 while running
}

impl MigrationJob {
    pub fn is_active(&self) -> bool {
        matches!(
            self.phase.as_str(),
            "checking" | "preparing" | "migrating" | "finishing"
        )
    }
}

static JOB: Mutex<Option<MigrationJob>> = Mutex::new(None);
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn job_status() -> Option<MigrationJob> {
    JOB.lock().unwrap().clone()
}

fn set_job(phase: &str, percent: u32, message: impl Into<String>) {
    let message = message.into();
    let mut guard = JOB.lock().unwrap();
    if let Some(job) = guard.as_mut() {
        job.phase = phase.to_string();
        job.percent = percent.min(100);
        job.message = message;
        if !job.is_active() {
            job.finished = state::unix_now();
        }
    }
}

/// JSON form for the web GUI / API.
pub fn job_json() -> String {
    match job_status() {
        None => "{\"job\":null}".to_string(),
        Some(job) => format!(
            "{{\"job\":{{\"vm_id\":{},\"peer_id\":{},\"phase\":{},\"percent\":{},\"message\":{},\"started\":{},\"finished\":{}}}}}",
            job.vm_id,
            json::quoted(&job.peer_id),
            json::quoted(&job.phase),
            job.percent,
            json::quoted(&job.message),
            job.started,
            job.finished
        ),
    }
}

/// Start a live migration in a worker thread. Synchronous
/// refusals (unknown peer/VM, incompatibility, another job,
/// VM busy) come back as Err; everything after that is reported
/// through job_status(). One migration at a time per host.
pub fn start_migration(vm_id: u32, peer_id: &str) -> Result<String, String> {
    let peer = find_peer(peer_id).ok_or_else(|| format!("ピア {peer_id} が登録されていません"))?;
    validate_peer_for_use(&peer)?;
    // Refuse migrating to ourselves (same management endpoint).
    let (host, port) = parse_peer_address(&peer.address)?;
    let own_ip = state::shared().ip.lock().unwrap().clone();
    if own_ip.as_deref() == Some(host.as_str()) && port == crate::settings::get().https_port {
        return Err("ピアのアドレスがこのホスト自身を指しています".into());
    }
    let status = vm::statuses()
        .into_iter()
        .find(|s| s.def.id == vm_id)
        .ok_or_else(|| format!("VM {vm_id} がありません"))?;
    check_migration_compat(&status.def, status.running)?;
    {
        let mut guard = JOB.lock().unwrap();
        if let Some(job) = guard.as_ref() {
            if job.is_active() {
                return Err(format!(
                    "VM {} の移行が実行中です（{} {}%）。同時に1件までです",
                    job.vm_id, job.phase, job.percent
                ));
            }
        }
        *guard = Some(MigrationJob {
            vm_id,
            peer_id: peer_id.to_string(),
            phase: "checking".into(),
            percent: 0,
            message: format!("ピア「{}」を確認しています", peer.name),
            started: state::unix_now(),
            finished: 0,
        });
    }
    CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    // Claim the VM for the whole migration so stop/edit/backup
    // cannot race it. The guard moves to the worker and is
    // dropped just before the final force-stop (which claims
    // "stopping" itself).
    let claim = match vm::claim_vm(vm_id, "migrating") {
        Ok(guard) => guard,
        Err(e) => {
            set_job("failed", 0, e.clone());
            return Err(e);
        }
    };
    let def = status.def.clone();
    let accel = status.accel.clone();
    let peer_name = peer.name.clone();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_migration(&def, &accel, &peer, claim)
        }));
        if result.is_err() {
            // A panicked worker must not leave a job that looks
            // alive forever (PID 1 must not die either).
            set_job(
                "failed",
                job_status().map(|j| j.percent).unwrap_or(0),
                "移行ワーカーが異常終了しました。VMの状態とログを確認してください",
            );
            state::log_line(format!("[migrate] VM {} migration worker panicked", def.id));
        }
    });
    Ok(format!(
        "VM {vm_id}「{}」のライブマイグレーションをピア「{}」へ開始しました",
        status.def.name, peer_name
    ))
}

/// Ask the running migration to abort. Before the QMP migrate
/// command this is a clean abort; during transfer it issues
/// migrate_cancel and the source guest keeps running. Once the
/// guest has switched over (finishing) it cannot be cancelled.
pub fn cancel_migration() -> Result<String, String> {
    let job = job_status().ok_or("実行中の移行はありません")?;
    if !job.is_active() {
        return Err("実行中の移行はありません".into());
    }
    if job.phase == "finishing" {
        return Err(
            "移行は完了処理中です（ゲストは既に相手側で再開しています）。中止できません".into(),
        );
    }
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    Ok(format!(
        "VM {} の移行中止を要求しました（元VMはこのホストで継続します）",
        job.vm_id
    ))
}

fn cancelled() -> bool {
    CANCEL_REQUESTED.load(Ordering::SeqCst)
}

/// Percent from a query-migrate reply: RAM + disk transferred
/// over RAM + disk total (block migration moves both).
fn migration_percent(reply: &Json) -> u32 {
    let part = |key: &str| -> (u64, u64) {
        let section = reply.get(key);
        (
            json_u64(section.and_then(|s| s.get("transferred"))),
            json_u64(section.and_then(|s| s.get("total"))),
        )
    };
    let (ram_done, ram_total) = part("ram");
    let (disk_done, disk_total) = part("disk");
    let total = ram_total.saturating_add(disk_total);
    if total == 0 {
        return 0;
    }
    let done = ram_done.saturating_add(disk_done).min(total);
    ((done as u128 * 100) / total as u128) as u32
}

fn run_migration(def: &VmDef, accel: &str, peer: &PeerDef, claim: vm::VmOpGuard) {
    let vm_id = def.id;
    let mut prepared = false;
    let outcome = (|| -> Result<String, String> {
        // 1. Peer pre-flight.
        set_job(
            "checking",
            0,
            format!("ピア「{}」の状態を確認しています", peer.name),
        );
        let status = peer_status(peer)?;
        let source_cpu = vm::host_info().cpu_model;
        check_peer_capacity(def, accel, &source_cpu, &status)?;
        if cancelled() {
            return Err("中止されました".into());
        }
        // Re-check the source right before committing: the VM
        // may have stopped since start_migration looked.
        let now = vm::statuses()
            .into_iter()
            .find(|s| s.def.id == vm_id)
            .ok_or_else(|| format!("VM {vm_id} がありません"))?;
        check_migration_compat(&now.def, now.running)?;

        // 2. Destination: definition + empty disks + -incoming.
        set_job(
            "preparing",
            0,
            format!(
                "ピア「{}」にVM定義を送り、受け入れ準備をしています",
                peer.name
            ),
        );
        let payload = build_prepare_payload(&now.def)?;
        let reply = peer_prepare(peer, &payload)?;
        prepared = true;
        let migrate_port = parse_prepare_port(&reply)?;
        let nbd_port = parse_prepare_nbd_port(&reply)?;
        if cancelled() {
            return Err("中止されました".into());
        }
        let (peer_host, _) = parse_peer_address(&peer.address)?;
        // QEMU's tcp: URI wants an address it can connect to;
        // resolve a hostname to IPv4 here so a DNS hiccup fails
        // before the migrate command, not inside it.
        let peer_ip = (peer_host.as_str(), migrate_port)
            .to_socket_addrs()
            .map_err(|e| format!("ピアの名前解決に失敗しました: {e}"))?
            .find(|a| a.is_ipv4())
            .map(|a| a.ip().to_string())
            .ok_or_else(|| "ピアのIPv4アドレスが見つかりません".to_string())?;

        // 3. Mirror disks to the destination NBD exports, then
        // QMP migrate RAM/device state (QEMU 11 removed blk=).
        start_mirrors_and_wait(&now.def, &peer_ip, nbd_port, &peer.name)
            .map_err(|e| {
                if e == "中止されました" {
                    e
                } else {
                    format!("ディスク転送に失敗しました: {e}")
                }
            })?;
        if cancelled() {
            cancel_mirrors(vm_id, &now.def);
            return Err("中止されました".into());
        }
        set_job(
            "migrating",
            0,
            format!(
                "VM {vm_id} をピア「{}」へ転送しています（メモリ＋ディスク）",
                peer.name
            ),
        );
        state::log_line(format!(
            "[migrate] VM {vm_id} -> peer {} ({peer_ip}:{migrate_port}) migration started (disks mirrored via NBD {nbd_port})",
            peer.id
        ));
        let uri = format!("tcp:{peer_ip}:{migrate_port}");
        vm::qmp(
            vm_id,
            &format!(
                "{{\"execute\":\"migrate\",\"arguments\":{{\"uri\":{}}}}}",
                json::quoted(&uri)
            ),
        )
        .map_err(|e| format!("移行開始に失敗しました: {e}"))?;

        // 4. Poll query-migrate.
        let deadline = std::time::Instant::now() + Duration::from_secs(6 * 3600);
        let mut last_percent = 0u32;
        let mut last_progress = std::time::Instant::now();
        let mut cancel_sent = false;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if cancelled() && !cancel_sent {
                cancel_sent = true;
                set_job(
                    "migrating",
                    last_percent,
                    "移行を中止しています（元VMは継続します）",
                );
                let _ = vm::qmp_timeout(
                    vm_id,
                    "{\"execute\":\"migrate_cancel\"}",
                    Duration::from_secs(30),
                );
            }
            let reply = match vm::qmp_timeout(
                vm_id,
                "{\"execute\":\"query-migrate\"}",
                Duration::from_secs(30),
            ) {
                Ok(reply) => reply,
                Err(e) => {
                    if !vm::is_running(vm_id) {
                        return Err(format!(
                            "転送中に元VMが停止しました: {e}（相手側の状態を確認してください）"
                        ));
                    }
                    // Transient QMP hiccup: keep polling until
                    // the overall deadline.
                    if std::time::Instant::now() > deadline {
                        return Err(format!("移行の状態確認がタイムアウトしました: {e}"));
                    }
                    continue;
                }
            };
            let mig_status = reply
                .get("status")
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();
            let percent = 90 + migration_percent(&reply) / 10;
            if percent > last_percent {
                last_percent = percent;
                last_progress = std::time::Instant::now();
            }
            match mig_status.as_str() {
                "completed" => break,
                "failed" | "cancelled" => {
                    let desc = reply
                        .get("error-desc")
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    cancel_mirrors(vm_id, &now.def);
                    if cancel_sent || mig_status == "cancelled" {
                        return Err("中止されました".into());
                    }
                    return Err(format!(
                        "移行に失敗しました{}",
                        if desc.is_empty() {
                            String::new()
                        } else {
                            format!(": {desc}")
                        }
                    ));
                }
                "setup" | "active" | "pre-switchover" | "device" | "postcopy-active"
                | "cancelling" | "wait-unplug" => {
                    if !cancel_sent {
                        set_job(
                            "migrating",
                            percent,
                            format!("VM {vm_id} を転送中です（{percent}%、相手: {}）", peer.name),
                        );
                    }
                }
                other => {
                    set_job(
                        "migrating",
                        percent,
                        format!("VM {vm_id} を転送中です（状態: {other}）"),
                    );
                }
            }
            if std::time::Instant::now() > deadline {
                let _ = vm::qmp_timeout(
                    vm_id,
                    "{\"execute\":\"migrate_cancel\"}",
                    Duration::from_secs(30),
                );
                return Err("移行が6時間を超えたため中止しました".into());
            }
            if last_progress.elapsed() > Duration::from_secs(30 * 60) && !cancel_sent {
                let _ = vm::qmp_timeout(
                    vm_id,
                    "{\"execute\":\"migrate_cancel\"}",
                    Duration::from_secs(30),
                );
                return Err(
                    "移行の進捗が30分間止まったため中止しました（ネットワークを確認してください）"
                        .into(),
                );
            }
        }
        complete_mirrors(vm_id, &now.def);
        Ok(peer_ip)
    })();

    match outcome {
        Ok(_peer_ip) => {
            // 5. Guest resumed on the peer. Mark this host's copy
            // migrated (start refuses, autostart off) and stop
            // the paused source QEMU. From here there is no
            // rollback: resuming the source would split-brain.
            set_job(
                "finishing",
                100,
                format!("移行完了。元VMを停止し、移行済みとして記録しています"),
            );
            let peer_label = peer.name.clone();
            let marked = vm::save_config_mutated(|cfg| {
                if let Some(vm_def) = cfg.vms.iter_mut().find(|v| v.id == vm_id) {
                    vm_def.migrated_to = peer_label.clone();
                    vm_def.autostart = false;
                }
                Ok(())
            });
            if let Ok(cfg) = &marked {
                crate::settings::adopt(cfg.host.clone());
            }
            drop(claim);
            let stopped = if vm::is_running(vm_id) {
                vm::force_stop_vm(vm_id)
            } else {
                Ok(format!("VM {vm_id} は既に停止しています"))
            };
            // Confirm the destination really has it running;
            // QMP "completed" is authoritative, this only
            // decides how loud the final message is.
            let mut dest_confirmed = false;
            for _ in 0..5 {
                if let Ok(status) = peer_status(peer) {
                    if status.vm(vm_id).is_some_and(|v| v.running) {
                        dest_confirmed = true;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            match (marked, stopped) {
                (Ok(_), Ok(_)) if dest_confirmed => {
                    let msg = format!(
                        "VM {vm_id} をピア「{}」へライブマイグレーションしました（相手で稼働中を確認、元VMは移行済みとして停止）",
                        peer.name
                    );
                    state::log_line(format!("[migrate] {msg}"));
                    set_job("done", 100, msg);
                }
                (Ok(_), Ok(_)) => {
                    let msg = format!(
                        "VM {vm_id} の移行は完了し元VMを停止しましたが、相手での稼働を確認できませんでした。ピア「{}」の状態を今すぐ確認してください",
                        peer.name
                    );
                    state::log_line(format!("[migrate] {msg}"));
                    set_job("failed", 100, msg);
                }
                (marked, stopped) => {
                    let mut problems = Vec::new();
                    if let Err(e) = marked {
                        problems.push(format!("移行済みマークの保存失敗: {e}"));
                    }
                    if let Err(e) = stopped {
                        problems.push(format!("元VMの停止失敗: {e}"));
                    }
                    let msg = format!(
                        "VM {vm_id} の移行自体は完了しましたが、後処理に失敗しました: {}。二重起動を防ぐため、元VMが停止していることと自動起動が無効なことを確認してください",
                        problems.join(" / ")
                    );
                    state::log_line(format!("[migrate] {msg}"));
                    set_job("failed", 100, msg);
                }
            }
        }
        Err(reason) => {
            let was_cancel = reason == "中止されました";
            // Clean up the waiting destination, and make sure
            // the source guest is running again (a failed
            // migration can leave it paused).
            if prepared {
                match peer_migrate_cancel(peer, vm_id) {
                    Ok(msg) => state::log_line(format!(
                        "[migrate] peer {} prepare cleanup: {msg}",
                        peer.id
                    )),
                    Err(e) => state::log_line(format!(
                        "[migrate] peer {} prepare cleanup failed: {e}（相手側で受け入れ待ちVMが残っていないか確認してください）",
                        peer.id
                    )),
                }
            }
            if vm::is_running(vm_id) {
                if let Ok(status) = vm::qmp_timeout(
                    vm_id,
                    "{\"execute\":\"query-status\"}",
                    Duration::from_secs(10),
                ) {
                    let running = status
                        .get("running")
                        .and_then(|r| r.as_bool())
                        .unwrap_or(true);
                    if !running {
                        let _ = vm::qmp_timeout(
                            vm_id,
                            "{\"execute\":\"cont\"}",
                            Duration::from_secs(10),
                        );
                        state::log_line(format!(
                            "[migrate] VM {vm_id} resumed on source after failed migration"
                        ));
                    }
                }
            }
            drop(claim);
            let percent = job_status().map(|j| j.percent).unwrap_or(0);
            if was_cancel {
                let msg = format!(
                    "VM {vm_id} の移行を中止しました。元VMはこのホストで稼働を継続しています"
                );
                state::log_line(format!("[migrate] {msg}"));
                set_job("cancelled", percent, msg);
            } else {
                let msg = format!(
                    "VM {vm_id} の移行に失敗しました: {reason}。元VMはこのホストで稼働を継続しています"
                );
                state::log_line(format!("[migrate] {msg}"));
                set_job("failed", percent, msg);
            }
        }
    }
}

// -------------------------------------------------- replication ----

/// One replication schedule: VM -> peer, every interval_hours
/// (0 = manual only). The peer keeps a stopped, restored copy
/// (see protocol step 5); last_ok/last_error are the outcome of
/// the most recent attempt, persisted in the config.
#[derive(Clone, Debug, PartialEq)]
pub struct ReplicaDef {
    pub vm_id: u32,
    pub peer_id: String,
    pub interval_hours: u32, // 0 = manual only
    pub last_ok: i64,        // unix time, 0 = never
    pub last_error: String,  // "" = last attempt succeeded / none yet
}

/// `replicas=` config value:
/// `vm_id|peer_id|interval_hours|last_ok|last_error` joined by
/// `;`, last_error percent-encoded.
pub fn render_replicas(replicas: &[ReplicaDef]) -> String {
    replicas
        .iter()
        .map(|r| {
            format!(
                "{}|{}|{}|{}|{}",
                r.vm_id,
                r.peer_id,
                r.interval_hours,
                r.last_ok,
                pct_encode(&r.last_error)
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn parse_replicas(text: &str) -> Result<Vec<ReplicaDef>, String> {
    let mut out: Vec<ReplicaDef> = Vec::new();
    if text.trim().is_empty() {
        return Ok(out);
    }
    for part in text.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let f: Vec<&str> = part.split('|').collect();
        if f.len() != 5 {
            return Err(format!(
                "レプリケーション定義の書式が不正です: {part}（vm_id|peer_id|interval_hours|last_ok|last_error）"
            ));
        }
        let vm_id: u32 = f[0]
            .trim()
            .parse()
            .map_err(|_| format!("レプリケーションのVM IDが不正です: {}", f[0]))?;
        if !(100..=999).contains(&vm_id) {
            return Err(format!("レプリケーションのVM IDが不正です: {vm_id}"));
        }
        let peer_id = f[1].trim().to_string();
        if !valid_peer_id(&peer_id) {
            return Err(format!("レプリケーションのピアIDが不正です: {peer_id}"));
        }
        let interval_hours: u32 = f[2]
            .trim()
            .parse()
            .map_err(|_| format!("レプリケーション間隔が不正です: {}", f[2]))?;
        if interval_hours > 24 * 365 {
            return Err(format!(
                "レプリケーション間隔は{}時間以内にしてください",
                24 * 365
            ));
        }
        let replica = ReplicaDef {
            vm_id,
            peer_id,
            interval_hours,
            last_ok: f[3]
                .trim()
                .parse()
                .map_err(|_| format!("レプリケーション最終成功時刻が不正です: {}", f[3]))?,
            last_error: pct_decode(f[4].trim())?,
        };
        if out
            .iter()
            .any(|r| r.vm_id == replica.vm_id && r.peer_id == replica.peer_id)
        {
            return Err(format!(
                "VM {} -> ピア {} のレプリケーションが重複しています",
                replica.vm_id, replica.peer_id
            ));
        }
        out.push(replica);
    }
    if out.len() > 64 {
        return Err("レプリケーションは64件までです".into());
    }
    Ok(out)
}

static REPLICA_RUNNING: AtomicBool = AtomicBool::new(false);

struct ReplicaGuard;
impl Drop for ReplicaGuard {
    fn drop(&mut self) {
        REPLICA_RUNNING.store(false, Ordering::SeqCst);
    }
}

pub fn replica_running() -> bool {
    REPLICA_RUNNING.load(Ordering::SeqCst)
}

/// Record an attempt's outcome in the matching ReplicaDef
/// (ad-hoc replication without a schedule records nothing).
fn record_replica_result(vm_id: u32, peer_id: &str, result: &Result<String, String>) {
    // Ad-hoc replication (no schedule) must not rewrite the
    // config just to record nothing.
    let scheduled = vm::config_snapshot()
        .host
        .replicas
        .iter()
        .any(|r| r.vm_id == vm_id && r.peer_id == peer_id);
    if !scheduled {
        return;
    }
    let now = state::unix_now();
    let saved = vm::save_config_mutated(|cfg| {
        if let Some(replica) = cfg
            .host
            .replicas
            .iter_mut()
            .find(|r| r.vm_id == vm_id && r.peer_id == peer_id)
        {
            match result {
                Ok(_) => {
                    replica.last_ok = now;
                    replica.last_error.clear();
                }
                Err(e) => {
                    replica.last_error = e.chars().take(300).collect();
                }
            }
        }
        Ok(())
    });
    match saved {
        Ok(cfg) => crate::settings::adopt(cfg.host.clone()),
        Err(e) => state::log_line(format!(
            "[replica] VM {vm_id} -> {peer_id} の結果を保存できませんでした: {e}"
        )),
    }
}

/// Replicate one VM to a peer now: take a backup (live
/// crash-consistent when running, exact when stopped), stream
/// the archive to the peer, and have the peer restore it as a
/// stopped copy. The local archive stays in backups/ under the
/// normal retention policy. Synchronous and long-running
/// (backup + transfer + remote restore); call from a worker
/// thread, not a request handler. One replication at a time.
pub fn replicate_now(vm_id: u32, peer_id: &str) -> Result<String, String> {
    if REPLICA_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("別のレプリケーションが実行中です".into());
    }
    let _guard = ReplicaGuard;
    let result = replicate_now_inner(vm_id, peer_id);
    record_replica_result(vm_id, peer_id, &result);
    result
}

fn replicate_now_inner(vm_id: u32, peer_id: &str) -> Result<String, String> {
    let peer = find_peer(peer_id).ok_or_else(|| format!("ピア {peer_id} が登録されていません"))?;
    validate_peer_for_use(&peer)?;
    let def = vm::get_vm(vm_id).ok_or_else(|| format!("VM {vm_id} がありません"))?;
    if !def.migrated_to.is_empty() {
        return Err(format!(
            "VM {vm_id} は {} へ移行済みです（このホストのコピーは古いためレプリケーションしません）",
            def.migrated_to
        ));
    }
    // Peer pre-flight: version line and same-id collision. The
    // receiver refuses a running same-id VM too, but failing
    // before a long backup is kinder.
    let status = peer_status(&peer)?;
    if !version_compatible(state::VERSION, &status.version) {
        return Err(format!(
            "相手のYadoOSバージョン {} はこのホスト（{}）と互換がありません（同じメジャー.マイナーが必要です）",
            if status.version.is_empty() {
                "不明"
            } else {
                &status.version
            },
            state::VERSION
        ));
    }
    if let Some(existing) = status.vm(vm_id) {
        if existing.running {
            return Err(format!(
                "相手ホストでVM {vm_id}「{}」が稼働中のため、複製で上書きできません（停止してから実行してください）",
                existing.name
            ));
        }
    }
    let disk_gib: u64 = def.disks.iter().map(|d| d.size_gib as u64).sum();
    let disk_needed = (disk_gib + 1) * 1024 * 1024 * 1024;
    if status.data_free_bytes > 0 && status.data_free_bytes < disk_needed {
        return Err(format!(
            "相手ホストの空き容量不足です（必要見込み {}、空き {}）",
            vm::fmt_bytes(disk_needed),
            vm::fmt_bytes(status.data_free_bytes)
        ));
    }

    // Backup, then find the archive it just created (backup_vm
    // reports a human message, not the file name).
    let before: Vec<String> = backup::list_backups().into_iter().map(|b| b.name).collect();
    state::log_line(format!(
        "[replica] VM {vm_id} -> peer {} backup started",
        peer.id
    ));
    backup::backup_vm(vm_id, "replica")?;
    let archive = backup::list_backups()
        .into_iter()
        .filter(|b| b.vm_id == vm_id && !before.contains(&b.name))
        .max_by_key(|b| b.created)
        .ok_or("作成したバックアップアーカイブが見つかりません")?;
    let path = backup::backups_dir().join(&archive.name);
    state::log_line(format!(
        "[replica] VM {vm_id} -> peer {} transferring {} ({})",
        peer.id,
        archive.name,
        vm::fmt_bytes(archive.bytes)
    ));
    let reply = peer_replicate_file(&peer, vm_id, &archive.name, &path)?;
    let msg = format!(
        "VM {vm_id}「{}」をピア「{}」へレプリケーションしました（{}、相手では停止状態の複製として保持）{}",
        def.name,
        peer.name,
        vm::fmt_bytes(archive.bytes),
        if reply.is_empty() {
            String::new()
        } else {
            format!(": {reply}")
        }
    );
    state::log_line(format!("[replica] {msg}"));
    Ok(msg)
}

/// Periodic replication thread body; the parent spawns it once
/// from main. Checks every minute; a schedule is due when its
/// interval has elapsed since the last success. Failures retry
/// at most hourly so a dead peer is not hammered, and the
/// first run after boot is staggered so autostart guests and
/// the web GUI come up first.
pub fn replica_loop() {
    std::thread::sleep(Duration::from_secs(120));
    let mut last_attempt: HashMap<(u32, String), i64> = HashMap::new();
    loop {
        let replicas = vm::config_snapshot().host.replicas;
        let now = state::unix_now();
        for replica in &replicas {
            if replica.interval_hours == 0 {
                continue;
            }
            let interval_secs = replica.interval_hours as i64 * 3600;
            let due_since_success = replica.last_ok == 0 || now - replica.last_ok >= interval_secs;
            if !due_since_success {
                continue;
            }
            let key = (replica.vm_id, replica.peer_id.clone());
            let retry_gap = interval_secs.min(3600);
            if let Some(attempted) = last_attempt.get(&key) {
                if now - attempted < retry_gap {
                    continue;
                }
            }
            last_attempt.insert(key, now);
            state::log_line(format!(
                "[replica] VM {} -> peer {} scheduled replication started",
                replica.vm_id, replica.peer_id
            ));
            match replicate_now(replica.vm_id, &replica.peer_id) {
                Ok(msg) => state::log_line(format!("[replica] {msg}")),
                Err(e) => state::log_line(format!(
                    "[replica] VM {} -> peer {} failed: {e}",
                    replica.vm_id, replica.peer_id
                )),
            }
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// Spawn replica_loop exactly once (convenience for main).
pub fn spawn_replica_loop() {
    static SPAWNED: OnceLock<()> = OnceLock::new();
    SPAWNED.get_or_init(|| {
        std::thread::spawn(replica_loop);
    });
}

// ------------------------------------------------------------ tests ----

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_peer() -> PeerDef {
        PeerDef {
            id: "r320-2".into(),
            name: "予備ホスト | 2号機".into(),
            address: "192.168.1.10:8443".into(),
            token: format!("yado_{}", "ab".repeat(32)),
            created: 1797431760,
        }
    }

    #[test]
    fn peers_render_parse_roundtrip() {
        let peers = vec![
            sample_peer(),
            PeerDef {
                id: "peer_b".into(),
                name: "B".into(),
                address: "yado2.local".into(),
                token: String::new(), // stripped by export/import
                created: 0,
            },
        ];
        let rendered = render_peers(&peers);
        // One config line: no raw separators or newlines from
        // the free-text fields leak into the encoding.
        assert!(!rendered.contains('\n'));
        assert_eq!(parse_peers(&rendered).unwrap(), peers);
        assert_eq!(render_peers(&[]), "");
        assert_eq!(parse_peers("").unwrap(), Vec::<PeerDef>::new());
        // Malformed lines are errors, never silent defaults.
        assert!(parse_peers("only|three|fields").is_err());
        assert!(parse_peers("Bad ID|name|192.168.1.1|tok|0").is_err());
        assert!(parse_peers("a|name|https://192.168.1.1|tok|0").is_err());
        let dup = format!("{0};{0}", render_peers(&[sample_peer()]));
        assert!(parse_peers(&dup).is_err());
    }

    #[test]
    fn replicas_render_parse_roundtrip() {
        let replicas = vec![
            ReplicaDef {
                vm_id: 101,
                peer_id: "r320-2".into(),
                interval_hours: 24,
                last_ok: 1797431760,
                last_error: String::new(),
            },
            ReplicaDef {
                vm_id: 205,
                peer_id: "peer_b".into(),
                interval_hours: 0,
                last_ok: 0,
                last_error: "接続できません: timeout | retry; later".into(),
            },
        ];
        let rendered = render_replicas(&replicas);
        assert!(!rendered.contains('\n'));
        assert_eq!(parse_replicas(&rendered).unwrap(), replicas);
        assert_eq!(parse_replicas("").unwrap(), Vec::<ReplicaDef>::new());
        assert!(parse_replicas("99|peer|1|0|").is_err());
        assert!(parse_replicas("101|Bad Peer|1|0|").is_err());
        assert!(parse_replicas("101|peer|99999|0|").is_err());
    }

    #[test]
    fn peer_id_and_address_validation() {
        assert!(valid_peer_id("r320-2"));
        assert!(valid_peer_id("a"));
        assert!(!valid_peer_id(""));
        assert!(!valid_peer_id("-lead"));
        assert!(!valid_peer_id("Upper"));
        assert!(!valid_peer_id("has space"));
        assert!(!valid_peer_id(&"x".repeat(33)));

        assert_eq!(
            parse_peer_address("192.168.1.10").unwrap(),
            ("192.168.1.10".to_string(), 8443)
        );
        assert_eq!(
            parse_peer_address("192.168.1.10:9443").unwrap(),
            ("192.168.1.10".to_string(), 9443)
        );
        assert_eq!(
            parse_peer_address("Yado2.Local").unwrap(),
            ("yado2.local".to_string(), 8443)
        );
        for bad in [
            "",
            "https://192.168.1.10",
            "192.168.1.10/path",
            "user@192.168.1.10",
            "0.0.0.0",
            "192.168.1.10:0",
            "192.168.1.10:99999",
            "[::1]:8443",
            "-bad-.local",
            "bad..local",
            "192.168.1.10:",
        ] {
            assert!(parse_peer_address(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn compat_refusals_have_reasons() {
        let base = vm::new_default(101, "test");
        assert!(migration_compat_errors(&base, true).is_empty());
        // Not running.
        assert!(migration_compat_errors(&base, false)
            .iter()
            .any(|e| e.contains("稼働していません")));
        // Retro / non-x86 arch.
        let mut def = base.clone();
        def.arch = "pc98".into();
        assert!(migration_compat_errors(&def, true)
            .iter()
            .any(|e| e.contains("非対応")));
        // Passthrough, TPM, Secure Boot.
        let mut def = base.clone();
        def.pci_passthrough.push(vm::PciDef {
            addr: "0000:01:00.0".into(),
            romfile: String::new(),
            x_vga: false,
        });
        def.usb_passthrough.push("1234:5678".into());
        def.tpm = "tpm2-tis".into();
        def.secure_boot = true;
        let errors = migration_compat_errors(&def, true);
        assert!(errors.iter().any(|e| e.contains("PCIパススルー")));
        assert!(errors.iter().any(|e| e.contains("USBパススルー")));
        assert!(errors.iter().any(|e| e.contains("TPM")));
        assert!(errors.iter().any(|e| e.contains("Secure Boot")));
        // Attached disk + ISO in drive.
        let mut def = base.clone();
        def.disks[0].source = "library.qcow2".into();
        def.cdroms.push("install.iso".into());
        let errors = migration_compat_errors(&def, true);
        assert!(errors.iter().any(|e| e.contains("メディアライブラリ")));
        assert!(errors.iter().any(|e| e.contains("ISO")));
        // Already migrated away.
        let mut def = base.clone();
        def.migrated_to = "予備ホスト".into();
        assert!(migration_compat_errors(&def, true)
            .iter()
            .any(|e| e.contains("移行済み")));
    }

    #[test]
    fn version_line_rule() {
        assert!(version_compatible("0.13.0", "0.13.0"));
        assert!(version_compatible("0.13.0", "0.13.7"));
        assert!(!version_compatible("0.13.0", "0.12.0"));
        assert!(!version_compatible("0.13.0", "0.14.0"));
        assert!(!version_compatible("0.13.0", ""));
        assert!(!version_compatible("0.13.0", "garbage"));
    }

    #[test]
    fn peer_status_parse_and_capacity() {
        let body = r#"{"name":"YadoOS","version":"0.13.0","accel":"kvm","ip":"192.168.1.10","host":{"cpu_count":8,"mem_total_mib":32768,"mem_available_mib":24000,"data_free_bytes":536870912000,"data_total_bytes":1000000000000},"vms":[{"id":101,"name":"web","running":true,"ram_mib":2048,"arch":"x86_64"},{"id":102,"name":"db","running":false,"ram_mib":4096,"arch":"x86_64"}]}"#;
        let status = parse_peer_status("peer1", body, "AA:BB").unwrap();
        assert_eq!(status.version, "0.13.0");
        assert_eq!(status.mem_available_mib, 24000);
        assert_eq!(status.vms.len(), 2);
        assert!(status.vm(101).unwrap().running);
        assert_eq!(status.cert_fingerprint, "AA:BB");

        let def = vm::new_default(103, "new");
        // Same version line as this build is required; feed the
        // running version so the capacity checks are what bite.
        let mut status = status.clone();
        status.version = state::VERSION.to_string();
        assert!(check_peer_capacity(&def, "kvm", "", &status).is_ok());
        // Same id running on the peer.
        let clash = vm::new_default(101, "clash");
        assert!(check_peer_capacity(&clash, "kvm", "", &status)
            .unwrap_err()
            .contains("既に稼働"));
        // RAM and disk headroom.
        let mut small = status.clone();
        small.mem_available_mib = 1024;
        assert!(check_peer_capacity(&def, "kvm", "", &small)
            .unwrap_err()
            .contains("空きメモリ"));
        let mut full = status.clone();
        full.data_free_bytes = 1024;
        assert!(check_peer_capacity(&def, "kvm", "", &full)
            .unwrap_err()
            .contains("空き容量"));
        // Accelerator mismatch.
        assert!(check_peer_capacity(&def, "tcg", "", &status)
            .unwrap_err()
            .contains("アクセラレーション"));
    }

    #[test]
    fn prepare_payload_clears_host_secrets_and_marks() {
        let mut def = vm::new_default(101, "移行テスト");
        def.autostart = true;
        def.watchdog = true;
        def.migrated_to = "old-peer".into();
        def.vnc_external = true;
        def.vnc_password = "secretpw".into();
        def.pool = "pool1".into();
        let payload = build_prepare_payload_with_nvram(&def, Some(b"nvram-bytes")).unwrap();
        // Form-decode the config field the way web.rs would.
        let config_field = payload
            .split('&')
            .find_map(|pair| pair.strip_prefix("config="))
            .unwrap();
        let config_text = pct_decode(config_field).unwrap();
        assert!(config_text.contains("[vm 101]"));
        assert!(config_text.contains("migrated_to=\n"));
        assert!(config_text.contains("autostart=0"));
        assert!(config_text.contains("watchdog=0"));
        assert!(config_text.contains("pool=default"));
        assert!(!config_text.contains("secretpw"));
        assert!(!config_text.contains("peers=") || config_text.contains("peers=\n"));
        // The fragment parses cleanly and yields exactly the VM.
        let report = vm::parse_config_report(&config_text);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.config.vms.len(), 1);
        assert_eq!(report.config.vms[0].name, "移行テスト");
        assert!(payload.contains("nvram_b64="));
        assert!(payload.ends_with("end=1"));
    }

    #[test]
    fn prepare_port_and_percent_and_pin() {
        assert_eq!(
            parse_prepare_port(r#"{"ok":true,"port":49153,"message":"ok"}"#).unwrap(),
            49153
        );
        assert_eq!(parse_prepare_port("port=49154\n").unwrap(), 49154);
        assert!(parse_prepare_port(r#"{"ok":true}"#).is_err());
        assert!(parse_prepare_port("").is_err());

        let reply = json::parse(
            r#"{"status":"active","ram":{"total":1000,"transferred":500},"disk":{"total":3000,"transferred":1500}}"#,
        )
        .unwrap();
        assert_eq!(migration_percent(&reply), 50);
        let empty = json::parse(r#"{"status":"setup"}"#).unwrap();
        assert_eq!(migration_percent(&empty), 0);

        assert!(check_pin(None, "AA:BB").is_ok());
        assert!(check_pin(Some("AA:BB"), "aa:bb").is_ok());
        assert!(check_pin(Some("AA:BB"), "CC:DD").is_err());
        assert_eq!(cert_fingerprint(b"").len(), 95); // 32 bytes colon hex
    }
}
