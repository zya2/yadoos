//! External VNC account proxy (v0.5.6).
//!
//! RFB has no username and its auth is DES with an 8-char key -
//! that is the protocol limit, stated in the UI/README. To make
//! external VNC account-based anyway, QEMU's VNC now always binds
//! 127.0.0.1 (internal port, PIN password) and this proxy owns
//! the LAN-facing port: it runs the RFB security handshake,
//! identifies the account by which account's VNC password answers
//! the challenge (only accounts allowed on that VM), logs the
//! account name, caps concurrent connections, then relays to
//! QEMU. A wrong password is disconnected after one attempt;
//! per-peer failures are rate-limited like Web login.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_PER_VM: usize = 2;

struct Listener {
    stop: Arc<AtomicBool>,
    addr: String,
    active: Arc<AtomicUsize>,
}

static LISTENERS: Mutex<Option<HashMap<(u32, String), Listener>>> = Mutex::new(None);
static FAILURES: Mutex<Option<HashMap<String, (u32, Instant)>>> = Mutex::new(None);

pub fn spawn_manager() {
    std::thread::spawn(|| loop {
        reconcile();
        std::thread::sleep(Duration::from_secs(2));
    });
}

fn reconcile() {
    // Attack-surface separation (v0.6.0): external VNC binds
    // ONLY management-role NIC addresses, whatever the VM's
    // vnc_bind setting says. VM-network NICs never expose it.
    let mgmt = crate::hostdev::management_ips();
    let mut want: HashMap<(u32, String), ()> = HashMap::new();
    for st in crate::vm::statuses() {
        if st.running && st.def.vnc_enabled && st.def.vnc_external {
            for ip in &mgmt {
                want.insert((st.def.id, ip.clone()), ());
            }
        }
    }
    let mut guard = LISTENERS.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let stale: Vec<(u32, String)> = map
        .keys()
        .filter(|k| !want.contains_key(k))
        .cloned()
        .collect();
    for key in stale {
        if let Some(l) = map.remove(&key) {
            l.stop.store(true, Ordering::Relaxed);
            let _ = TcpStream::connect((l.addr.as_str(), crate::vm::vnc_external_port(key.0)));
            crate::state::log_line(format!(
                "[vnc] VM {} external VNC proxy stopped ({})",
                key.0, l.addr
            ));
        }
    }
    for (id, addr) in want.keys() {
        let key = (*id, addr.clone());
        if map.contains_key(&key) {
            continue;
        }
        let port = crate::vm::vnc_external_port(*id);
        match TcpListener::bind((addr.as_str(), port)) {
            Ok(listener) => {
                let stop = Arc::new(AtomicBool::new(false));
                let active = Arc::new(AtomicUsize::new(0));
                map.insert(
                    key,
                    Listener {
                        stop: stop.clone(),
                        addr: addr.clone(),
                        active: active.clone(),
                    },
                );
                crate::state::log_line(format!(
                    "[vnc] VM {id} external VNC proxy on {addr}:{port} (account auth, 管理用NICのみ)"
                ));
                let id = *id;
                std::thread::spawn(move || accept_loop(id, listener, stop, active));
            }
            Err(e) => {
                crate::state::log_line(format!(
                    "[vnc] VM {id} external VNC proxy bind {addr}:{port} failed: {e}"
                ));
            }
        }
    }
}

fn accept_loop(id: u32, listener: TcpListener, stop: Arc<AtomicBool>, active: Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(client) = stream else { continue };
        if active.load(Ordering::Relaxed) >= MAX_PER_VM {
            crate::state::log_line(format!(
                "[vnc] VM {id} connection refused: concurrent limit {MAX_PER_VM}"
            ));
            drop(client);
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let active = active.clone();
        std::thread::spawn(move || {
            handle_client(id, client);
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

fn peer_rate_limited(peer: &str) -> bool {
    let mut guard = FAILURES.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    map.retain(|_, (_, last)| last.elapsed() < Duration::from_secs(3600));
    match map.get(peer) {
        Some((count, last)) => *count >= 5 && last.elapsed() < Duration::from_secs(60),
        None => false,
    }
}

fn note_failure(peer: &str) {
    let mut guard = FAILURES.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let entry = map.entry(peer.to_string()).or_insert((0, Instant::now()));
    if entry.1.elapsed() >= Duration::from_secs(60) {
        *entry = (0, Instant::now());
    }
    entry.0 += 1;
    entry.1 = Instant::now();
}

/// Which account (if any) may connect to this VM, by password.
/// Pure over the account list for unit testing.
pub fn identify_account(
    accounts: &[crate::accounts::Account],
    allowed: &[String],
    legacy_password: &str,
    challenge: &[u8; 16],
    response: &[u8; 16],
) -> Option<String> {
    for acct in accounts {
        if !acct.enabled || acct.vnc_password.is_empty() {
            continue;
        }
        if !allowed.is_empty() && !allowed.iter().any(|n| n == &acct.name) {
            continue;
        }
        if &crate::rfb::vnc_auth_response(&acct.vnc_password, challenge) == response {
            return Some(acct.name.clone());
        }
    }
    // Legacy per-VM dedicated password: only when no account is
    // assigned to the VM (migration path, labelled in the UI).
    if allowed.is_empty()
        && !legacy_password.is_empty()
        && &crate::rfb::vnc_auth_response(legacy_password, challenge) == response
    {
        return Some("(VM専用パスワード)".into());
    }
    None
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> bool {
    stream.read_exact(buf).is_ok()
}

fn handle_client(id: u32, mut client: TcpStream) {
    let peer = client
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "?".into());
    let _ = client.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = client.set_nodelay(true);
    if peer_rate_limited(&peer) {
        crate::state::log_line(format!(
            "[vnc] VM {id} connection from {peer} refused: too many auth failures"
        ));
        return;
    }
    // RFB handshake (server side): version, security type VNC(2),
    // challenge, response.
    if client.write_all(b"RFB 003.008\n").is_err() {
        return;
    }
    let mut version = [0u8; 12];
    if !read_exact(&mut client, &mut version) || !version.starts_with(b"RFB ") {
        return;
    }
    if client.write_all(&[1u8, 2u8]).is_err() {
        return;
    }
    let mut chosen = [0u8; 1];
    if !read_exact(&mut client, &mut chosen) || chosen[0] != 2 {
        return;
    }
    let mut challenge = [0u8; 16];
    {
        use std::io::Read as _;
        let Ok(mut f) = std::fs::File::open("/dev/urandom") else {
            return;
        };
        if f.read_exact(&mut challenge).is_err() {
            return;
        }
    }
    if client.write_all(&challenge).is_err() {
        return;
    }
    let mut response = [0u8; 16];
    if !read_exact(&mut client, &mut response) {
        return;
    }
    let Some(def) = crate::vm::get_vm(id) else {
        return;
    };
    if !def.vnc_external || !crate::vm::is_running(id) {
        return;
    }
    let accounts = crate::accounts::list();
    let who = identify_account(
        &accounts,
        &def.vnc_accounts,
        &def.vnc_password,
        &challenge,
        &response,
    );
    let Some(who) = who else {
        note_failure(&peer);
        crate::state::log_line(format!(
            "[vnc] VM {id} auth failed from {peer} (disconnected)"
        ));
        // SecurityResult: failed + reason (RFB 3.8).
        let reason = b"authentication failed";
        let mut out = vec![0, 0, 0, 1];
        out.extend_from_slice(&(reason.len() as u32).to_be_bytes());
        out.extend_from_slice(reason);
        let _ = client.write_all(&out);
        return;
    };
    // Connect to QEMU (loopback, PIN password) and handshake as
    // a client, then tell our client auth succeeded and relay.
    let internal = crate::vm::vnc_internal_port(id);
    let mut guest = match TcpStream::connect(("127.0.0.1", internal)) {
        Ok(s) => s,
        Err(e) => {
            crate::state::log_line(format!("[vnc] VM {id} QEMU VNC connect failed: {e}"));
            return;
        }
    };
    let _ = guest.set_nodelay(true);
    let _ = guest.set_read_timeout(Some(Duration::from_secs(15)));
    let init = match crate::rfb::rfb_handshake(&mut guest, &crate::web::pin(), true) {
        Ok(i) => i,
        Err(_) => {
            crate::state::log_line(format!("[vnc] VM {id} QEMU VNC handshake failed"));
            return;
        }
    };
    if client.write_all(&[0, 0, 0, 0]).is_err() {
        return;
    }
    let mut client_init = [0u8; 1];
    if !read_exact(&mut client, &mut client_init) {
        return;
    }
    // Forward QEMU's ServerInit verbatim, then relay.
    if client.write_all(&init.raw).is_err() {
        return;
    }
    crate::state::log_line(format!(
        "[vnc] VM {id} connected: account {who} from {peer}"
    ));
    let _ = client.set_read_timeout(None);
    let _ = guest.set_read_timeout(None);
    // Relay both directions.
    let mut client_r = match client.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut guest_w = match guest.try_clone() {
        Ok(g) => g,
        Err(_) => return,
    };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_r, &mut guest_w);
        let _ = guest_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut guest, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
    crate::state::log_line(format!("[vnc] VM {id} disconnected: account {who}"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{Account, Role};

    fn acct(name: &str, pw: &str, enabled: bool) -> Account {
        Account {
            name: name.into(),
            role: Role::Operator,
            enabled,
            salt_hex: String::new(),
            hash_hex: String::new(),
            vnc_password: pw.into(),
        }
    }

    #[test]
    fn identify_by_account_password() {
        let accounts = vec![acct("alice", "alice123", true), acct("bob", "bob12345", true)];
        let challenge = [7u8; 16];
        let resp = crate::rfb::vnc_auth_response("bob12345", &challenge);
        // Assigned to alice only: bob's password must not work.
        assert_eq!(
            identify_account(&accounts, &["alice".into()], "", &challenge, &resp),
            None
        );
        assert_eq!(
            identify_account(&accounts, &["alice".into(), "bob".into()], "", &challenge, &resp),
            Some("bob".into())
        );
        // Legacy password only when no accounts assigned.
        let legacy = crate::rfb::vnc_auth_response("legacy12", &challenge);
        assert!(identify_account(&accounts, &[], "legacy12", &challenge, &legacy).is_some());
        assert_eq!(
            identify_account(&accounts, &["alice".into()], "legacy12", &challenge, &legacy),
            None
        );
        // Disabled account never identifies.
        let disabled = vec![acct("alice", "alice123", false)];
        let resp = crate::rfb::vnc_auth_response("alice123", &challenge);
        assert_eq!(identify_account(&disabled, &[], "", &challenge, &resp), None);
    }
}
