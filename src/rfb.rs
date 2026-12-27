//! Minimal RFB (VNC) client + the small crypto the console needs.
//!
//! Used by the console GUI (embedded live guest console) and by the
//! web GUI WebSocket proxy (server-side VNC authentication so the
//! PIN never reaches the browser). Encodings: Hextile, CopyRect,
//! Raw, DesktopSize. Pixel format is fixed to 32bpp true-colour
//! (R<<16 | G<<8 | B, little-endian bytes B,G,R,x) which matches
//! both the GUI canvas (0xRRGGBB) and browser ImageData after a
//! byte swap.

use std::io::{Read, Write};
use std::net::TcpStream;
#[cfg(test)]
use std::net::TcpListener;
use std::time::Duration;

// ---------------------------------------------------------------- DES ----
// Single DES encryption, only for the VNC challenge-response auth.
// Tables are the FIPS 46-3 standard permutations.

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn permute(input: u64, table: &[u8], in_bits: u32) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        out = (out << 1) | ((input >> (in_bits - pos as u32)) & 1);
    }
    out
}

pub fn des_encrypt_block(key: [u8; 8], block: [u8; 8]) -> [u8; 8] {
    let k = u64::from_be_bytes(key);
    let cd = permute(k, &PC1, 64);
    let (mut c, mut d) = ((cd >> 28) as u32 & 0x0fff_ffff, cd as u32 & 0x0fff_ffff);
    let mut subkeys = [0u64; 16];
    for (i, &shift) in SHIFTS.iter().enumerate() {
        c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
        subkeys[i] = permute(((c as u64) << 28) | d as u64, &PC2, 56);
    }
    let ip = permute(u64::from_be_bytes(block), &IP, 64);
    let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
    for &sub in &subkeys {
        let expanded = permute(r as u64, &E, 32) ^ sub;
        let mut s_out = 0u32;
        for i in 0..8 {
            let chunk = ((expanded >> (42 - 6 * i)) & 0x3f) as usize;
            let row = ((chunk & 0x20) >> 4) | (chunk & 1);
            let col = (chunk >> 1) & 0x0f;
            s_out = (s_out << 4) | SBOX[i][row * 16 + col] as u32;
        }
        let f = permute(s_out as u64, &P, 32) as u32;
        let next = l ^ f;
        l = r;
        r = next;
    }
    let pre = ((r as u64) << 32) | l as u64;
    permute(pre, &FP, 64).to_be_bytes()
}

/// VNC authentication response: password padded/truncated to 8
/// bytes, each byte bit-reversed, used as the DES key over the
/// 16-byte challenge.
pub fn vnc_auth_response(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key = [0u8; 8];
    for (i, b) in password.bytes().take(8).enumerate() {
        key[i] = b.reverse_bits();
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&des_encrypt_block(key, challenge[..8].try_into().unwrap()));
    out[8..].copy_from_slice(&des_encrypt_block(key, challenge[8..].try_into().unwrap()));
    out
}

// ---------------------------------------------------------------- SHA1 ---
// Only for the WebSocket Sec-WebSocket-Accept handshake.

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn websocket_accept(key: &str) -> String {
    let mut s = key.trim().to_string();
    s.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64(&sha1(s.as_bytes()))
}

// ------------------------------------------------------------ RFB client --

pub const ENC_RAW: i32 = 0;
pub const ENC_COPYRECT: i32 = 1;
pub const ENC_HEXTILE: i32 = 5;
pub const ENC_DESKTOP_SIZE: i32 = -223;

/// The 16-byte pixel format we request everywhere.
pub fn pixel_format() -> [u8; 16] {
    // bpp32 depth24 little-endian true-colour, max 255/255/255,
    // shifts R16 G8 B0 => wire bytes B,G,R,x.
    [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]
}

/// Dimension cap: a hostile/broken VNC server must not make
/// the host allocate a 65535x65535 framebuffer.
pub const MAX_DIMENSION: usize = 8192;
pub const MAX_PIXELS: usize = 33_554_432; // 8K UHD

pub fn valid_dimensions(w: usize, h: usize) -> bool {
    w > 0
        && h > 0
        && w <= MAX_DIMENSION
        && h <= MAX_DIMENSION
        && w.checked_mul(h).map(|p| p <= MAX_PIXELS).unwrap_or(false)
}

pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub name: String,
    /// Raw ServerInit bytes (for the web proxy to forward).
    pub raw: Vec<u8>,
}

/// Perform the client side of the RFB handshake (protocol version,
/// security type selection with VNC auth, ClientInit, ServerInit)
/// on an already-connected stream. `shared` = allow other clients.
pub fn rfb_handshake(
    stream: &mut TcpStream,
    password: &str,
    shared: bool,
) -> Result<ServerInit, String> {
    let mut ver = [0u8; 12];
    stream
        .read_exact(&mut ver)
        .map_err(|e| format!("VNC接続に失敗しました: {e}"))?;
    if !ver.starts_with(b"RFB ") {
        return Err("VNCサーバーの応答が不正です".into());
    }
    stream
        .write_all(b"RFB 003.008\n")
        .map_err(|e| format!("VNC送信に失敗しました: {e}"))?;
    let mut n = [0u8; 1];
    stream.read_exact(&mut n).map_err(|e| e.to_string())?;
    if n[0] == 0 {
        // Connection failed: u32 length + reason.
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len) as usize;
        let mut reason = vec![0u8; len.min(4096)];
        let _ = stream.read_exact(&mut reason);
        return Err(format!(
            "VNC接続が拒否されました: {}",
            String::from_utf8_lossy(&reason)
        ));
    }
    let mut types = vec![0u8; n[0] as usize];
    stream.read_exact(&mut types).map_err(|e| e.to_string())?;
    if types.contains(&2) {
        stream.write_all(&[2]).map_err(|e| e.to_string())?;
        let mut challenge = [0u8; 16];
        stream
            .read_exact(&mut challenge)
            .map_err(|e| e.to_string())?;
        stream
            .write_all(&vnc_auth_response(password, &challenge))
            .map_err(|e| e.to_string())?;
    } else if types.contains(&1) {
        stream.write_all(&[1]).map_err(|e| e.to_string())?;
    } else {
        return Err(format!("対応していないVNCセキュリティ方式です: {types:?}"));
    }
    let mut result = [0u8; 4];
    stream.read_exact(&mut result).map_err(|e| e.to_string())?;
    if u32::from_be_bytes(result) != 0 {
        // RFB 3.8: failure reason follows.
        let mut len = [0u8; 4];
        if stream.read_exact(&mut len).is_ok() {
            let len = u32::from_be_bytes(len) as usize;
            let mut reason = vec![0u8; len.min(4096)];
            let _ = stream.read_exact(&mut reason);
            return Err(format!(
                "VNC認証に失敗しました: {}",
                String::from_utf8_lossy(&reason)
            ));
        }
        return Err("VNC認証に失敗しました".into());
    }
    stream
        .write_all(&[if shared { 1 } else { 0 }])
        .map_err(|e| e.to_string())?;
    let mut head = [0u8; 24];
    stream.read_exact(&mut head).map_err(|e| e.to_string())?;
    let width = u16::from_be_bytes(head[0..2].try_into().unwrap());
    let height = u16::from_be_bytes(head[2..4].try_into().unwrap());
    if !valid_dimensions(width as usize, height as usize) {
        return Err(format!(
            "VNC画面サイズが異常です: {width}x{height}（上限 {MAX_DIMENSION}x{MAX_DIMENSION}）"
        ));
    }
    let name_len = u32::from_be_bytes(head[20..24].try_into().unwrap()) as usize;
    if name_len > 65536 {
        return Err("VNCサーバー名が長すぎます".into());
    }
    let mut name = vec![0u8; name_len];
    stream.read_exact(&mut name).map_err(|e| e.to_string())?;
    let mut raw = head.to_vec();
    raw.extend_from_slice(&name);
    Ok(ServerInit {
        width,
        height,
        name: String::from_utf8_lossy(&name).into_owned(),
        raw,
    })
}

pub fn send_set_pixel_format(stream: &mut TcpStream) -> Result<(), String> {
    let mut msg = vec![0u8, 0, 0, 0];
    msg.extend_from_slice(&pixel_format());
    stream.write_all(&msg).map_err(|e| e.to_string())
}

pub fn send_set_encodings(stream: &mut TcpStream) -> Result<(), String> {
    let encs = [ENC_HEXTILE, ENC_COPYRECT, ENC_RAW, ENC_DESKTOP_SIZE];
    let mut msg = vec![2u8, 0];
    msg.extend_from_slice(&(encs.len() as u16).to_be_bytes());
    for e in encs {
        msg.extend_from_slice(&e.to_be_bytes());
    }
    stream.write_all(&msg).map_err(|e| e.to_string())
}

pub fn send_update_request(
    stream: &mut TcpStream,
    incremental: bool,
    w: u16,
    h: u16,
) -> Result<(), String> {
    let mut msg = vec![3u8, if incremental { 1 } else { 0 }];
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&w.to_be_bytes());
    msg.extend_from_slice(&h.to_be_bytes());
    stream.write_all(&msg).map_err(|e| e.to_string())
}

pub fn send_key(stream: &mut TcpStream, down: bool, keysym: u32) -> Result<(), String> {
    let mut msg = vec![4u8, if down { 1 } else { 0 }, 0, 0];
    msg.extend_from_slice(&keysym.to_be_bytes());
    stream.write_all(&msg).map_err(|e| e.to_string())
}

/// button_mask bits: 1 left, 2 middle, 4 right, 8 wheel-up,
/// 16 wheel-down.
pub fn send_pointer(stream: &mut TcpStream, button_mask: u8, x: u16, y: u16) -> Result<(), String> {
    let mut msg = vec![5u8, button_mask];
    msg.extend_from_slice(&x.to_be_bytes());
    msg.extend_from_slice(&y.to_be_bytes());
    stream.write_all(&msg).map_err(|e| e.to_string())
}

pub fn send_cut_text(stream: &mut TcpStream, text: &str) -> Result<(), String> {
    // RFB cut text is Latin-1; non-Latin-1 chars become '?'.
    let bytes: Vec<u8> = text
        .chars()
        .map(|c| if (c as u32) < 256 { c as u8 } else { b'?' })
        .collect();
    let mut msg = vec![6u8, 0, 0, 0];
    msg.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    msg.extend_from_slice(&bytes);
    stream.write_all(&msg).map_err(|e| e.to_string())
}

/// A decoded framebuffer maintained by the GUI console worker.
pub struct Framebuffer {
    pub w: usize,
    pub h: usize,
    pub px: Vec<u32>, // 0xRRGGBB
    pub frames: u64,
}

impl Framebuffer {
    pub fn new(w: usize, h: usize) -> Framebuffer {
        // Defensive clamp: callers validate, but allocation
        // size is never attacker-controlled here.
        let (w, h) = if valid_dimensions(w, h) {
            (w, h)
        } else {
            (1, 1)
        };
        Framebuffer {
            w,
            h,
            px: vec![0; w * h],
            frames: 0,
        }
    }

    fn set_px(&mut self, x: usize, y: usize, color: u32) {
        if x < self.w && y < self.h {
            self.px[y * self.w + x] = color;
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        // Clip once, then row-slice fills (hextile is mostly
        // solid tiles; per-pixel stores were the decode cost).
        let x1 = (x + w).min(self.w);
        if x >= x1 {
            return;
        }
        for yy in y..(y + h).min(self.h) {
            let row = yy * self.w;
            self.px[row + x..row + x1].fill(color);
        }
    }

    /// Write one row of B,G,R,x wire pixels starting at (x, y),
    /// clipped to the framebuffer. `data` is exactly the row's
    /// wire bytes (4 per pixel).
    fn write_wire_row(&mut self, x: usize, y: usize, data: &[u8]) {
        if y >= self.h || x >= self.w {
            return;
        }
        let n = (data.len() / 4).min(self.w - x);
        let row = y * self.w + x;
        for (i, px) in data[..n * 4].chunks_exact(4).enumerate() {
            self.px[row + i] =
                ((px[2] as u32) << 16) | ((px[1] as u32) << 8) | px[0] as u32;
        }
    }
}

fn read_pixel(data: &[u8], pos: &mut usize) -> Option<u32> {
    if *pos + 4 > data.len() {
        return None;
    }
    let (b, g, r) = (data[*pos], data[*pos + 1], data[*pos + 2]);
    *pos += 4;
    Some(((r as u32) << 16) | ((g as u32) << 8) | b as u32)
}

/// Decode one rectangle payload into the framebuffer. `data` is the
/// exact payload bytes for the encoding. Returns Err on truncation
/// or unknown encoding. Pure function: unit-tested with fixtures.
pub fn decode_rect(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    encoding: i32,
    data: &[u8],
) -> Result<(), String> {
    if encoding == ENC_DESKTOP_SIZE {
        if !valid_dimensions(w, h) {
            return Err(format!("DesktopSizeが異常です: {w}x{h}"));
        }
    } else if w > MAX_DIMENSION
        || h > MAX_DIMENSION
        || w.checked_mul(h).map(|p| p > MAX_PIXELS).unwrap_or(true)
    {
        return Err(format!("矩形サイズが異常です: {w}x{h}"));
    }
    match encoding {
        ENC_RAW => {
            if data.len() < w * h * 4 {
                return Err("Raw矩形が短すぎます".into());
            }
            for yy in 0..h {
                fb.write_wire_row(x, y + yy, &data[yy * w * 4..(yy + 1) * w * 4]);
            }
            Ok(())
        }
        ENC_COPYRECT => {
            if data.len() < 4 {
                return Err("CopyRect矩形が短すぎます".into());
            }
            let sx = u16::from_be_bytes(data[0..2].try_into().unwrap()) as usize;
            let sy = u16::from_be_bytes(data[2..4].try_into().unwrap()) as usize;
            copy_rect(fb, sx, sy, x, y, w, h);
            Ok(())
        }
        ENC_HEXTILE => decode_hextile(fb, x, y, w, h, data),
        ENC_DESKTOP_SIZE => {
            // w/h are the new desktop size; keep overlapping pixels.
            let mut next = Framebuffer::new(w, h);
            for yy in 0..h.min(fb.h) {
                for xx in 0..w.min(fb.w) {
                    next.px[yy * w + xx] = fb.px[yy * fb.w + xx];
                }
            }
            next.frames = fb.frames;
            *fb = next;
            Ok(())
        }
        other => Err(format!("未対応のVNCエンコーディングです: {other}")),
    }
}

/// CopyRect with correct overlap semantics. Row copies via
/// copy_within when source/dest rows are the same band; a
/// snapshot only when the rectangles actually overlap (scroll
/// regions usually do, but only by a few rows).
fn copy_rect(fb: &mut Framebuffer, sx: usize, sy: usize, x: usize, y: usize, w: usize, h: usize) {
    let overlap = sx < x + w && x < sx + w && sy < y + h && y < sy + h;
    if overlap {
        // Snapshot only the clipped source.
        let sw = w.min(fb.w.saturating_sub(sx));
        let sh = h.min(fb.h.saturating_sub(sy));
        let mut tmp = vec![0u32; sw * sh];
        for yy in 0..sh {
            tmp[yy * sw..(yy + 1) * sw]
                .copy_from_slice(&fb.px[(sy + yy) * fb.w + sx..(sy + yy) * fb.w + sx + sw]);
        }
        for yy in 0..sh {
            if y + yy >= fb.h || x >= fb.w {
                break;
            }
            let n = sw.min(fb.w - x);
            let dst = (y + yy) * fb.w + x;
            fb.px[dst..dst + n].copy_from_slice(&tmp[yy * sw..yy * sw + n]);
        }
        return;
    }
    for yy in 0..h {
        if sy + yy >= fb.h || y + yy >= fb.h || sx >= fb.w || x >= fb.w {
            continue;
        }
        let n = w.min(fb.w - sx).min(fb.w - x);
        let src = (sy + yy) * fb.w + sx;
        let dst = (y + yy) * fb.w + x;
        fb.px.copy_within(src..src + n, dst);
    }
}

fn decode_hextile(
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    data: &[u8],
) -> Result<(), String> {
    let mut pos = 0usize;
    let mut bg = 0u32;
    let mut fg = 0x00ff_ffffu32;
    let mut ty = 0;
    while ty < h {
        let th = (h - ty).min(16);
        let mut tx = 0;
        while tx < w {
            let tw = (w - tx).min(16);
            if pos >= data.len() {
                return Err("Hextile矩形が短すぎます".into());
            }
            let sub = data[pos];
            pos += 1;
            if sub & 1 != 0 {
                // Raw tile.
                if pos + tw * th * 4 > data.len() {
                    return Err("Hextile rawが短すぎます".into());
                }
                for yy in 0..th {
                    let start = pos + yy * tw * 4;
                    fb.write_wire_row(x + tx, y + ty + yy, &data[start..start + tw * 4]);
                }
                pos += tw * th * 4;
            } else {
                if sub & 2 != 0 {
                    bg = read_pixel(data, &mut pos).ok_or("Hextile背景が短すぎます")?;
                }
                if sub & 4 != 0 {
                    fg = read_pixel(data, &mut pos).ok_or("Hextile前景が短すぎます")?;
                }
                fb.fill_rect(x + tx, y + ty, tw, th, bg);
                if sub & 8 != 0 {
                    if pos >= data.len() {
                        return Err("Hextileサブ矩形数がありません".into());
                    }
                    let count = data[pos] as usize;
                    pos += 1;
                    let coloured = sub & 16 != 0;
                    for _ in 0..count {
                        let color = if coloured {
                            read_pixel(data, &mut pos).ok_or("Hextile色が短すぎます")?
                        } else {
                            fg
                        };
                        if pos + 2 > data.len() {
                            return Err("Hextileサブ矩形が短すぎます".into());
                        }
                        let xy = data[pos];
                        let wh = data[pos + 1];
                        pos += 2;
                        let sx = (xy >> 4) as usize;
                        let sy = (xy & 0x0f) as usize;
                        let sw = ((wh >> 4) as usize) + 1;
                        let sh = ((wh & 0x0f) as usize) + 1;
                        fb.fill_rect(x + tx + sx, y + ty + sy, sw, sh, color);
                    }
                }
            }
            tx += 16;
        }
        ty += 16;
    }
    Ok(())
}

/// Read one server message. On FramebufferUpdate, decode all rects
/// and return the dirty bounding box (x, y, w, h). Other messages
/// (SetColourMapEntries, Bell, ServerCutText) are consumed and
/// return Ok(None).
pub fn read_server_message<R: Read>(
    stream: &mut R,
    fb: &mut Framebuffer,
) -> Result<Option<(usize, usize, usize, usize)>, String> {
    let mut ty = [0u8; 1];
    stream
        .read_exact(&mut ty)
        .map_err(|e| format!("VNC受信に失敗しました: {e}"))?;
    match ty[0] {
        0 => {
            let mut head = [0u8; 3];
            stream.read_exact(&mut head).map_err(|e| e.to_string())?;
            let rects = u16::from_be_bytes(head[1..3].try_into().unwrap()) as usize;
            let mut dirty: Option<(usize, usize, usize, usize)> = None;
            for _ in 0..rects {
                let mut rh = [0u8; 12];
                stream.read_exact(&mut rh).map_err(|e| e.to_string())?;
                let x = u16::from_be_bytes(rh[0..2].try_into().unwrap()) as usize;
                let y = u16::from_be_bytes(rh[2..4].try_into().unwrap()) as usize;
                let w = u16::from_be_bytes(rh[4..6].try_into().unwrap()) as usize;
                let h = u16::from_be_bytes(rh[6..8].try_into().unwrap()) as usize;
                let enc = i32::from_be_bytes(rh[8..12].try_into().unwrap());
                // Validate dimensions BEFORE reading/allocating the
                // payload (audit v0.5.3 C-H3: a Raw rect header
                // claiming 65535x65535 allocated ~17GiB first).
                if enc != ENC_DESKTOP_SIZE && !valid_dimensions(w, h) {
                    return Err(format!(
                        "VNC矩形サイズが異常です: {w}x{h}（上限 {MAX_DIMENSION}x{MAX_DIMENSION}）"
                    ));
                }
                decode_rect_stream(stream, fb, x, y, w, h, enc)?;
                // Clamp the dirty box to the framebuffer: a rect
                // partly/fully outside must not panic the console
                // reader (audit v0.5.3 C-M7).
                let (dx, dy, dw, dh) = if enc == ENC_DESKTOP_SIZE {
                    (0, 0, fb.w, fb.h)
                } else {
                    let cx = x.min(fb.w);
                    let cy = y.min(fb.h);
                    (
                        cx,
                        cy,
                        w.min(fb.w.saturating_sub(cx)),
                        h.min(fb.h.saturating_sub(cy)),
                    )
                };
                dirty = Some(match dirty {
                    None => (dx, dy, dw, dh),
                    Some((ox, oy, ow, oh)) => {
                        let nx = ox.min(dx);
                        let ny = oy.min(dy);
                        let ex = (ox + ow).max(dx + dw);
                        let ey = (oy + oh).max(dy + dh);
                        (nx, ny, ex - nx, ey - ny)
                    }
                });
            }
            fb.frames += 1;
            Ok(dirty)
        }
        1 => {
            // SetColourMapEntries: pad, first-colour, count, entries.
            let mut head = [0u8; 5];
            stream.read_exact(&mut head).map_err(|e| e.to_string())?;
            let count = u16::from_be_bytes(head[3..5].try_into().unwrap()) as usize;
            let mut skip = vec![0u8; count * 6];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
            Ok(None)
        }
        2 => Ok(None), // Bell
        3 => {
            // ServerCutText: 3 pad + u32 length + text.
            let mut head = [0u8; 7];
            stream.read_exact(&mut head).map_err(|e| e.to_string())?;
            let len = u32::from_be_bytes(head[3..7].try_into().unwrap()) as usize;
            if len > 1_000_000 {
                return Err("VNCクリップボードが大きすぎます".into());
            }
            let mut skip = vec![0u8; len];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
            Ok(None)
        }
        other => Err(format!("不明なVNCサーバーメッセージです: {other}")),
    }
}

/// Read exactly `n` bytes from `reader` into a fresh buffer.
fn read_vec<R: Read>(reader: &mut R, n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Decode one rectangle directly from the wire (v0.13.1).
///
/// The old path buffered the whole payload first (a Vec per rect)
/// and, for hextile, did many tiny read_exact calls per tile
/// (8100 tiles at 1080p). Callers now pass a large BufReader and
/// tiles/rows are decoded as they arrive: one pass, no payload
/// copy. Dimensions were validated by the caller before any
/// payload is read.
pub(crate) fn decode_rect_stream_for_bench(
    reader: &mut &[u8],
    fb: &mut Framebuffer,
    w: usize,
    h: usize,
) -> Result<(), String> {
    decode_rect_stream(reader, fb, 0, 0, w, h, ENC_HEXTILE)
}

fn decode_rect_stream<R: Read>(
    reader: &mut R,
    fb: &mut Framebuffer,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    encoding: i32,
) -> Result<(), String> {
    match encoding {
        ENC_RAW => {
            // One row at a time: bounded buffer, no whole-rect Vec.
            let mut row = vec![0u8; w * 4];
            for yy in 0..h {
                reader.read_exact(&mut row).map_err(|e| e.to_string())?;
                fb.write_wire_row(x, y + yy, &row);
            }
            Ok(())
        }
        ENC_COPYRECT => {
            let head = read_vec(reader, 4)?;
            let sx = u16::from_be_bytes(head[0..2].try_into().unwrap()) as usize;
            let sy = u16::from_be_bytes(head[2..4].try_into().unwrap()) as usize;
            copy_rect(fb, sx, sy, x, y, w, h);
            Ok(())
        }
        ENC_HEXTILE => {
            let mut bg = 0u32;
            let mut fg = 0u32;
            let mut ty = 0;
            while ty < h {
                let th = (h - ty).min(16);
                let mut tx = 0;
                while tx < w {
                    let tw = (w - tx).min(16);
                    let mut sub_b = [0u8; 1];
                    reader.read_exact(&mut sub_b).map_err(|e| e.to_string())?;
                    let sub = sub_b[0];
                    if sub & 1 != 0 {
                        // Raw tile: rows straight into the fb.
                        let mut row = vec![0u8; tw * 4];
                        for yy in 0..th {
                            reader.read_exact(&mut row).map_err(|e| e.to_string())?;
                            fb.write_wire_row(x + tx, y + ty + yy, &row);
                        }
                    } else {
                        if sub & 2 != 0 {
                            bg = read_wire_pixel(reader)?;
                        }
                        if sub & 4 != 0 {
                            fg = read_wire_pixel(reader)?;
                        }
                        fb.fill_rect(x + tx, y + ty, tw, th, bg);
                        if sub & 8 != 0 {
                            let mut n_b = [0u8; 1];
                            reader.read_exact(&mut n_b).map_err(|e| e.to_string())?;
                            let n = n_b[0] as usize;
                            if sub & 16 != 0 {
                                for _ in 0..n {
                                    let color = read_wire_pixel(reader)?;
                                    let mut xywh = [0u8; 2];
                                    reader
                                        .read_exact(&mut xywh)
                                        .map_err(|e| e.to_string())?;
                                    let (sx, sy, sw, sh) = unpack_xywh(xywh[0], xywh[1]);
                                    fb.fill_rect(x + tx + sx, y + ty + sy, sw, sh, color);
                                }
                            } else {
                                for _ in 0..n {
                                    let mut xywh = [0u8; 2];
                                    reader
                                        .read_exact(&mut xywh)
                                        .map_err(|e| e.to_string())?;
                                    let (sx, sy, sw, sh) = unpack_xywh(xywh[0], xywh[1]);
                                    fb.fill_rect(x + tx + sx, y + ty + sy, sw, sh, fg);
                                }
                            }
                        }
                    }
                    tx += 16;
                }
                ty += 16;
            }
            Ok(())
        }
        ENC_DESKTOP_SIZE => {
            if !valid_dimensions(w, h) {
                return Err(format!("VNC画面サイズが異常です: {w}x{h}"));
            }
            *fb = Framebuffer::new(w, h);
            Ok(())
        }
        other => Err(format!("未対応のVNCエンコーディングです: {other}")),
    }
}

fn read_wire_pixel<R: Read>(reader: &mut R) -> Result<u32, String> {
    let mut b = [0u8; 4];
    reader.read_exact(&mut b).map_err(|e| e.to_string())?;
    Ok(((b[2] as u32) << 16) | ((b[1] as u32) << 8) | b[0] as u32)
}

fn unpack_xywh(xy: u8, wh: u8) -> (usize, usize, usize, usize) {
    (
        (xy >> 4) as usize,
        (xy & 0x0f) as usize,
        (wh >> 4) as usize + 1,
        (wh & 0x0f) as usize + 1,
    )
}

/// Connect to a guest VNC server on localhost and complete the
/// handshake + format/encoding setup. Returns stream + init info.
pub fn connect_guest(port: u16, password: &str) -> Result<(TcpStream, ServerInit), String> {
    connect_guest_addr("127.0.0.1", port, password)
}

/// Like connect_guest but to a specific bind address (external
/// VNC in host-IP mode listens on the LAN IP, not loopback).
pub fn connect_guest_addr(
    addr: &str,
    port: u16,
    password: &str,
) -> Result<(TcpStream, ServerInit), String> {
    let mut stream = TcpStream::connect((addr, port))
        .map_err(|e| format!("VNC {addr}:{port}へ接続できません: {e}"))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let init = rfb_handshake(&mut stream, password, true)?;
    send_set_pixel_format(&mut stream)?;
    send_set_encodings(&mut stream)?;
    Ok((stream, init))
}

// ------------------------------------------------------------- keysyms ----

/// X11 keysym for a Linux evdev key code (console GUI input).
/// Printable keys use the US-layout character (shift applied by
/// the caller via `shift`); the guest sees keysyms, so its own
/// layout decides the final character for special keys.
pub fn keysym_for_evdev(code: u16, shift: bool, caps: bool) -> Option<u32> {
    let special: Option<u32> = match code {
        1 => Some(0xff1b),                            // Escape
        14 => Some(0xff08),                           // BackSpace
        15 => Some(0xff09),                           // Tab
        28 | 96 => Some(0xff0d),                      // Return / KP Enter
        29 => Some(0xffe3),                           // Control_L
        42 => Some(0xffe1),                           // Shift_L
        54 => Some(0xffe2),                           // Shift_R
        56 => Some(0xffe9),                           // Alt_L
        58 => Some(0xffe5),                           // Caps_Lock
        59..=68 => Some(0xffbe + (code - 59) as u32), // F1..F10
        87 => Some(0xffc8),                           // F11
        88 => Some(0xffc9),                           // F12
        97 => Some(0xffe4),                           // Control_R
        100 => Some(0xffea),                          // Alt_R
        102 => Some(0xff50),                          // Home
        103 => Some(0xff52),                          // Up
        104 => Some(0xff55),                          // Page_Up
        105 => Some(0xff51),                          // Left
        106 => Some(0xff53),                          // Right
        107 => Some(0xff57),                          // End
        108 => Some(0xff54),                          // Down
        109 => Some(0xff56),                          // Page_Down
        110 => Some(0xff63),                          // Insert
        111 => Some(0xffff),                          // Delete
        119 => Some(0xff13),                          // Pause
        125 => Some(0xffeb),                          // Super_L
        126 => Some(0xffec),                          // Super_R
        127 => Some(0xff67),                          // Menu
        _ => None,
    };
    if special.is_some() {
        return special;
    }
    // Printable: reuse the GUI's US keymap shape.
    let (normal, shifted) = match code {
        2 => ('1', '!'),
        3 => ('2', '@'),
        4 => ('3', '#'),
        5 => ('4', '$'),
        6 => ('5', '%'),
        7 => ('6', '^'),
        8 => ('7', '&'),
        9 => ('8', '*'),
        10 => ('9', '('),
        11 => ('0', ')'),
        12 => ('-', '_'),
        13 => ('=', '+'),
        16 => ('q', 'Q'),
        17 => ('w', 'W'),
        18 => ('e', 'E'),
        19 => ('r', 'R'),
        20 => ('t', 'T'),
        21 => ('y', 'Y'),
        22 => ('u', 'U'),
        23 => ('i', 'I'),
        24 => ('o', 'O'),
        25 => ('p', 'P'),
        26 => ('[', '{'),
        27 => (']', '}'),
        30 => ('a', 'A'),
        31 => ('s', 'S'),
        32 => ('d', 'D'),
        33 => ('f', 'F'),
        34 => ('g', 'G'),
        35 => ('h', 'H'),
        36 => ('j', 'J'),
        37 => ('k', 'K'),
        38 => ('l', 'L'),
        39 => (';', ':'),
        40 => ('\'', '"'),
        41 => ('`', '~'),
        43 => ('\\', '|'),
        44 => ('z', 'Z'),
        45 => ('x', 'X'),
        46 => ('c', 'C'),
        47 => ('v', 'V'),
        48 => ('b', 'B'),
        49 => ('n', 'N'),
        50 => ('m', 'M'),
        51 => (',', '<'),
        52 => ('.', '>'),
        53 => ('/', '?'),
        57 => (' ', ' '),
        _ => return None,
    };
    let ch = if normal.is_ascii_alphabetic() {
        if shift ^ caps {
            shifted
        } else {
            normal
        }
    } else if shift {
        shifted
    } else {
        normal
    };
    Some(ch as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dimension_cap() {
        assert!(valid_dimensions(1920, 1080));
        assert!(valid_dimensions(7680, 4320));
        assert!(!valid_dimensions(0, 100));
        assert!(!valid_dimensions(65535, 65535));
        assert!(!valid_dimensions(8193, 10));
        let mut fb = Framebuffer::new(4, 4);
        assert!(decode_rect(&mut fb, 0, 0, 65535, 65535, ENC_DESKTOP_SIZE, &[]).is_err());
        assert!(decode_rect(&mut fb, 0, 0, 9000, 9000, ENC_RAW, &[]).is_err());
    }

    #[test]
    fn huge_raw_rect_rejected_before_payload() {
        // Audit C-H3: absurd rect dimensions are refused from the
        // header alone, without allocating w*h*4 or reading any
        // payload byte (the stream ends right after the header;
        // a payload read would error differently / block).
        for (w, h, enc) in [(65535u16, 65535u16, ENC_RAW), (8192, 8192, ENC_HEXTILE)] {
            let mut msg = vec![0u8, 0, 0, 1]; // FramebufferUpdate, 1 rect
            msg.extend_from_slice(&0u16.to_be_bytes()); // x
            msg.extend_from_slice(&0u16.to_be_bytes()); // y
            msg.extend_from_slice(&w.to_be_bytes());
            msg.extend_from_slice(&h.to_be_bytes());
            msg.extend_from_slice(&enc.to_be_bytes());
            let mut fb = Framebuffer::new(4, 4);
            let err = read_server_message(&mut &msg[..], &mut fb).unwrap_err();
            assert!(err.contains("異常"), "{err}");
        }
    }

    #[test]
    fn stream_decode_matches_buffered() {
        // v0.13.1: the streaming decoder must produce exactly
        // the buffered decoder's framebuffer for raw, copyrect
        // (overlapping scroll) and hextile payloads.
        let mut wire = Vec::new();
        // Raw 4x2 at (0,0): red, green, blue, white / black x4.
        for c in [0xFF0000u32, 0x00FF00, 0x0000FF, 0xFFFFFF, 0, 0, 0, 0] {
            wire.extend_from_slice(&[(c & 0xff) as u8, (c >> 8) as u8, (c >> 16) as u8, 0]);
        }
        let mut a = Framebuffer::new(8, 8);
        let mut b = Framebuffer::new(8, 8);
        decode_rect(&mut a, 0, 0, 4, 2, ENC_RAW, &wire).unwrap();
        decode_rect_stream(&mut &wire[..], &mut b, 0, 0, 4, 2, ENC_RAW).unwrap();
        assert_eq!(a.px, b.px);
        // CopyRect overlapping: copy (0,0,4,2) to (1,1).
        let mut cr = Vec::new();
        cr.extend_from_slice(&0u16.to_be_bytes());
        cr.extend_from_slice(&0u16.to_be_bytes());
        decode_rect(&mut a, 1, 1, 4, 2, ENC_COPYRECT, &cr).unwrap();
        decode_rect_stream(&mut &cr[..], &mut b, 1, 1, 4, 2, ENC_COPYRECT).unwrap();
        assert_eq!(a.px, b.px);
        // Hextile 16x16: bg specified + fg subrects coloured.
        let hex: Vec<u8> = vec![
            0x1e, // bg|fg|any-subrects|subrects-coloured
            0x10, 0x20, 0x30, 0, // bg wire B,G,R,x
            0x40, 0x50, 0x60, 0, // fg
            2,    // 2 subrects
            0x01, 0x02, 0x03, 0, 0x00, 0x33, // colour, xy, wh
            0x04, 0x05, 0x06, 0, 0x44, 0x22,
        ];
        decode_rect(&mut a, 0, 0, 16, 16, ENC_HEXTILE, &hex).unwrap();
        decode_rect_stream(&mut &hex[..], &mut b, 0, 0, 16, 16, ENC_HEXTILE).unwrap();
        assert_eq!(a.px, b.px);
        // Hextile raw tile.
        let mut raw_tile = vec![0x01u8];
        for i in 0..16 * 16u32 {
            raw_tile.extend_from_slice(&[i as u8, (i >> 8) as u8, 0x80, 0]);
        }
        decode_rect(&mut a, 0, 0, 16, 16, ENC_HEXTILE, &raw_tile).unwrap();
        decode_rect_stream(&mut &raw_tile[..], &mut b, 0, 0, 16, 16, ENC_HEXTILE).unwrap();
        assert_eq!(a.px, b.px);
    }

    #[test]
    fn des_known_vector() {
        // FIPS 46-3 worked example.
        let key = [0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let pt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        assert_eq!(
            des_encrypt_block(key, pt),
            [0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05]
        );
    }

    #[test]
    fn vnc_auth_bit_reversal() {
        // Password "password": key bytes are bit-reversed ASCII.
        // Cross-check against DES with the manually reversed key.
        let challenge = [0x11u8; 16];
        let mut key = [0u8; 8];
        for (i, b) in b"password".iter().enumerate() {
            key[i] = b.reverse_bits();
        }
        let expect = des_encrypt_block(key, [0x11; 8]);
        let got = vnc_auth_response("password", &challenge);
        assert_eq!(&got[..8], &expect);
        assert_eq!(&got[8..], &expect);
        // Short passwords are zero-padded; long ones truncated.
        assert_eq!(
            vnc_auth_response("abc", &challenge),
            vnc_auth_response("abc\0\0\0\0\0", &challenge)
        );
    }

    #[test]
    fn sha1_and_ws_accept() {
        // RFC 6455 example.
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(base64(&sha1(b"abc")), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
    }

    fn px_bytes(r: u8, g: u8, b: u8) -> [u8; 4] {
        [b, g, r, 0]
    }

    #[test]
    fn decode_raw_and_copyrect() {
        let mut fb = Framebuffer::new(4, 2);
        let mut data = Vec::new();
        for i in 0..8u8 {
            data.extend_from_slice(&px_bytes(i * 10, 0, 0));
        }
        decode_rect(&mut fb, 0, 0, 4, 2, ENC_RAW, &data).unwrap();
        assert_eq!(fb.px[0], 0x000000);
        assert_eq!(fb.px[1], 0x0a0000);
        assert_eq!(fb.px[7], 0x460000);
        // CopyRect: copy 2x1 from (1,0) to (0,1).
        decode_rect(&mut fb, 0, 1, 2, 1, ENC_COPYRECT, &[0, 1, 0, 0]).unwrap();
        assert_eq!(fb.px[4], 0x0a0000);
        assert_eq!(fb.px[5], 0x140000);
        assert!(decode_rect(&mut fb, 0, 0, 4, 2, ENC_RAW, &[0; 8]).is_err());
        assert!(decode_rect(&mut fb, 0, 0, 1, 1, 999, &[]).is_err());
    }

    #[test]
    fn decode_hextile_tiles() {
        // 20x4 rect: tile0 (16x4) bg blue + fg red subrect 2x2 at
        // (1,1); tile1 (4x4) raw green.
        let mut data = Vec::new();
        data.push(2 | 4 | 8); // bg + fg + subrects, not coloured
        data.extend_from_slice(&px_bytes(0, 0, 255));
        data.extend_from_slice(&px_bytes(255, 0, 0));
        data.push(1); // one subrect
        data.push((1 << 4) | 1); // xy
        data.push((1 << 4) | 1); // wh -> 2x2
        data.push(1); // raw tile
        for _ in 0..16 {
            data.extend_from_slice(&px_bytes(0, 255, 0));
        }
        let mut fb = Framebuffer::new(20, 4);
        decode_rect(&mut fb, 0, 0, 20, 4, ENC_HEXTILE, &data).unwrap();
        assert_eq!(fb.px[0], 0x0000ff);
        assert_eq!(fb.px[20 + 1], 0xff0000);
        assert_eq!(fb.px[20 + 2], 0xff0000);
        assert_eq!(fb.px[16], 0x00ff00);
        // Coloured subrects.
        let mut data = Vec::new();
        data.push(2 | 8 | 16);
        data.extend_from_slice(&px_bytes(10, 10, 10));
        data.push(1);
        data.extend_from_slice(&px_bytes(1, 2, 3));
        data.push(0);
        data.push(0); // 1x1 at 0,0
        let mut fb = Framebuffer::new(16, 16);
        decode_rect(&mut fb, 0, 0, 16, 16, ENC_HEXTILE, &data).unwrap();
        assert_eq!(fb.px[0], 0x010203);
        assert_eq!(fb.px[1], 0x0a0a0a);
    }

    #[test]
    fn desktop_size_keeps_overlap() {
        let mut fb = Framebuffer::new(2, 2);
        fb.px = vec![1, 2, 3, 4];
        decode_rect(&mut fb, 0, 0, 3, 1, ENC_DESKTOP_SIZE, &[]).unwrap();
        assert_eq!((fb.w, fb.h), (3, 1));
        assert_eq!(fb.px, vec![1, 2, 0]);
    }

    #[test]
    fn keysym_mapping() {
        assert_eq!(keysym_for_evdev(30, false, false), Some('a' as u32));
        assert_eq!(keysym_for_evdev(30, true, false), Some('A' as u32));
        assert_eq!(keysym_for_evdev(30, false, true), Some('A' as u32));
        assert_eq!(keysym_for_evdev(3, true, false), Some('@' as u32));
        assert_eq!(keysym_for_evdev(28, false, false), Some(0xff0d));
        assert_eq!(keysym_for_evdev(1, false, false), Some(0xff1b));
        assert_eq!(keysym_for_evdev(59, false, false), Some(0xffbe)); // F1
        assert_eq!(keysym_for_evdev(88, false, false), Some(0xffc9)); // F12
        assert_eq!(keysym_for_evdev(103, false, false), Some(0xff52)); // Up
        assert_eq!(keysym_for_evdev(29, false, false), Some(0xffe3)); // Ctrl_L
        assert_eq!(keysym_for_evdev(999, false, false), None);
    }
}
