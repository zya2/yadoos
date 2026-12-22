//! FM TOWNS guest engine (v0.11.0): MAME `fmtowns` driver.
//!
//! QEMU has no FM TOWNS machine, so this arch runs on MAME
//! instead. MAME has no VNC server, so YadoOS bridges it:
//! a generated Lua autoboot script dumps the emulated screen
//! (`screen:pixels()`, 32-bit ARGB) to a tmpfs frame file every
//! third frame and polls an input file for key/mouse/control
//! lines; this module serves that framebuffer as a plain RFB
//! (VNC) server on the VM's usual internal VNC port with the
//! usual PIN password, so the Web console, the console GUI and
//! the external-VNC account proxy work unchanged.
//!
//! MAME runs headless: `-video none -noswitchres` (the Alpine
//! GroovyMAME build hangs in switchres mode probing with the
//! SDL dummy driver), SDL dummy video, SDL ALSA audio for the
//! FM/PCM sound when the VM's audio output is the host.
//!
//! System ROMs are copyrighted and never bundled: the user
//! uploads a MAME ROM set zip (`fmtowns.zip`) or a compatible
//! ROM zip (e.g. FreeTOWNS `ROMS.zip`) to the media library
//! and picks it in the VM settings; at start it is normalised
//! into `vms/<id>/roms/fmtowns/*.rom`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// ROM files the fmtowns driver requires (lowercase names as
/// MAME reports them). FMT_F20.ROM is optional.
pub const REQUIRED_ROMS: &[&str] = &[
    "fmt_sys.rom",
    "fmt_dos.rom",
    "fmt_fnt.rom",
    "fmt_dic.rom",
];
pub const OPTIONAL_ROMS: &[&str] = &["fmt_f20.rom"];

/// Where a running TOWNS VM keeps its bridge files (tmpfs).
pub fn bridge_dir(id: u32) -> PathBuf {
    PathBuf::from(format!("/run/yadoos-towns-{id}"))
}

/// Lua autoboot script for the bridge. `dir` is the bridge dir.
/// Frame file format: one header line "seq w h\n" then w*h*4
/// bytes of little-endian ARGB (byte order B,G,R,A), matching
/// the RFB pixel format this module serves.
pub fn bridge_lua(dir: &Path) -> String {
    let dir = dir.display();
    format!(
        r#"-- YadoOS FM TOWNS bridge (generated, do not edit)
local dir = "{dir}"
local frame = 0
local input_pos = 0
local fields = {{}}
for tag, port in pairs(manager.machine.ioport.ports) do
  for name, field in pairs(port.fields) do
    fields[name] = field
    local first = name:match("^(%S+)")
    if first and fields[first] == nil then fields[first] = field end
  end
end
local mouse_x = nil
local mouse_y = nil
local mouse_btn = {{}}
do
  local px = manager.machine.ioport.ports[":pad2:mouse:MOUSE_X"]
  local py = manager.machine.ioport.ports[":pad2:mouse:MOUSE_Y"]
  local pb = manager.machine.ioport.ports[":pad2:mouse:BUTTONS"]
  if px then for _, f in pairs(px.fields) do mouse_x = f end end
  if py then for _, f in pairs(py.fields) do mouse_y = f end end
  if pb then for name, f in pairs(pb.fields) do mouse_btn[name] = f end end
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
        if name:find("Button 1") then f:set_value((btn & 1) ~= 0 and 1 or 0) end
        if name:find("Button 2") then f:set_value((btn & 4) ~= 0 and 1 or 0) end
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
emu.register_frame_done(on_frame, "yadoos-towns-bridge")
"#
    )
}

/// Append one input/control line for the Lua bridge.
pub fn send_input(id: u32, line: &str) {
    let path = bridge_dir(id).join("input.txt");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{line}");
    }
}

/// Map an RFB keysym to a TOWNS keyboard field name (the first
/// token of the MAME ioport field name), or None to fall back
/// to natural-keyboard text posting.
pub fn keysym_field(keysym: u32) -> Option<&'static str> {
    Some(match keysym {
        0xff1b => "ESC",
        0xff0d | 0xff8d => "RETURN",
        0xff09 => "Tab",
        0xff08 => "Backspace",
        0x0020 => "Space",
        0xff51 => "Left",
        0xff52 => "Up",
        0xff53 => "Right",
        0xff54 => "Down",
        0xff50 => "HOME",
        0xff9f => "削除",
        0xff63 => "挿入",
        0xffe1 | 0xffe2 => "Shift",
        0xffe3 | 0xffe4 => "Ctrl",
        0xffe9 | 0xffea => "ALT",
        0xffe5 => "CAP",
        0xffbe => "PF1",
        0xffbf => "PF2",
        0xffc0 => "PF3",
        0xffc1 => "PF4",
        0xffc2 => "PF5",
        0xffc3 => "PF6",
        0xffc4 => "PF7",
        0xffc5 => "PF8",
        0xffc6 => "PF9",
        0xffc7 => "PF10",
        0xffc8 => "PF11",
        0xffc9 => "PF12",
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

struct Frame {
    seq: u64,
    w: usize,
    h: usize,
    pixels: Vec<u8>, // BGRA, w*h*4
}

fn read_frame(dir: &Path) -> Option<Frame> {
    let data = std::fs::read(dir.join("frame.raw")).ok()?;
    let nl = data.iter().position(|&b| b == b'\n')?;
    let head = std::str::from_utf8(&data[..nl]).ok()?;
    let mut it = head.split_whitespace();
    let seq: u64 = it.next()?.parse().ok()?;
    let w: usize = it.next()?.parse().ok()?;
    let h: usize = it.next()?.parse().ok()?;
    if !crate::rfb::valid_dimensions(w, h) {
        return None;
    }
    let pixels = data[nl + 1..].to_vec();
    if pixels.len() != w * h * 4 {
        return None;
    }
    Some(Frame { seq, w, h, pixels })
}

/// Changed-row bands between two same-size frames, as
/// (y, height) runs. Full height when sizes differ.
fn changed_bands(old: Option<&Frame>, new: &Frame) -> Vec<(usize, usize)> {
    let Some(old) = old.filter(|o| o.w == new.w && o.h == new.h) else {
        return vec![(0, new.h)];
    };
    let row = new.w * 4;
    let mut bands = Vec::new();
    let mut start: Option<usize> = None;
    for y in 0..new.h {
        let changed =
            old.pixels[y * row..(y + 1) * row] != new.pixels[y * row..(y + 1) * row];
        match (changed, start) {
            (true, None) => start = Some(y),
            (false, Some(s)) => {
                bands.push((s, y - s));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        bands.push((s, new.h - s));
    }
    bands
}

/// RFB server for one TOWNS VM. Binds 127.0.0.1:`port` (the
/// VM's internal VNC port) and authenticates with the PIN
/// password exactly like QEMU's VNC, so existing consoles and
/// the external-VNC proxy relay to it unchanged. Runs until
/// `stop` is set (VM stopped) or the listener fails.
pub fn spawn_rfb_server(id: u32, port: u16, password: String, stop: Arc<AtomicBool>) {
    spawn_rfb_server_arch(id, "fmtowns", port, password, stop)
}

/// RFB server for a MAME-bridge VM of any arch (v0.12.0:
/// fmtowns / x68000 / msx). Key mapping follows the arch
/// (retro::keysym_field for retro machines, the TOWNS table
/// for fmtowns); the frame/input bridge files are shared.
pub fn spawn_rfb_server_arch(
    id: u32,
    arch: &str,
    port: u16,
    password: String,
    stop: Arc<AtomicBool>,
) {
    let arch = arch.to_string();
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => l,
            Err(e) => {
                crate::state::log_line(format!(
                    "[towns] VM {id} RFB bind 127.0.0.1:{port} failed: {e}"
                ));
                return;
            }
        };
        let _ = listener.set_nonblocking(true);
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let password = password.clone();
                    let stop = stop.clone();
                    let arch = arch.clone();
                    std::thread::spawn(move || {
                        let _ = handle_client(id, &arch, stream, &password, &stop);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => break,
            }
        }
    });
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    stream
        .read_exact(buf)
        .map_err(|e| format!("RFB read: {e}"))
}

fn handle_client(
    id: u32,
    arch: &str,
    mut stream: TcpStream,
    password: &str,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let dir = bridge_dir(id);
    stream.set_nodelay(true).ok();
    stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .ok();
    // Protocol version.
    stream
        .write_all(b"RFB 003.008\n")
        .map_err(|e| e.to_string())?;
    let mut ver = [0u8; 12];
    read_exact(&mut stream, &mut ver)?;
    // Security types: VNC authentication (2) only.
    stream.write_all(&[1, 2]).map_err(|e| e.to_string())?;
    let mut sel = [0u8; 1];
    read_exact(&mut stream, &mut sel)?;
    if sel[0] != 2 {
        return Err("RFB security type refused".into());
    }
    // Challenge/response (DES, same as QEMU VNC).
    let mut challenge = [0u8; 16];
    if let Ok(mut ur) = std::fs::File::open("/dev/urandom") {
        let _ = ur.read_exact(&mut challenge);
    }
    stream.write_all(&challenge).map_err(|e| e.to_string())?;
    let mut response = [0u8; 16];
    read_exact(&mut stream, &mut response)?;
    let expected = crate::rfb::vnc_auth_response(password, &challenge);
    if response != expected {
        stream
            .write_all(&1u32.to_be_bytes())
            .map_err(|e| e.to_string())?;
        let reason = b"authentication failed";
        let _ = stream.write_all(&(reason.len() as u32).to_be_bytes());
        let _ = stream.write_all(reason);
        return Err("RFB auth failed".into());
    }
    stream
        .write_all(&0u32.to_be_bytes())
        .map_err(|e| e.to_string())?;
    // ClientInit (shared flag).
    let mut shared = [0u8; 1];
    read_exact(&mut stream, &mut shared)?;
    // ServerInit with the current frame size (or a placeholder
    // until MAME produces its first frame).
    let mut frame = read_frame(&dir);
    let (mut w, mut h) = frame
        .as_ref()
        .map(|f| (f.w, f.h))
        .unwrap_or((640, 480));
    let name = match arch {
        "x68000" => format!("YadoOS X68000 VM {id}"),
        "msx" => format!("YadoOS MSX2 VM {id}"),
        _ => format!("YadoOS FM TOWNS VM {id}"),
    };
    let mut init = Vec::new();
    init.extend_from_slice(&(w as u16).to_be_bytes());
    init.extend_from_slice(&(h as u16).to_be_bytes());
    init.extend_from_slice(&crate::rfb::pixel_format());
    init.extend_from_slice(&(name.len() as u32).to_be_bytes());
    init.extend_from_slice(name.as_bytes());
    stream.write_all(&init).map_err(|e| e.to_string())?;

    let mut sent: Option<Frame> = None;
    let mut last_pointer: Option<(u16, u16)> = None;
    while !stop.load(Ordering::Relaxed) {
        let mut msg = [0u8; 1];
        match stream.read_exact(&mut msg) {
            Ok(()) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(format!("RFB read: {e}")),
        }
        match msg[0] {
            0 => {
                // SetPixelFormat: accepted, format stays ours
                // (clients in YadoOS always request this one).
                let mut rest = [0u8; 19];
                read_exact(&mut stream, &mut rest)?;
            }
            2 => {
                // SetEncodings.
                let mut head = [0u8; 3];
                read_exact(&mut stream, &mut head)?;
                let n = u16::from_be_bytes([head[1], head[2]]) as usize;
                let mut encs = vec![0u8; n * 4];
                read_exact(&mut stream, &mut encs)?;
            }
            3 => {
                // FramebufferUpdateRequest.
                let mut rest = [0u8; 9];
                read_exact(&mut stream, &mut rest)?;
                let incremental = rest[0] != 0;
                // Wait briefly for a newer frame on incremental
                // requests so consoles do not busy-spin.
                for _ in 0..20 {
                    let cur = read_frame(&dir);
                    let newer = match (&cur, &frame) {
                        (Some(c), Some(f)) => c.seq != f.seq || c.w != f.w || c.h != f.h,
                        (Some(_), None) => true,
                        _ => false,
                    };
                    if cur.is_some() {
                        frame = cur;
                    }
                    if newer || !incremental {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                let Some(cur) = &frame else {
                    // No frame yet: empty update.
                    stream
                        .write_all(&[0, 0, 0, 0])
                        .map_err(|e| e.to_string())?;
                    continue;
                };
                let size_changed = cur.w != w || cur.h != h;
                let bands = if incremental && !size_changed {
                    changed_bands(sent.as_ref(), cur)
                } else {
                    vec![(0, cur.h)]
                };
                let nrects = bands.len() + usize::from(size_changed);
                let mut out = Vec::new();
                out.push(0u8);
                out.push(0u8);
                out.extend_from_slice(&(nrects as u16).to_be_bytes());
                if size_changed {
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&(cur.w as u16).to_be_bytes());
                    out.extend_from_slice(&(cur.h as u16).to_be_bytes());
                    out.extend_from_slice(&crate::rfb::ENC_DESKTOP_SIZE.to_be_bytes());
                    w = cur.w;
                    h = cur.h;
                }
                let row = cur.w * 4;
                for (y, bh) in bands {
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&(y as u16).to_be_bytes());
                    out.extend_from_slice(&(cur.w as u16).to_be_bytes());
                    out.extend_from_slice(&(bh as u16).to_be_bytes());
                    out.extend_from_slice(&crate::rfb::ENC_RAW.to_be_bytes());
                    out.extend_from_slice(&cur.pixels[y * row..(y + bh) * row]);
                }
                stream.write_all(&out).map_err(|e| e.to_string())?;
                sent = Some(Frame {
                    seq: cur.seq,
                    w: cur.w,
                    h: cur.h,
                    pixels: cur.pixels.clone(),
                });
            }
            4 => {
                // KeyEvent.
                let mut rest = [0u8; 7];
                read_exact(&mut stream, &mut rest)?;
                let down = rest[0] != 0;
                let keysym = u32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]);
                let field = if arch == "fmtowns" {
                    keysym_field(keysym)
                } else {
                    crate::retro::keysym_field(arch, keysym)
                };
                if let Some(field) = field {
                    send_input(id, &format!("key {field} {}", u8::from(down)));
                } else if down {
                    if let Some(c) = keysym_text(keysym) {
                        send_input(id, &format!("text {c}"));
                    }
                }
            }
            5 => {
                // PointerEvent: TOWNS mouse is relative.
                let mut rest = [0u8; 5];
                read_exact(&mut stream, &mut rest)?;
                let buttons = rest[0];
                let x = u16::from_be_bytes([rest[1], rest[2]]);
                let y = u16::from_be_bytes([rest[3], rest[4]]);
                let (dx, dy) = match last_pointer {
                    Some((px, py)) => (x as i32 - px as i32, y as i32 - py as i32),
                    None => (0, 0),
                };
                last_pointer = Some((x, y));
                send_input(id, &format!("mouse {dx} {dy} {buttons}"));
            }
            6 => {
                // ClientCutText: post as typed text.
                let mut head = [0u8; 7];
                read_exact(&mut stream, &mut head)?;
                let len = u32::from_be_bytes([head[3], head[4], head[5], head[6]]) as usize;
                if len > 65536 {
                    return Err("RFB cut text too large".into());
                }
                let mut text = vec![0u8; len];
                read_exact(&mut stream, &mut text)?;
                let text = String::from_utf8_lossy(&text);
                let text: String = text
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n')
                    .collect();
                if !text.is_empty() {
                    send_input(id, &format!("text {text}"));
                }
            }
            other => return Err(format!("RFB unknown client message {other}")),
        }
    }
    Ok(())
}


// ------------------------------------------------------- ROM zip ----

fn u16le(b:&[u8],o:usize)->Option<u16>{Some(u16::from_le_bytes([*b.get(o)?,*b.get(o+1)?]))}
fn u32le(b:&[u8],o:usize)->Option<u32>{Some(u32::from_le_bytes([*b.get(o)?,*b.get(o+1)?,*b.get(o+2)?,*b.get(o+3)?]))}

/// Entries of a ROM zip: (lowercase basename, data). Stored and
/// deflated entries, optional `fmtowns/` prefix, case-insensitive
/// names (FMT_SYS.ROM etc.). Only the known ROM names are kept.
fn rom_zip_entries(bytes:&[u8])->Result<Vec<(String,Vec<u8>)>,String>{
    let mut eocd=None;
    if bytes.len()>=22{
        let start=bytes.len().saturating_sub(22+65535);
        for i in (start..=bytes.len()-22).rev(){
            if &bytes[i..i+4]==b"PK\x05\x06"{eocd=Some(i);break;}
        }
    }
    let eocd=eocd.ok_or("ROM zipではありません（zipファイルを指定してください）")?;
    let count=u16le(bytes,eocd+10).ok_or("ROM zipが壊れています")? as usize;
    let mut pos=u32le(bytes,eocd+16).ok_or("ROM zipが壊れています")? as usize;
    if count>256{return Err("ROM zipのエントリ数が多すぎます".into());}
    let mut out:Vec<(String,Vec<u8>)>=Vec::new();
    for _ in 0..count{
        if bytes.get(pos..pos+4)!=Some(b"PK\x01\x02"){return Err("ROM zipの中央ディレクトリが壊れています".into());}
        let method=u16le(bytes,pos+10).ok_or("ROM zipが壊れています")?;
        let crc=u32le(bytes,pos+16).ok_or("ROM zipが壊れています")?;
        let csize=u32le(bytes,pos+20).ok_or("ROM zipが壊れています")? as usize;
        let usize_=u32le(bytes,pos+24).ok_or("ROM zipが壊れています")? as usize;
        let nlen=u16le(bytes,pos+28).ok_or("ROM zipが壊れています")? as usize;
        let elen=u16le(bytes,pos+30).ok_or("ROM zipが壊れています")? as usize;
        let clen=u16le(bytes,pos+32).ok_or("ROM zipが壊れています")? as usize;
        let loff=u32le(bytes,pos+42).ok_or("ROM zipが壊れています")? as usize;
        let name=String::from_utf8_lossy(bytes.get(pos+46..pos+46+nlen).ok_or("ROM zipが壊れています")?).into_owned();
        pos+=46+nlen+elen+clen;
        let base=name.rsplit(['/', '\\']).next().unwrap_or("").to_lowercase();
        if !REQUIRED_ROMS.contains(&base.as_str()) && !OPTIONAL_ROMS.contains(&base.as_str()){
            continue;
        }
        if usize_>4*1024*1024{return Err(format!("ROM {base} が大きすぎます"));}
        if bytes.get(loff..loff+4)!=Some(b"PK\x03\x04"){return Err("ROM zipのローカルヘッダが壊れています".into());}
        let ln=u16le(bytes,loff+26).ok_or("ROM zipが壊れています")? as usize;
        let le=u16le(bytes,loff+28).ok_or("ROM zipが壊れています")? as usize;
        let off=loff+30+ln+le;
        let comp=bytes.get(off..off+csize).ok_or("ROM zipのデータが途中で切れています")?;
        let data=match method{
            0=>comp.to_vec(),
            8=>crate::gunzip::inflate_raw(comp).map_err(|e|format!("ROM {base} の展開失敗: {e}"))?,
            m=>return Err(format!("ROM zipの圧縮方式 {m} は未対応です（stored/deflateのみ）")),
        };
        if data.len()!=usize_ || crate::zip::crc32(&data)!=crc{
            return Err(format!("ROM {base} のCRC/サイズが一致しません（破損しています）"));
        }
        if out.iter().any(|(n,_)|*n==base){return Err(format!("ROM zip内に {base} が重複しています"));}
        out.push((base,data));
    }
    Ok(out)
}

fn missing_roms(entries:&[(String,Vec<u8>)])->Vec<&'static str>{
    REQUIRED_ROMS.iter().copied().filter(|r|!entries.iter().any(|(n,_)|n==r)).collect()
}

/// Upload-time check: zip must contain all required ROMs.
pub fn check_rom_zip(path:&Path)->Result<(),String>{
    let bytes=std::fs::read(path).map_err(|e|format!("ROM zip読み取り失敗: {e}"))?;
    let entries=rom_zip_entries(&bytes)?;
    let missing=missing_roms(&entries);
    if !missing.is_empty(){
        return Err(format!(
            "FM TOWNSのシステムROMが不足しています: {}（fmtowns.zip等のROMセットzip、または互換ROMのROMS.zipをアップロードしてください。ROMは著作権物のためYadoOSには同梱していません）",
            missing.join(", ")));
    }
    Ok(())
}

/// Extract/normalise ROM zip into `<rompath>/fmtowns/*.rom`.
pub fn extract_rom_zip(zip_path:&Path, rompath:&Path)->Result<(),String>{
    let bytes=std::fs::read(zip_path).map_err(|e|format!("ROM zip読み取り失敗: {e}"))?;
    let entries=rom_zip_entries(&bytes)?;
    let missing=missing_roms(&entries);
    if !missing.is_empty(){
        return Err(format!("FM TOWNSのシステムROMが不足しています: {}",missing.join(", ")));
    }
    let dir=rompath.join("fmtowns");
    std::fs::create_dir_all(&dir).map_err(|e|format!("ROMフォルダ作成失敗: {e}"))?;
    for (name,data) in &entries{
        std::fs::write(dir.join(name),data).map_err(|e|format!("ROM {name} 書き込み失敗: {e}"))?;
    }
    Ok(())
}

/// Current screen as 24bpp BMP (screenshot endpoint).
pub fn frame_bmp(id:u32)->Result<Vec<u8>,String>{
    let f=read_frame(&bridge_dir(id)).ok_or("画面がまだありません（起動直後か停止中です）")?;
    let row=(f.w*3+3)&!3;
    let img=row*f.h;
    let mut bmp=Vec::with_capacity(54+img);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&((54+img) as u32).to_le_bytes());
    bmp.extend_from_slice(&[0,0,0,0]);
    bmp.extend_from_slice(&54u32.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(f.w as i32).to_le_bytes());
    bmp.extend_from_slice(&(f.h as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&24u16.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(img as u32).to_le_bytes());
    bmp.extend_from_slice(&2835i32.to_le_bytes());
    bmp.extend_from_slice(&2835i32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    for y in (0..f.h).rev(){
        let r=&f.pixels[y*f.w*4..(y+1)*f.w*4];
        for x in 0..f.w{ bmp.extend_from_slice(&r[x*4..x*4+3]); }
        for _ in f.w*3..row{ bmp.push(0); }
    }
    Ok(bmp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_mapping() {
        assert_eq!(keysym_field(0xff0d), Some("RETURN"));
        assert_eq!(keysym_field(0xff52), Some("Up"));
        assert_eq!(keysym_field(0x61), None);
        assert_eq!(keysym_text(0x61), Some('a'));
        assert_eq!(keysym_text(0xff0d), None);
    }

    #[test]
    fn bands_diff() {
        let mk = |rows: &[u8]| Frame {
            seq: 1,
            w: 1,
            h: rows.len(),
            pixels: rows.iter().flat_map(|&v| [v, v, v, 255]).collect(),
        };
        let old = mk(&[0, 0, 0, 0]);
        let new = mk(&[0, 1, 1, 0]);
        assert_eq!(changed_bands(Some(&old), &new), vec![(1, 2)]);
        assert_eq!(changed_bands(None, &new), vec![(0, 4)]);
        assert!(changed_bands(Some(&new), &new).is_empty());
    }

    #[test]
    fn rom_zip_missing_named() {
        // Empty zip (EOCD only) -> all required ROMs missing.
        let mut z = Vec::new();
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0u8; 18]);
        let entries = rom_zip_entries(&z).unwrap();
        assert_eq!(missing_roms(&entries).len(), REQUIRED_ROMS.len());
    }

    #[test]
    fn bridge_lua_mentions_dir() {
        let lua = bridge_lua(Path::new("/run/yadoos-towns-101"));
        assert!(lua.contains("/run/yadoos-towns-101"));
        assert!(lua.contains("pixels()"));
    }
}
