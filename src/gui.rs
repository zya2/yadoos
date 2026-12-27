//! Console GUI: a desktop with a window system, drawn on the
//! host display. v0.13.1: DRM/KMS dumb-buffer double buffering
//! with page flip (VSync) when /dev/dri/card* works -- the
//! firmware framebuffer is simpledrm on UEFI, so this is the
//! normal path -- and the old /dev/fb0 direct-write path as an
//! automatic fallback (YADOOS_GUI_FB=1 forces it). Calm enterprise palette (dark slate desktop/taskbar,
//! light window bodies, restrained blue accent) in the spirit of
//! hypervisor host clients - no third-party trademarks or assets.
//! Apps: host summary, VM list, VM settings editor, guest console,
//! snapshots, storage (incl. btrfs storage pools), network, log,
//! installer, backup/operations (incl. peers / live migration /
//! replication), about. The console stays VNC: this GUI draws
//! straight to the framebuffer and has no SPICE client renderer,
//! so SPICE is for the Web GUI / external clients. Windows
//! drag/resize/minimize/maximize, taskbar + start menu, desktop
//! icons (double-click), Alt+Tab focus cycling. Window geometry
//! persists on the data partition (gui-windows.conf).
//! Mouse motion uses the cursor layer (scene never contains the
//! cursor), so it costs two small rect operations, not a redraw.
//!
//! The framebuffer/canvas/input layer is shared with SabaOS/TokiOS.

use crate::font;
use crate::jpfont;
use std::io::{self, Read};
use std::os::unix::io::AsRawFd;
use std::sync::mpsc::{channel, Sender};
use std::time::{Duration, Instant};

fn errno() -> io::Error {
    io::Error::last_os_error()
}

// ------------------------------------------------------------------ FFI ----

#[allow(non_camel_case_types)]
type c_int = i32;
#[allow(non_camel_case_types)]
type c_ulong = u64;
#[allow(non_camel_case_types)]
type c_void = std::ffi::c_void;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

// Calm enterprise palette: dark slate desktop/taskbar/title bars,
// light grey window bodies, dark ink text, one restrained blue
// accent, green only for the running dot, red only for danger.
const BG: u32 = 0x2b_38_45; // desktop (gradient base)
const PANEL: u32 = 0xe9_ed_f1; // window body / button face
const PANEL_DARK: u32 = 0xcb_d3_da; // disabled button
const HEADER: u32 = 0xd6_dd_e4; // section / table header bars
const PANEL_EDGE: u32 = 0x8d_99_a5;
const FACE_LIGHT: u32 = 0xff_ff_ff; // button hover / input field
const TEXT: u32 = 0x1f_2a_33;
const MUTED: u32 = 0x5a_68_74;
const ACCENT: u32 = 0x00_79_b8;
const ON_ACCENT: u32 = 0xff_ff_ff;
const WHITE: u32 = 0xff_ff_ff;
const TITLE_BG: u32 = 0x2f_3a_45;
const TITLE_INACTIVE: u32 = 0x5b_6a_76;
const TASKBAR: u32 = 0x24_2e_38;
const GREEN: u32 = 0x2e_85_40;
const RED: u32 = 0xc2_3b_31;
const RED_LIGHT: u32 = 0xa4_26_2c;

const FBIOGET_VSCREENINFO: u64 = 0x4600;
const FBIOPUT_VSCREENINFO: u64 = 0x4601;
const FBIOGET_FSCREENINFO: u64 = 0x4602;
const FBIOBLANK: u64 = 0x4611;
const KDSETMODE: u64 = 0x4B3A;
const KD_TEXT: u64 = 0x00;
const KD_GRAPHICS: u64 = 0x01;
const EVIOCGABS: u64 = 0x8018_4540;

// Mouse cursor sprite (classic arrow), composited as its own layer
// directly on the framebuffer so mouse motion never re-renders the
// scene (v0.3.3). 'X' = black outline, 'o' = white fill.
const CURSOR_W: i32 = 9;
const CURSOR_H: i32 = 16;
const CURSOR_SHAPE: [&str; 16] = [
    "X........",
    "XX.......",
    "XoX......",
    "XooX.....",
    "XoooX....",
    "XooooX...",
    "XoooooX..",
    "XooooooX.",
    "XoooooooX",
    "XooooXXXX",
    "XooXoX...",
    "XoX.XoX..",
    "XX..XoX..",
    "X....XoX.",
    ".....XoX.",
    "......XX.",
];

// ---------------------------------------------------------- framebuffer ----

/// One writable scanout surface: the fbdev framebuffer, or one
/// DRM dumb buffer. Same blit/diff/cursor code serves both.
struct Surface {
    _file: Option<std::fs::File>,
    ptr: *mut u8,
    map_len: usize,
    w: usize,
    h: usize,
    stride: usize, // bytes per line
    bpp: usize,
    red: (u32, u32), // (offset, length)
    green: (u32, u32),
    blue: (u32, u32),
    /// Logical-canvas -> framebuffer scale (see ui_scale). The
    /// scene is rendered once at a logical resolution and blitted
    /// scaled, so text density and layout are the same on an
    /// 800x600 firmware mode and a 1920x1080 one.
    scale: f32,
}

// The GUI thread owns the Fb exclusively; raw pointer never leaves it.
unsafe impl Send for Surface {}

impl Surface {
    fn open_fb() -> io::Result<Surface> {
        // The fb device may appear a moment after module autoload.
        let deadline = Instant::now() + Duration::from_secs(8);
        let file = loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fb0")
            {
                Ok(f) => break f,
                Err(e) => {
                    if Instant::now() > deadline {
                        return Err(e);
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        };
        let fd = file.as_raw_fd();
        // struct fb_var_screeninfo is 160 bytes; fb_fix_screeninfo 80.
        let mut var = [0u8; 160];
        let mut fix = [0u8; 80];
        if unsafe { ioctl(fd, FBIOGET_VSCREENINFO, var.as_mut_ptr()) } < 0 {
            return Err(errno());
        }
        if unsafe { ioctl(fd, FBIOGET_FSCREENINFO, fix.as_mut_ptr()) } < 0 {
            return Err(errno());
        }
        let u32at = |b: &[u8], off: usize| u32::from_ne_bytes(b[off..off + 4].try_into().unwrap());
        let w = u32at(&var, 0) as usize;
        let h = u32at(&var, 4) as usize;
        let bpp = u32at(&var, 24) as usize;
        let field = |off: usize| (u32at(&var, off), u32at(&var, off + 4));
        let red = field(32);
        let green = field(44);
        let blue = field(56);
        let smem_len = u32at(&fix, 24) as usize;
        let stride = u32at(&fix, 48) as usize;
        if w == 0 || h == 0 || stride == 0 || !matches!(bpp, 16 | 24 | 32) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported framebuffer {w}x{h} {bpp}bpp"),
            ));
        }
        let map_len = smem_len.max(stride * h);
        let ptr = unsafe {
            mmap(
                std::ptr::null_mut(),
                map_len,
                0x1 | 0x2, // PROT_READ | PROT_WRITE
                0x01,      // MAP_SHARED
                fd,
                0,
            )
        };
        if ptr as isize == -1 || ptr.is_null() {
            return Err(errno());
        }
        // Unblank and re-activate the current mode: some fbdev drivers
        // (and deferred fbcon takeover) leave the display dark until
        // the mode is explicitly put back.
        unsafe {
            ioctl(fd, FBIOBLANK, 0u64); // FB_BLANK_UNBLANK
            ioctl(fd, FBIOPUT_VSCREENINFO, var.as_mut_ptr());
        }
        let scale = ui_scale(w as i32, h as i32);
        let (lw, lh) = logical_size(w as i32, h as i32);
        println!(
            "[gui] framebuffer /dev/fb0: {w}x{h} {bpp}bpp stride {stride}              ui-scale {scale:.2} logical {lw}x{lh}"
        );
        Ok(Surface {
            _file: Some(file),
            ptr: ptr as *mut u8,
            map_len,
            w,
            h,
            stride,
            bpp,
            red,
            green,
            blue,
            scale,
        })
    }

    /// Pack one canvas pixel (0x00RRGGBB) into the framebuffer format,
    /// applying the screensaver dim factor.
    fn pack(&self, px: u32, dim: f32) -> u32 {
        let scale = |v: u32, len: u32| -> u32 {
            if len >= 8 {
                v << (len - 8)
            } else {
                (v >> (8 - len)) & ((1u32 << len) - 1)
            }
        };
        let (mut r, mut g, mut b) = ((px >> 16) & 0xff, (px >> 8) & 0xff, px & 0xff);
        if dim < 0.999 {
            r = (r as f32 * dim) as u32;
            g = (g as f32 * dim) as u32;
            b = (b as f32 * dim) as u32;
        }
        (scale(r, self.red.1) << self.red.0)
            | (scale(g, self.green.1) << self.green.0)
            | (scale(b, self.blue.1) << self.blue.0)
    }

    fn put_pixel(&mut self, x: i32, y: i32, px: u32, dim: f32) {
        if x < 0 || y < 0 || x as usize >= self.w || y as usize >= self.h {
            return;
        }
        let bytes_pp = self.bpp / 8;
        let value = self.pack(px, dim);
        let dst = unsafe {
            self.ptr
                .add(y as usize * self.stride + x as usize * bytes_pp)
        };
        // One wide store, not byte-wise: on an uncached efifb
        // every byte store is its own bus transaction.
        unsafe {
            match bytes_pp {
                4 => std::ptr::write_unaligned(dst as *mut u32, value),
                3 => {
                    std::ptr::write_unaligned(dst as *mut u16, value as u16);
                    *dst.add(2) = (value >> 16) as u8;
                }
                _ => std::ptr::write_unaligned(dst as *mut u16, value as u16),
            }
        }
    }

    fn blit(&mut self, canvas: &Canvas, dim: f32) {
        self.blit_rect(canvas, 0, 0, canvas.w as i32, canvas.h as i32, dim);
    }

    /// Present only the rows/spans that changed since `prev`
    /// (the last presented canvas), then sync prev. Idle frames
    /// (clock tick, load/mem numbers) touch a few rows instead
    /// of rewriting the whole framebuffer -- decisive on efifb
    /// without write-combining. Returns changed pixel count.
    fn present_diff(&mut self, canvas: &Canvas, prev: &mut Vec<u32>, rect: Option<Rect>) -> usize {
        let (rx, ry, rw, rh) = rect.unwrap_or((0, 0, canvas.w as i32, canvas.h as i32));
        let x0 = rx.clamp(0, canvas.w as i32) as usize;
        let y0 = ry.clamp(0, canvas.h as i32) as usize;
        let x1 = (rx + rw).clamp(0, canvas.w as i32) as usize;
        let y1 = (ry + rh).clamp(0, canvas.h as i32) as usize;
        if prev.len() != canvas.px.len() {
            *prev = vec![u32::MAX; canvas.px.len()];
        }
        let mut changed = 0usize;
        // Changed row spans, for prev sync: copying the whole
        // rect back into prev cost a full-rect memcpy even when
        // only a clock digit moved.
        let mut spans: Vec<(usize, usize, usize)> = Vec::new(); // y, x0, x1
        // Coalesce consecutive changed rows with similar spans
        // into one blit_rect call.
        let mut run: Option<(usize, usize, usize, usize)> = None; // y0,y1,x0,x1
        let mut flush = |fb: &mut Surface, run: &mut Option<(usize, usize, usize, usize)>| {
            if let Some((ry0, ry1, rx0, rx1)) = run.take() {
                // Scaled blits sample a 2x2 logical footprint, so
                // framebuffer pixels just outside the changed
                // span also change colour; pad by 1 logical px
                // or a stale fringe survives around every change.
                let pad = if (fb.scale - 1.0).abs() < 0.001 { 0 } else { 1 };
                fb.blit_rect(
                    canvas,
                    rx0 as i32 - pad,
                    ry0 as i32 - pad,
                    (rx1 - rx0) as i32 + 2 * pad,
                    (ry1 - ry0) as i32 + 2 * pad,
                    1.0,
                );
            }
        };
        for yy in y0..y1 {
            let row = &canvas.px[yy * canvas.w + x0..yy * canvas.w + x1];
            let prow = &prev[yy * canvas.w + x0..yy * canvas.w + x1];
            if row == prow {
                flush(self, &mut run);
                continue;
            }
            let first = row.iter().zip(prow).position(|(a, b)| a != b).unwrap();
            let last = row.len()
                - row
                    .iter()
                    .zip(prow)
                    .rev()
                    .position(|(a, b)| a != b)
                    .unwrap();
            changed += last - first;
            spans.push((yy, x0 + first, x0 + last));
            match &mut run {
                Some(r) if r.1 == yy => {
                    r.1 = yy + 1;
                    r.2 = r.2.min(x0 + first);
                    r.3 = r.3.max(x0 + last);
                }
                _ => {
                    flush(self, &mut run);
                    run = Some((yy, yy + 1, x0 + first, x0 + last));
                }
            }
        }
        flush(self, &mut run);
        for (yy, sx0, sx1) in spans {
            prev[yy * canvas.w + sx0..yy * canvas.w + sx1]
                .copy_from_slice(&canvas.px[yy * canvas.w + sx0..yy * canvas.w + sx1]);
        }
        changed
    }

    /// Copy a rectangle of the logical back buffer to the
    /// framebuffer, scaled by self.scale with bilinear sampling
    /// (nearest-neighbour downscaling makes the 20px font
    /// unreadable mush at 800x600; bilinear keeps it legible).
    /// Rect coords are logical. Used for the full scene, the
    /// meters dirty-rect and restoring under the old cursor.
    fn blit_rect(&mut self, canvas: &Canvas, x: i32, y: i32, w: i32, h: i32, dim: f32) {
        let scale = self.scale;
        if (scale - 1.0).abs() < 0.001 {
            self.blit_rect_1to1(canvas, x, y, w, h, dim);
            return;
        }
        // Fixed-point bilinear (8-bit weights, integer math, one
        // u32 store per pixel). The float version with per-byte
        // framebuffer writes cost ~88ms for a full 1920x1080
        // frame on a fast host CPU and far more on real efifb;
        // this path now only serves small/huge modes, and the
        // diff presenter keeps its rectangles tiny when idle.
        let fx0 = ((x as f32 * scale).floor() as i32).clamp(0, self.w as i32);
        let fy0 = ((y as f32 * scale).floor() as i32).clamp(0, self.h as i32);
        let fx1 = (((x + w) as f32 * scale).ceil() as i32).clamp(0, self.w as i32);
        let fy1 = (((y + h) as f32 * scale).ceil() as i32).clamp(0, self.h as i32);
        if fx1 <= fx0 || fy1 <= fy0 {
            return;
        }
        let bytes_pp = self.bpp / 8;
        let inv = 1.0 / scale;
        // Column mapping is row-independent: compute once.
        let cols: Vec<(usize, usize, u32)> = (fx0..fx1)
            .map(|fx| {
                let lx = (fx as f32 + 0.5) * inv - 0.5;
                let x0 = lx.floor() as i32;
                let tx = ((lx - x0 as f32) * 256.0).round() as u32;
                (
                    x0.clamp(0, canvas.w as i32 - 1) as usize,
                    (x0 + 1).clamp(0, canvas.w as i32 - 1) as usize,
                    tx.min(256),
                )
            })
            .collect();
        let dim_q = (dim.clamp(0.0, 1.0) * 256.0).round() as u32;
        let standard = self.bpp == 32
            && self.red.0 == 16
            && self.green.0 == 8
            && self.blue.0 == 0
            && self.red.1 >= 8
            && self.green.1 >= 8
            && self.blue.1 >= 8;
        for fy in fy0..fy1 {
            let ly = (fy as f32 + 0.5) * inv - 0.5;
            let y0 = ly.floor() as i32;
            let ty = (((ly - y0 as f32) * 256.0).round() as u32).min(256);
            let sy0 = y0.clamp(0, canvas.h as i32 - 1) as usize;
            let sy1 = (y0 + 1).clamp(0, canvas.h as i32 - 1) as usize;
            let row0 = &canvas.px[sy0 * canvas.w..(sy0 + 1) * canvas.w];
            let row1 = &canvas.px[sy1 * canvas.w..(sy1 + 1) * canvas.w];
            let dst_row = unsafe { self.ptr.add(fy as usize * self.stride) };
            for (i, &(sx0, sx1, tx)) in cols.iter().enumerate() {
                let (p00, p10, p01, p11) = (row0[sx0], row0[sx1], row1[sx0], row1[sx1]);
                let mix = |sh: u32| -> u32 {
                    let top = ((p00 >> sh) & 0xff) * (256 - tx) + ((p10 >> sh) & 0xff) * tx;
                    let bot = ((p01 >> sh) & 0xff) * (256 - tx) + ((p11 >> sh) & 0xff) * tx;
                    ((top * (256 - ty) + bot * ty + 32768) >> 16).min(255)
                };
                let mut px = (mix(16) << 16) | (mix(8) << 8) | mix(0);
                if dim_q < 256 {
                    let d = |sh: u32| (((px >> sh) & 0xff) * dim_q) >> 8;
                    px = (d(16) << 16) | (d(8) << 8) | d(0);
                }
                let dst = unsafe { dst_row.add((fx0 as usize + i) * bytes_pp) };
                if standard {
                    unsafe { std::ptr::write_unaligned(dst as *mut u32, px) };
                } else {
                    let value = self.pack(px, 1.0);
                    unsafe {
                        match bytes_pp {
                            4 => std::ptr::write_unaligned(dst as *mut u32, value),
                            3 => {
                                std::ptr::write_unaligned(dst as *mut u16, value as u16);
                                *dst.add(2) = (value >> 16) as u8;
                            }
                            _ => std::ptr::write_unaligned(dst as *mut u16, value as u16),
                        }
                    }
                }
            }
        }
    }

    fn blit_rect_1to1(&mut self, canvas: &Canvas, x: i32, y: i32, w: i32, h: i32, dim: f32) {
        let bytes_pp = self.bpp / 8;
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = (x + w).min(self.w as i32).min(canvas.w as i32).max(0) as usize;
        let y1 = (y + h).min(self.h as i32).min(canvas.h as i32).max(0) as usize;
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let fast = self.bpp == 32
            && dim >= 0.999
            && self.red.0 == 16
            && self.green.0 == 8
            && self.blue.0 == 0;
        for yy in y0..y1 {
            let row = unsafe { self.ptr.add(yy * self.stride + x0 * bytes_pp) };
            let src = &canvas.px[yy * canvas.w + x0..yy * canvas.w + x1];
            if fast {
                unsafe {
                    std::ptr::copy_nonoverlapping(src.as_ptr() as *const u8, row, src.len() * 4);
                }
                continue;
            }
            for (i, &px) in src.iter().enumerate() {
                let value = self.pack(px, dim);
                let dst = unsafe { row.add(i * bytes_pp) };
                unsafe {
                    match bytes_pp {
                        4 => std::ptr::write_unaligned(dst as *mut u32, value),
                        3 => {
                            std::ptr::write_unaligned(dst as *mut u16, value as u16);
                            *dst.add(2) = (value >> 16) as u8;
                        }
                        _ => std::ptr::write_unaligned(dst as *mut u16, value as u16),
                    }
                }
            }
        }
    }

    /// Cursor-layer update: restore the scene under the old cursor
    /// rectangle from the back buffer, then draw the cursor at the
    /// new position directly on the framebuffer. Positions are
    /// logical coords; the sprite is scaled to match the UI.
    fn update_cursor(
        &mut self,
        canvas: &Canvas,
        old: Option<(i32, i32)>,
        new: Option<(i32, i32)>,
        dim: f32,
    ) {
        if let Some((ox, oy)) = old {
            // Restore with a 2px logical margin: at small scales
            // the sprite's minimum size (5x8 fb px) can extend
            // past the scaled CURSOR_W x CURSOR_H rectangle, and
            // rounding of the sprite origin vs the blit origin
            // can leave a 1px fringe. The margin repaints scene
            // pixels that are already correct, so it is harmless.
            self.blit_rect(canvas, ox - 2, oy - 2, CURSOR_W + 4, CURSOR_H + 4, dim);
        }
        if let Some((nx, ny)) = new {
            let fx = (nx as f32 * self.scale).round() as i32;
            let fy = (ny as f32 * self.scale).round() as i32;
            let cw = ((CURSOR_W as f32 * self.scale).round() as i32).max(5);
            let ch = ((CURSOR_H as f32 * self.scale).round() as i32).max(8);
            for row in 0..ch {
                let srow = (row * CURSOR_H / ch).min(CURSOR_H - 1) as usize;
                for col in 0..cw {
                    let scol = (col * CURSOR_W / cw).min(CURSOR_W - 1) as usize;
                    let color = match CURSOR_SHAPE[srow].as_bytes()[scol] {
                        b'X' => 0x00_00_00,
                        b'o' => 0xff_ff_ff,
                        _ => continue,
                    };
                    self.put_pixel(fx + col, fy + row, color, dim);
                }
            }
        }
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        unsafe { munmap(self.ptr as *mut c_void, self.map_len) };
    }
}

/// Cursor layer bookkeeping. The scene canvas never contains the
/// cursor; it exists only on the framebuffer. A diff present
/// (v0.5.8) rewrites only changed scene spans, so it may leave
/// the cursor untouched, half-overwritten (a changed span
/// crossing it), or fully erased -- the presenter cannot tell.
/// The old code assumed "presented == cursor erased" and forgot
/// the old position, so the next mouse move drew the new cursor
/// without restoring the old one: cursor-shaped garbage stayed
/// on screen whenever a frame presented while the pointer sat
/// over an unchanged area (clock tick, meters repaint). Keep
/// the drawn position across presents and force a
/// restore+redraw after every present.
#[derive(Default)]
struct CursorState {
    drawn: Option<(i32, i32)>,
    presented: bool,
}

impl CursorState {
    fn note_present(&mut self) {
        self.presented = true;
    }

    fn sync(&mut self, display: &mut Display, canvas: &Canvas, want: Option<(i32, i32)>) {
        if self.presented || want != self.drawn {
            display.update_cursor(canvas, self.drawn, want);
            self.drawn = want;
            self.presented = false;
        }
    }
}

// ------------------------------------------------------------- display ----
//
// v0.13.1 display backend. The scene canvas is presented either
// through DRM/KMS (dumb-buffer double buffering + page flip at
// VSync, hardware cursor when the driver offers one) or, when
// DRM is unavailable/unusable, the original /dev/fb0 direct
// write. On UEFI the firmware framebuffer *is* simpledrm, so
// /dev/dri/card0 normally exists and the flip path is the
// common one; BIOS/efifb-only boots keep the fb path. The
// active backend is shown next to draw ms/fps and logged, so a
// fallback is never silent. YADOOS_GUI_FB=1 forces fb (recovery
// hatch if a driver misbehaves).
//
// Atomic commits with FB_DAMAGE_CLIPS are used when available:
// on simpledrm (the UEFI firmware framebuffer) a flip is a CPU
// blit into the GOP aperture with no vblank, and a legacy page
// flip copies the whole frame every present, while damage
// clips copy only the changed rect (preserving the dirty-rect
// economy). Legacy page flip is the fallback when atomic or
// the damage property is unavailable. Struct layouts / ioctl
// numbers verified against the kernel UAPI headers.

const DRM_IOCTL_SET_MASTER: u64 = 0x641e;
const DRM_IOCTL_DROP_MASTER: u64 = 0x641f;
const DRM_IOCTL_GET_CAP: u64 = 0xc010_640c;
const DRM_IOCTL_MODE_GETRESOURCES: u64 = 0xc040_64a0;
const DRM_IOCTL_MODE_GETCRTC: u64 = 0xc068_64a1;
const DRM_IOCTL_MODE_SETCRTC: u64 = 0xc068_64a2;
const DRM_IOCTL_MODE_CURSOR: u64 = 0xc01c_64a3;
const DRM_IOCTL_MODE_GETENCODER: u64 = 0xc014_64a6;
const DRM_IOCTL_MODE_GETCONNECTOR: u64 = 0xc050_64a7;
const DRM_IOCTL_MODE_RMFB: u64 = 0xc004_64af;
const DRM_IOCTL_MODE_PAGE_FLIP: u64 = 0xc018_64b0;
const DRM_IOCTL_MODE_CREATE_DUMB: u64 = 0xc020_64b2;
const DRM_IOCTL_MODE_MAP_DUMB: u64 = 0xc010_64b3;
const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = 0xc004_64b4;
const DRM_IOCTL_MODE_ADDFB2: u64 = 0xc068_64b8;
const DRM_IOCTL_SET_CLIENT_CAP: u64 = 0x4010_640d;
const DRM_IOCTL_MODE_GETPLANERESOURCES: u64 = 0xc010_64b5;
const DRM_IOCTL_MODE_GETPLANE: u64 = 0xc020_64b6;
const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: u64 = 0xc020_64b9;
const DRM_IOCTL_MODE_GETPROPERTY: u64 = 0xc040_64aa;
const DRM_IOCTL_MODE_ATOMIC: u64 = 0xc038_64bc;
const DRM_IOCTL_MODE_CREATEPROPBLOB: u64 = 0xc010_64bd;
const DRM_IOCTL_MODE_DESTROYPROPBLOB: u64 = 0xc004_64be;
const DRM_CLIENT_CAP_ATOMIC: u64 = 3;
const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
const DRM_CAP_DUMB_BUFFER: u64 = 1;
const DRM_CAP_CURSOR_WIDTH: u64 = 8;
const DRM_CAP_CURSOR_HEIGHT: u64 = 9;
const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x01;
const DRM_EVENT_FLIP_COMPLETE: u32 = 0x02;

fn drm_ioctl(fd: c_int, request: u64, arg: *mut u8) -> io::Result<()> {
    // Explicit pointer argument: the variadic form with a
    // missing/extra argument is what broke the KVM probe in
    // v0.5.7; never call ioctl without its argument.
    let rc = unsafe { ioctl(fd, request, arg) };
    if rc < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}
fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap())
}
fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap())
}

struct DrmBuffer {
    surface: Surface,
    handle: u32,
    fb_id: u32,
}

struct DrmDisplay {
    file: std::fs::File,
    crtc_id: u32,
    connector_id: u32,
    mode: [u8; 68], // drm_mode_modeinfo, kept verbatim for SETCRTC
    buffers: [DrmBuffer; 2],
    /// Index of the buffer currently scanned out.
    front: usize,
    /// A page flip was queued and its event not yet consumed.
    flip_pending: bool,
    /// Page flip failed at runtime: write straight into the
    /// front buffer (tearing, like fb) rather than going dark.
    flip_broken: bool,
    /// Hardware cursor buffer (handle, w, h) when SET_CURSOR
    /// worked; None = software cursor on the front buffer.
    hw_cursor: Option<(u32, u32, u32)>,
    hw_cursor_shown: bool,
    /// Original CRTC state for restore on drop.
    saved: Option<([u8; 104], u32)>, // drm_mode_crtc, fb_id
    /// Atomic damage-clip flip state (plane + property ids),
    /// discovered by name at open; None = legacy page flip.
    atomic: Option<(u32, u32, Option<u32>)>, // plane, FB_ID prop, FB_DAMAGE_CLIPS prop
    label: String,
}

impl DrmDisplay {
    fn fd(&self) -> c_int {
        self.file.as_raw_fd()
    }

    fn open(prefer: Option<(u32, u32)>) -> io::Result<DrmDisplay> {
        let mut last_err: Option<io::Error> = None;
        for n in 0..4 {
            let path = format!("/dev/dri/card{n}");
            match Self::open_card(&path, prefer) {
                Ok(d) => return Ok(d),
                Err(e) => {
                    if e.kind() != io::ErrorKind::NotFound {
                        println!("[gui] DRM {path} unusable: {e}");
                    }
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no /dev/dri/card*")))
    }

    fn open_card(path: &str, prefer: Option<(u32, u32)>) -> io::Result<DrmDisplay> {
        let file = std::fs::OpenOptions::new().read(true).write(true).open(path)?;
        let fd = file.as_raw_fd();
        // Become DRM master. Without it modeset ioctls fail;
        // fbcon normally drops master on VT switch, and we are
        // PID 1's GUI on the only VT, but ask explicitly.
        let _ = drm_ioctl(fd, DRM_IOCTL_SET_MASTER, std::ptr::null_mut());
        // Atomic client cap (implies universal planes); failure
        // just means legacy page flip later.
        let mut ccap = [0u8; 16];
        put_u64(&mut ccap, 0, DRM_CLIENT_CAP_ATOMIC);
        put_u64(&mut ccap, 8, 1);
        let _ = drm_ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, ccap.as_mut_ptr());
        // Dumb buffers are the whole point; refuse without.
        let mut cap = [0u8; 16];
        put_u64(&mut cap, 0, DRM_CAP_DUMB_BUFFER);
        drm_ioctl(fd, DRM_IOCTL_GET_CAP, cap.as_mut_ptr())?;
        if get_u64(&cap, 8) == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "no dumb buffer support"));
        }
        // Resources: counts first, then id arrays.
        let mut res = [0u8; 64];
        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, res.as_mut_ptr())?;
        let (n_crtc, n_conn, n_enc) = (
            get_u32(&res, 36) as usize,
            get_u32(&res, 40) as usize,
            get_u32(&res, 44) as usize,
        );
        if n_crtc == 0 || n_conn == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "no CRTC/connector"));
        }
        let mut crtcs = vec![0u32; n_crtc];
        let mut conns = vec![0u32; n_conn];
        let mut encs = vec![0u32; n_enc];
        put_u64(&mut res, 8, crtcs.as_mut_ptr() as u64);
        put_u64(&mut res, 16, conns.as_mut_ptr() as u64);
        put_u64(&mut res, 24, encs.as_mut_ptr() as u64);
        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, res.as_mut_ptr())?;

        // Pick a connected connector + mode. Prefer the mode
        // matching the firmware framebuffer size (what the user
        // already sees; avoids a surprise resolution/layout
        // change on 4K panels), else the connector's first
        // (preferred) mode.
        let mut chosen: Option<(u32, u32, [u8; 68])> = None; // connector, encoder, mode
        let mut fallback: Option<(u32, u32, [u8; 68])> = None;
        for &conn_id in &conns {
            let mut conn = [0u8; 80];
            put_u32(&mut conn, 48, conn_id);
            // count_modes=1 with a scratch mode: learns counts
            // without force-probing (count_modes=0 would reprobe).
            let mut scratch = [0u8; 68];
            put_u64(&mut conn, 8, scratch.as_mut_ptr() as u64);
            put_u32(&mut conn, 32, 1);
            if drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, conn.as_mut_ptr()).is_err() {
                continue;
            }
            let n_modes = get_u32(&conn, 32) as usize;
            let n_encs = get_u32(&conn, 40) as usize;
            let encoder_id = get_u32(&conn, 44);
            let connection = get_u32(&conn, 60);
            if n_modes == 0 || connection != 1 {
                continue; // not connected (1 = DRM_MODE_CONNECTED)
            }
            let mut modes = vec![[0u8; 68]; n_modes.min(64)];
            let mut enc_list = vec![0u32; n_encs.min(16)];
            let mut conn2 = [0u8; 80];
            put_u64(&mut conn2, 0, enc_list.as_mut_ptr() as u64);
            put_u64(&mut conn2, 8, modes.as_mut_ptr() as u64);
            put_u32(&mut conn2, 32, modes.len() as u32);
            put_u32(&mut conn2, 40, enc_list.len() as u32);
            put_u32(&mut conn2, 48, conn_id);
            if drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, conn2.as_mut_ptr()).is_err() {
                continue;
            }
            let got_modes = (get_u32(&conn2, 32) as usize).min(modes.len());
            let enc = if encoder_id != 0 {
                encoder_id
            } else {
                enc_list.first().copied().unwrap_or(0)
            };
            if enc == 0 || got_modes == 0 {
                continue;
            }
            for mode in &modes[..got_modes] {
                let (mw, mh) = (
                    u16::from_ne_bytes(mode[4..6].try_into().unwrap()) as u32,
                    u16::from_ne_bytes(mode[14..16].try_into().unwrap()) as u32,
                );
                if mw < 640 || mh < 480 {
                    continue;
                }
                if fallback.is_none() {
                    fallback = Some((conn_id, enc, *mode));
                }
                if prefer == Some((mw, mh)) {
                    chosen = Some((conn_id, enc, *mode));
                    break;
                }
            }
            if chosen.is_some() {
                break;
            }
        }
        let (connector_id, encoder_id, mode) = chosen.or(fallback).ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "no connected connector with a usable mode")
        })?;
        let mode_w = u16::from_ne_bytes(mode[4..6].try_into().unwrap()) as usize;
        let mode_h = u16::from_ne_bytes(mode[14..16].try_into().unwrap()) as usize;

        // Encoder -> CRTC (possible_crtcs mask if not yet bound).
        let mut enc = [0u8; 20];
        put_u32(&mut enc, 0, encoder_id);
        drm_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, enc.as_mut_ptr())?;
        let mut crtc_id = get_u32(&enc, 8);
        if crtc_id == 0 {
            let possible = get_u32(&enc, 12);
            for (i, &id) in crtcs.iter().enumerate() {
                if possible & (1 << i) != 0 {
                    crtc_id = id;
                    break;
                }
            }
        }
        if crtc_id == 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "encoder has no CRTC"));
        }
        // Save current CRTC for restore.
        let mut saved_crtc = [0u8; 104];
        put_u32(&mut saved_crtc, 12, crtc_id);
        let saved = if drm_ioctl(fd, DRM_IOCTL_MODE_GETCRTC, saved_crtc.as_mut_ptr()).is_ok()
            && get_u32(&saved_crtc, 32) != 0
        {
            Some((saved_crtc, get_u32(&saved_crtc, 16)))
        } else {
            None
        };

        let scale = ui_scale(mode_w as i32, mode_h as i32);
        let mk_buffer = |fd: c_int| -> io::Result<DrmBuffer> {
            let mut dumb = [0u8; 32];
            put_u32(&mut dumb, 0, mode_h as u32);
            put_u32(&mut dumb, 4, mode_w as u32);
            put_u32(&mut dumb, 8, 32); // bpp
            drm_ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, dumb.as_mut_ptr())?;
            let handle = get_u32(&dumb, 16);
            let pitch = get_u32(&dumb, 20) as usize;
            let size = get_u64(&dumb, 24) as usize;
            let mut fb2 = [0u8; 104];
            put_u32(&mut fb2, 4, mode_w as u32);
            put_u32(&mut fb2, 8, mode_h as u32);
            put_u32(&mut fb2, 12, DRM_FORMAT_XRGB8888);
            put_u32(&mut fb2, 20, handle);
            put_u32(&mut fb2, 36, pitch as u32);
            if let Err(e) = drm_ioctl(fd, DRM_IOCTL_MODE_ADDFB2, fb2.as_mut_ptr()) {
                let mut destroy = [0u8; 4];
                put_u32(&mut destroy, 0, handle);
                let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, destroy.as_mut_ptr());
                return Err(e);
            }
            let fb_id = get_u32(&fb2, 0);
            let mut map = [0u8; 16];
            put_u32(&mut map, 0, handle);
            drm_ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, map.as_mut_ptr())?;
            let offset = get_u64(&map, 8) as i64;
            let ptr = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    size,
                    0x1 | 0x2,
                    0x01,
                    fd,
                    offset,
                )
            };
            if ptr as isize == -1 || ptr.is_null() {
                return Err(errno());
            }
            Ok(DrmBuffer {
                surface: Surface {
                    _file: None,
                    ptr: ptr as *mut u8,
                    map_len: size,
                    w: mode_w,
                    h: mode_h,
                    stride: pitch,
                    bpp: 32,
                    red: (16, 8),
                    green: (8, 8),
                    blue: (0, 8),
                    scale,
                },
                handle,
                fb_id,
            })
        };
        let buf0 = mk_buffer(fd)?;
        let buf1 = match mk_buffer(fd) {
            Ok(b) => b,
            Err(e) => {
                Self::destroy_buffer(fd, &buf0);
                return Err(e);
            }
        };
        // Modeset buffer 0 onto the connector.
        let mut setcrtc = [0u8; 104];
        let mut conn_list = [connector_id];
        put_u64(&mut setcrtc, 0, conn_list.as_mut_ptr() as u64);
        put_u32(&mut setcrtc, 8, 1);
        put_u32(&mut setcrtc, 12, crtc_id);
        put_u32(&mut setcrtc, 16, buf0.fb_id);
        put_u32(&mut setcrtc, 32, 1); // mode_valid
        setcrtc[36..104].copy_from_slice(&mode);
        if let Err(e) = drm_ioctl(fd, DRM_IOCTL_MODE_SETCRTC, setcrtc.as_mut_ptr()) {
            Self::destroy_buffer(fd, &buf0);
            Self::destroy_buffer(fd, &buf1);
            return Err(e);
        }
        // Atomic damage-clip discovery (primary plane for this
        // CRTC + FB_ID / FB_DAMAGE_CLIPS property ids by name).
        let crtc_index = crtcs.iter().position(|&id| id == crtc_id).unwrap_or(0);
        let atomic = Self::discover_atomic(fd, crtc_index);
        // Hardware cursor: query size, create ARGB dumb, draw
        // the arrow scaled, SET_CURSOR. Any failure leaves the
        // software cursor; never fatal.
        let hw_cursor = Self::setup_hw_cursor(fd, crtc_id, scale);
        let (lw, lh) = logical_size(mode_w as i32, mode_h as i32);
        let label = format!(
            "DRM/KMS page-flip{}{}",
            if atomic.is_some() { " (damage)" } else { "" },
            if hw_cursor.is_some() { " + HWカーソル" } else { "" }
        );
        println!(
            "[gui] display {path}: {mode_w}x{mode_h} {label} ui-scale {scale:.2} logical {lw}x{lh}"
        );
        Ok(DrmDisplay {
            file,
            crtc_id,
            connector_id,
            mode,
            buffers: [buf0, buf1],
            front: 0,
            flip_pending: false,
            flip_broken: false,
            hw_cursor,
            hw_cursor_shown: false,
            saved,
            atomic,
            label,
        })
    }

    fn prop_name(fd: c_int, prop_id: u32) -> Option<String> {
        let mut prop = [0u8; 64];
        put_u32(&mut prop, 16, prop_id);
        drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, prop.as_mut_ptr()).ok()?;
        let name = &prop[24..56];
        let end = name.iter().position(|&b| b == 0).unwrap_or(32);
        Some(String::from_utf8_lossy(&name[..end]).into_owned())
    }

    fn obj_props(fd: c_int, obj_id: u32, obj_type: u32) -> Vec<(u32, u64)> {
        let mut obj = [0u8; 32];
        put_u32(&mut obj, 20, obj_id);
        put_u32(&mut obj, 24, obj_type);
        if drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, obj.as_mut_ptr()).is_err() {
            return Vec::new();
        }
        let n = (get_u32(&obj, 16) as usize).min(64);
        if n == 0 {
            return Vec::new();
        }
        let mut ids = vec![0u32; n];
        let mut vals = vec![0u64; n];
        let mut obj2 = [0u8; 32];
        put_u64(&mut obj2, 0, ids.as_mut_ptr() as u64);
        put_u64(&mut obj2, 8, vals.as_mut_ptr() as u64);
        put_u32(&mut obj2, 16, n as u32);
        put_u32(&mut obj2, 20, obj_id);
        put_u32(&mut obj2, 24, obj_type);
        if drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, obj2.as_mut_ptr()).is_err() {
            return Vec::new();
        }
        let got = (get_u32(&obj2, 16) as usize).min(n);
        ids[..got].iter().copied().zip(vals[..got].iter().copied()).collect()
    }

    fn discover_atomic(fd: c_int, crtc_index: usize) -> Option<(u32, u32, Option<u32>)> {
        let mut res = [0u8; 16];
        drm_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, res.as_mut_ptr()).ok()?;
        let n = (get_u32(&res, 8) as usize).min(64);
        if n == 0 {
            return None;
        }
        let mut planes = vec![0u32; n];
        let mut res2 = [0u8; 16];
        put_u64(&mut res2, 0, planes.as_mut_ptr() as u64);
        put_u32(&mut res2, 8, n as u32);
        drm_ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, res2.as_mut_ptr()).ok()?;
        for &plane_id in &planes {
            let mut plane = [0u8; 32];
            put_u32(&mut plane, 0, plane_id);
            if drm_ioctl(fd, DRM_IOCTL_MODE_GETPLANE, plane.as_mut_ptr()).is_err() {
                continue;
            }
            let possible = get_u32(&plane, 12);
            if possible & (1 << crtc_index) == 0 {
                continue;
            }
            let props = Self::obj_props(fd, plane_id, DRM_MODE_OBJECT_PLANE);
            let mut is_primary = false;
            let mut fb_prop = None;
            let mut damage_prop = None;
            for (id, value) in props {
                match Self::prop_name(fd, id).as_deref() {
                    Some("type") if value == 1 => is_primary = true,
                    Some("FB_ID") => fb_prop = Some(id),
                    Some("FB_DAMAGE_CLIPS") => damage_prop = Some(id),
                    _ => {}
                }
            }
            if is_primary {
                if let Some(fb) = fb_prop {
                    return Some((plane_id, fb, damage_prop));
                }
            }
        }
        None
    }

    fn destroy_buffer(fd: c_int, buf: &DrmBuffer) {
        let mut rmfb = [0u8; 4];
        put_u32(&mut rmfb, 0, buf.fb_id);
        let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, rmfb.as_mut_ptr());
        let mut destroy = [0u8; 4];
        put_u32(&mut destroy, 0, buf.handle);
        let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, destroy.as_mut_ptr());
    }

    fn setup_hw_cursor(fd: c_int, crtc_id: u32, scale: f32) -> Option<(u32, u32, u32)> {
        let cap = |which: u64| -> u64 {
            let mut c = [0u8; 16];
            put_u64(&mut c, 0, which);
            if drm_ioctl(fd, DRM_IOCTL_GET_CAP, c.as_mut_ptr()).is_ok() {
                get_u64(&c, 8)
            } else {
                0
            }
        };
        let (mut cw, mut ch) = (cap(DRM_CAP_CURSOR_WIDTH), cap(DRM_CAP_CURSOR_HEIGHT));
        if cw == 0 || ch == 0 || cw > 256 || ch > 256 {
            cw = 64;
            ch = 64;
        }
        let mut dumb = [0u8; 32];
        put_u32(&mut dumb, 0, ch as u32);
        put_u32(&mut dumb, 4, cw as u32);
        put_u32(&mut dumb, 8, 32);
        drm_ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, dumb.as_mut_ptr()).ok()?;
        let handle = get_u32(&dumb, 16);
        let pitch = get_u32(&dumb, 20) as usize;
        let size = get_u64(&dumb, 24) as usize;
        let mut map = [0u8; 16];
        put_u32(&mut map, 0, handle);
        if drm_ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, map.as_mut_ptr()).is_err() {
            return None;
        }
        let ptr = unsafe {
            mmap(std::ptr::null_mut(), size, 0x1 | 0x2, 0x01, fd, get_u64(&map, 8) as i64)
        };
        if ptr as isize == -1 || ptr.is_null() {
            return None;
        }
        // Draw the arrow (ARGB, transparent elsewhere) at UI scale.
        let dw = ((CURSOR_W as f32 * scale).round() as i32).max(5).min(cw as i32);
        let dh = ((CURSOR_H as f32 * scale).round() as i32).max(8).min(ch as i32);
        for row in 0..dh {
            let srow = (row * CURSOR_H / dh).min(CURSOR_H - 1) as usize;
            for col in 0..dw {
                let scol = (col * CURSOR_W / dw).min(CURSOR_W - 1) as usize;
                let argb: u32 = match CURSOR_SHAPE[srow].as_bytes()[scol] {
                    b'X' => 0xff00_0000,
                    b'o' => 0xffff_ffff,
                    _ => continue,
                };
                unsafe {
                    std::ptr::write_unaligned(
                        (ptr as *mut u8).add(row as usize * pitch + col as usize * 4) as *mut u32,
                        argb,
                    );
                }
            }
        }
        unsafe { munmap(ptr, size) };
        // drm_mode_cursor: flags, crtc_id, x, y, width, height, handle
        let mut cur = [0u8; 28];
        put_u32(&mut cur, 0, 0x01); // DRM_MODE_CURSOR_BO
        put_u32(&mut cur, 4, crtc_id);
        put_u32(&mut cur, 16, cw as u32);
        put_u32(&mut cur, 20, ch as u32);
        put_u32(&mut cur, 24, handle);
        if drm_ioctl(fd, DRM_IOCTL_MODE_CURSOR, cur.as_mut_ptr()).is_err() {
            let mut destroy = [0u8; 4];
            put_u32(&mut destroy, 0, handle);
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, destroy.as_mut_ptr());
            return None;
        }
        Some((handle, cw as u32, ch as u32))
    }

    /// Wait for the pending flip event (bounded). Returns true
    /// when no flip is outstanding afterwards.
    fn wait_flip(&mut self, timeout_ms: i32) -> bool {
        if !self.flip_pending {
            return true;
        }
        // poll(2) via libc FFI: struct pollfd { fd, events, revents }
        #[repr(C)]
        struct PollFd {
            fd: c_int,
            events: i16,
            revents: i16,
        }
        extern "C" {
            fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        loop {
            let remain = deadline.saturating_duration_since(Instant::now());
            let mut pfd = PollFd { fd: self.fd(), events: 0x1, revents: 0 };
            let rc = unsafe { poll(&mut pfd, 1, remain.as_millis() as i32) };
            if rc <= 0 {
                return false;
            }
            let mut buf = [0u8; 64];
            let n = unsafe {
                libc_read(self.fd(), buf.as_mut_ptr(), buf.len())
            };
            if n <= 0 {
                return false;
            }
            let mut off = 0usize;
            while off + 8 <= n as usize {
                let ty = get_u32(&buf, off);
                let len = get_u32(&buf, off + 4) as usize;
                if len < 8 {
                    break;
                }
                if ty == DRM_EVENT_FLIP_COMPLETE {
                    self.flip_pending = false;
                    return true;
                }
                off += len;
            }
            if Instant::now() >= deadline {
                return false;
            }
        }
    }

    fn atomic_flip(
        &mut self,
        back: usize,
        plane_id: u32,
        fb_prop: u32,
        damage_prop: Option<u32>,
        damage: Option<Rect>,
    ) -> bool {
        let fd = self.fd();
        let mut blob_id = 0u32;
        let mut props: Vec<u32> = vec![fb_prop];
        let mut values: Vec<u64> = vec![self.buffers[back].fb_id as u64];
        if let (Some(dprop), Some(r)) = (damage_prop, damage) {
            let surf = &self.buffers[back].surface;
            let scale = surf.scale;
            let x1 = ((r.0 as f32 * scale).floor() as i32).clamp(0, surf.w as i32);
            let y1 = ((r.1 as f32 * scale).floor() as i32).clamp(0, surf.h as i32);
            let x2 = (((r.0 + r.2) as f32 * scale).ceil() as i32).clamp(0, surf.w as i32);
            let y2 = (((r.1 + r.3) as f32 * scale).ceil() as i32).clamp(0, surf.h as i32);
            if x2 > x1 && y2 > y1 {
                let mut rect = [0u8; 16];
                put_u32(&mut rect, 0, x1 as u32);
                put_u32(&mut rect, 4, y1 as u32);
                put_u32(&mut rect, 8, x2 as u32);
                put_u32(&mut rect, 12, y2 as u32);
                let mut blob = [0u8; 16];
                put_u64(&mut blob, 0, rect.as_mut_ptr() as u64);
                put_u32(&mut blob, 8, 16);
                if drm_ioctl(fd, DRM_IOCTL_MODE_CREATEPROPBLOB, blob.as_mut_ptr()).is_ok() {
                    blob_id = get_u32(&blob, 12);
                    props.push(dprop);
                    values.push(blob_id as u64);
                }
            }
        }
        let mut objs = [plane_id];
        let mut counts = [props.len() as u32];
        let mut atomic = [0u8; 56];
        put_u32(&mut atomic, 0, DRM_MODE_PAGE_FLIP_EVENT | 0x200); // EVENT|NONBLOCK
        put_u32(&mut atomic, 4, 1);
        put_u64(&mut atomic, 8, objs.as_mut_ptr() as u64);
        put_u64(&mut atomic, 16, counts.as_mut_ptr() as u64);
        put_u64(&mut atomic, 24, props.as_mut_ptr() as u64);
        put_u64(&mut atomic, 32, values.as_mut_ptr() as u64);
        let ok = drm_ioctl(fd, DRM_IOCTL_MODE_ATOMIC, atomic.as_mut_ptr()).is_ok();
        if blob_id != 0 {
            let mut destroy = [0u8; 4];
            put_u32(&mut destroy, 0, blob_id);
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROYPROPBLOB, destroy.as_mut_ptr());
        }
        ok
    }

    /// Queue a flip to `back`. On failure, degrade to direct
    /// front-buffer writes (label updated) instead of freezing.
    fn flip_to(&mut self, back: usize, damage: Option<Rect>) {
        if self.flip_broken {
            return;
        }
        if self.flip_pending && !self.wait_flip(100) {
            // Previous flip still outstanding after 100ms: the
            // driver is not completing flips. Degrade.
            self.flip_broken = true;
            self.label = "DRM/KMS (flip不可・直接描画)".to_string();
            println!("[gui] DRM page flip did not complete; direct-draw fallback");
            return;
        }
        // Atomic damage-clip commit first when available.
        if let Some((plane_id, fb_prop, damage_prop)) = self.atomic {
            if self.atomic_flip(back, plane_id, fb_prop, damage_prop, damage) {
                self.flip_pending = true;
                self.front = back;
                return;
            }
            println!("[gui] DRM atomic commit failed; legacy page flip fallback");
            self.atomic = None;
            self.label = self.label.replace(" (damage)", "");
        }
        let mut flip = [0u8; 24];
        put_u32(&mut flip, 0, self.crtc_id);
        put_u32(&mut flip, 4, self.buffers[back].fb_id);
        put_u32(&mut flip, 8, DRM_MODE_PAGE_FLIP_EVENT);
        match drm_ioctl(self.fd(), DRM_IOCTL_MODE_PAGE_FLIP, flip.as_mut_ptr()) {
            Ok(()) => {
                self.flip_pending = true;
                self.front = back;
            }
            Err(e) => {
                self.flip_broken = true;
                self.label = "DRM/KMS (flip不可・直接描画)".to_string();
                println!("[gui] DRM page flip failed ({e}); direct-draw fallback");
                // Show the back buffer we just drew via modeset.
                let mut setcrtc = [0u8; 104];
                let mut conn_list = [self.connector_id];
                put_u64(&mut setcrtc, 0, conn_list.as_mut_ptr() as u64);
                put_u32(&mut setcrtc, 8, 1);
                put_u32(&mut setcrtc, 12, self.crtc_id);
                put_u32(&mut setcrtc, 16, self.buffers[back].fb_id);
                put_u32(&mut setcrtc, 32, 1);
                setcrtc[36..104].copy_from_slice(&self.mode);
                if drm_ioctl(self.fd(), DRM_IOCTL_MODE_SETCRTC, setcrtc.as_mut_ptr()).is_ok() {
                    self.front = back;
                }
            }
        }
    }
}

fn libc_read(fd: c_int, buf: *mut u8, len: usize) -> isize {
    extern "C" {
        fn read(fd: c_int, buf: *mut u8, count: usize) -> isize;
    }
    unsafe { read(fd, buf, len) }
}

impl Drop for DrmDisplay {
    fn drop(&mut self) {
        // Restore the firmware CRTC if we saved one, hide the HW
        // cursor, then release master so fbcon can take over.
        if let Some((crtc, fb_id)) = &self.saved {
            let mut restore = *crtc;
            let mut conn_list = [self.connector_id];
            put_u64(&mut restore, 0, conn_list.as_mut_ptr() as u64);
            put_u32(&mut restore, 8, 1);
            put_u32(&mut restore, 16, *fb_id);
            let _ = drm_ioctl(self.fd(), DRM_IOCTL_MODE_SETCRTC, restore.as_mut_ptr());
        }
        if self.hw_cursor.is_some() {
            let mut cur = [0u8; 28];
            put_u32(&mut cur, 0, 0x01);
            put_u32(&mut cur, 4, self.crtc_id);
            let _ = drm_ioctl(self.fd(), DRM_IOCTL_MODE_CURSOR, cur.as_mut_ptr());
        }
        let _ = drm_ioctl(self.fd(), DRM_IOCTL_DROP_MASTER, std::ptr::null_mut());
    }
}

enum DisplayKind {
    Fb(Surface),
    Drm(Box<DrmDisplay>),
}

/// The display the GUI presents to, with per-buffer previous
/// canvas snapshots for diff presentation. DRM double buffering
/// diffs against that buffer's two-frames-old content, so a
/// partial-rect hint still diffs the full canvas there (the
/// back buffer must be a complete frame before the flip).
struct Display {
    kind: DisplayKind,
    prevs: [Vec<u32>; 2],
    back: usize,
    /// DRM: rect changed by the previous present + cursor rect.
    /// The back buffer is two frames old, so blitting the union
    /// of this frame's rect and last frame's rect (no diff scan)
    /// makes it current before the flip.
    drm_last_rect: Option<Rect>,
    drm_cursor_rect: Option<Rect>,
}

impl Display {
    fn open() -> io::Result<Display> {
        if std::env::var("YADOOS_GUI_FB").ok().as_deref() != Some("1") {
            // Prefer a DRM mode matching the firmware fb size.
            let prefer = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fb0")
                .ok()
                .and_then(|f| {
                    let mut var = [0u8; 160];
                    let rc = unsafe {
                        ioctl(f.as_raw_fd(), FBIOGET_VSCREENINFO, var.as_mut_ptr())
                    };
                    if rc < 0 {
                        None
                    } else {
                        Some((get_u32(&var, 0), get_u32(&var, 4)))
                    }
                });
            match DrmDisplay::open(prefer) {
                Ok(d) => {
                    return Ok(Display {
                        kind: DisplayKind::Drm(Box::new(d)),
                        prevs: [Vec::new(), Vec::new()],
                        back: 1,
                        drm_last_rect: None,
                        drm_cursor_rect: None,
                    });
                }
                Err(e) => {
                    println!("[gui] DRM unavailable ({e}); using /dev/fb0");
                }
            }
        } else {
            println!("[gui] YADOOS_GUI_FB=1: using /dev/fb0");
        }
        Ok(Display {
            kind: DisplayKind::Fb(Surface::open_fb()?),
            prevs: [Vec::new(), Vec::new()],
            back: 0,
            drm_last_rect: None,
            drm_cursor_rect: None,
        })
    }

    fn w(&self) -> usize {
        match &self.kind {
            DisplayKind::Fb(s) => s.w,
            DisplayKind::Drm(d) => d.buffers[0].surface.w,
        }
    }
    fn h(&self) -> usize {
        match &self.kind {
            DisplayKind::Fb(s) => s.h,
            DisplayKind::Drm(d) => d.buffers[0].surface.h,
        }
    }
    fn scale(&self) -> f32 {
        match &self.kind {
            DisplayKind::Fb(s) => s.scale,
            DisplayKind::Drm(d) => d.buffers[0].surface.scale,
        }
    }
    fn label(&self) -> &str {
        match &self.kind {
            DisplayKind::Fb(_) => "fb直接描画",
            DisplayKind::Drm(d) => &d.label,
        }
    }

    /// Present the canvas (optionally only `rect` on fb; DRM
    /// always diffs full-frame into the back buffer, then
    /// flips). Returns changed pixel count.
    fn present(&mut self, canvas: &Canvas, rect: Option<Rect>) -> usize {
        match &mut self.kind {
            DisplayKind::Fb(s) => s.present_diff(canvas, &mut self.prevs[0], rect),
            DisplayKind::Drm(d) => {
                if d.flip_broken {
                    let front = d.front;
                    return d.buffers[front]
                        .surface
                        .present_diff(canvas, &mut self.prevs[front], rect);
                }
                // The back buffer last showed the frame from two
                // presents ago. Blit the union of this frame's
                // rect, last frame's rect and the cursor rect
                // (no full-canvas diff scan: that alone cost
                // ~50ms/frame under TCG) and flip.
                let full = (0, 0, canvas.w as i32, canvas.h as i32);
                let mut r = rect.unwrap_or(full);
                if let Some(l) = self.drm_last_rect {
                    r = rect_union(r, l);
                }
                if let Some(cr) = self.drm_cursor_rect {
                    r = rect_union(r, cr);
                }
                let back = self.back;
                d.buffers[back].surface.blit_rect(canvas, r.0, r.1, r.2, r.3, 1.0);
                d.flip_to(back, Some(r));
                if !d.flip_broken {
                    self.back = back ^ 1;
                }
                self.drm_last_rect = Some(rect.unwrap_or(full));
                (r.2.max(0) as usize) * (r.3.max(0) as usize)
            }
        }
    }

    /// Full-canvas present with screensaver dimming.
    fn present_dim(&mut self, canvas: &Canvas, dim: f32) {
        match &mut self.kind {
            DisplayKind::Fb(s) => s.blit(canvas, dim),
            DisplayKind::Drm(d) => {
                let back = if d.flip_broken { d.front } else { self.back };
                d.buffers[back].surface.blit(canvas, dim);
                if !d.flip_broken {
                    d.flip_to(back, None);
                    if !d.flip_broken {
                        self.back = back ^ 1;
                    }
                }
            }
        }
        // Dimmed pixels are not the canvas: force the next
        // present to rewrite everything it must.
        for prev in &mut self.prevs {
            prev.iter_mut().for_each(|p| *p = u32::MAX);
        }
        self.drm_last_rect = None;
    }

    fn update_cursor(&mut self, canvas: &Canvas, old: Option<(i32, i32)>, new: Option<(i32, i32)>) {
        // Remember where the software cursor touched the front
        // buffer so the next flip blits over it in the back one.
        let mut cr: Option<Rect> = None;
        for pos in [old, new].into_iter().flatten() {
            let r = (pos.0 - 4, pos.1 - 4, 40, 48);
            cr = Some(match cr { Some(c) => rect_union(c, r), None => r });
        }
        if cr.is_some() {
            self.drm_cursor_rect = cr;
        }
        match &mut self.kind {
            DisplayKind::Fb(s) => s.update_cursor(canvas, old, new, 1.0),
            DisplayKind::Drm(d) => {
                if let Some((handle, cw, ch)) = d.hw_cursor {
                    // drm_mode_cursor MOVE (and BO to hide/show).
                    let mut cur = [0u8; 28];
                    match new {
                        Some((nx, ny)) => {
                            let scale = d.buffers[0].surface.scale;
                            // BO|MOVE first show, MOVE only after
                            // (some drivers reject repeated BO).
                            put_u32(&mut cur, 0, if d.hw_cursor_shown { 0x02 } else { 0x03 });
                            put_u32(&mut cur, 4, d.crtc_id);
                            put_u32(&mut cur, 8, (nx as f32 * scale).round() as i32 as u32);
                            put_u32(&mut cur, 12, (ny as f32 * scale).round() as i32 as u32);
                            put_u32(&mut cur, 16, cw);
                            put_u32(&mut cur, 20, ch);
                            put_u32(&mut cur, 24, handle);
                        }
                        None => {
                            put_u32(&mut cur, 0, 0x01);
                            put_u32(&mut cur, 4, d.crtc_id);
                        }
                    }
                    let cursor_rc = drm_ioctl(d.fd(), DRM_IOCTL_MODE_CURSOR, cur.as_mut_ptr());
                    if cursor_rc.is_ok() {
                        d.hw_cursor_shown = new.is_some();
                    }
                    if cursor_rc.is_err() {
                        // HW cursor stopped working: fall back
                        // to software for the rest of the session.
                        d.hw_cursor = None;
                        d.label = "DRM/KMS page-flip".to_string();
                        println!("[gui] HW cursor failed; software cursor fallback");
                        let front = d.front;
                        d.buffers[front].surface.update_cursor(canvas, old, new, 1.0);
                    }
                } else {
                    // Software cursor on the front (scanned-out)
                    // buffer, exactly like the fb path; the next
                    // flip overwrites it and CursorState forces
                    // a redraw after every present.
                    let front = d.front;
                    d.buffers[front].surface.update_cursor(canvas, old, new, 1.0);
                }
            }
        }
    }
}

/// Switch the VT to graphics mode so fbcon text does not overwrite the
/// GUI. Returns a handle whose drop restores text mode.
struct VtGraphics {
    file: Option<std::fs::File>,
}

impl VtGraphics {
    fn acquire() -> VtGraphics {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty0")
            .ok();
        if let Some(f) = &file {
            let rc = unsafe { ioctl(f.as_raw_fd(), KDSETMODE, KD_GRAPHICS) };
            if rc < 0 {
                eprintln!("[gui] KD_GRAPHICS failed: {} (continuing anyway)", errno());
            }
        }
        VtGraphics { file }
    }
    fn restore(&self) {
        if let Some(f) = &self.file {
            unsafe { ioctl(f.as_raw_fd(), KDSETMODE, KD_TEXT) };
        }
    }
}

impl Drop for VtGraphics {
    fn drop(&mut self) {
        self.restore();
    }
}

// --------------------------------------------------------------- canvas ----

struct Canvas {
    w: usize,
    h: usize,
    px: Vec<u32>,
    ox: i32, // pixel-orbit offset
    oy: i32,
    tx: i32, // translation (window position in windowed mode)
    ty: i32,
    /// Clip rectangle in final screen coords (window content must
    /// never paint outside its window). None = whole screen.
    clip: Option<(i32, i32, i32, i32)>,
}

impl Canvas {
    fn new(w: usize, h: usize) -> Canvas {
        Canvas {
            w,
            h,
            px: vec![BG; w * h],
            ox: 0,
            oy: 0,
            tx: 0,
            ty: 0,
            clip: None,
        }
    }

    fn set(&mut self, x: i32, y: i32, color: u32) {
        let (x, y) = (x + self.ox + self.tx, y + self.oy + self.ty);
        if let Some((cx, cy, cw, ch)) = self.clip {
            if x < cx || y < cy || x >= cx + cw || y >= cy + ch {
                return;
            }
        }
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.px[y as usize * self.w + x as usize] = color;
        }
    }

    fn fill(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        // Clip once, then fill row slices (much faster than per-pixel
        // set() under QEMU TCG; scene render is mostly big fills).
        let mut x0 = (x + self.ox + self.tx).max(0);
        let mut y0 = (y + self.oy + self.ty).max(0);
        let mut x1 = (x + w + self.ox + self.tx).min(self.w as i32);
        let mut y1 = (y + h + self.oy + self.ty).min(self.h as i32);
        if let Some((cx, cy, cw, ch)) = self.clip {
            x0 = x0.max(cx);
            y0 = y0.max(cy);
            x1 = x1.min(cx + cw);
            y1 = y1.min(cy + ch);
        }
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        for yy in y0..y1 {
            let start = yy as usize * self.w + x0 as usize;
            self.px[start..start + (x1 - x0) as usize].fill(color);
        }
    }

    /// Checkerboard dither over the whole canvas (modal dialog dim),
    /// written directly into the pixel buffer.
    fn dither(&mut self, color: u32) {
        for y in 0..self.h {
            let start = y * self.w;
            let row = &mut self.px[start..start + self.w];
            let mut x = (y + self.oy as usize) % 2;
            // Pattern parity is in logical coords; orbit offset shifts it.
            if self.ox % 2 != 0 {
                x = 1 - x;
            }
            while x < self.w {
                row[x] = color;
                x += 2;
            }
        }
    }

    fn ring(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
        for step in 0..360 {
            let a = (step as f32).to_radians();
            self.set(
                cx + (r as f32 * a.cos()).round() as i32,
                cy + (r as f32 * a.sin()).round() as i32,
                color,
            );
        }
    }

    fn line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, thick: i32, color: u32) {
        let steps = (x1 - x0).abs().max((y1 - y0).abs()).max(1);
        for i in 0..=steps {
            let x = x0 + (x1 - x0) * i / steps;
            let y = y0 + (y1 - y0) * i / steps;
            if thick <= 1 {
                self.set(x, y, color);
            } else {
                self.fill(x - thick / 2, y - thick / 2, thick, thick, color);
            }
        }
    }

    fn border(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        self.fill(x, y, w, 1, color);
        self.fill(x, y + h - 1, w, 1, color);
        self.fill(x, y, 1, h, color);
        self.fill(x + w - 1, y, 1, h, color);
    }

    /// Bold text the old way: draw twice, 1px apart.
    fn text_bold(&mut self, x: i32, y: i32, s: &str, color: u32, scale: i32) -> i32 {
        self.text(x, y, s, color, scale);
        self.text(x + 1, y, s, color, scale)
    }

    /// Draw UTF-8 text (ASCII 10x20 Share Tech Mono + 16x16 Japanese).
    /// Returns the drawn width in pixels.
    fn text(&mut self, x: i32, y: i32, s: &str, color: u32, scale: i32) -> i32 {
        if scale == 1 {
            return self.text1(x, y, s, color);
        }
        let bytes = s.as_bytes();
        let mut cx = x;
        let mut i = 0;
        while i < bytes.len() {
            let (cp, consumed) = jpfont::decode_utf8(&bytes[i..]);
            i += consumed.max(1);
            if cp < 0x80 {
                let idx = if (0x20..=0x7e).contains(&cp) {
                    (cp - 0x20) as usize
                } else {
                    0
                };
                if scale == 2 {
                    // Dedicated bold 20x40 glyphs: smooth big text,
                    // not pixel-doubled small text.
                    let glyph = &font::FONT_L[idx];
                    for (row, bits) in glyph.iter().enumerate() {
                        for col in 0..20 {
                            if bits & (1 << (19 - col)) != 0 {
                                self.set(cx + col, y + row as i32, color);
                            }
                        }
                    }
                } else {
                    let glyph = &font::FONT[idx];
                    for (row, bits) in glyph.iter().enumerate() {
                        for col in 0..10 {
                            if bits & (1 << (9 - col)) != 0 {
                                if scale == 1 {
                                    self.set(cx + col, y + row as i32, color);
                                } else {
                                    self.fill(
                                        cx + col * scale,
                                        y + row as i32 * scale,
                                        scale,
                                        scale,
                                        color,
                                    );
                                }
                            }
                        }
                    }
                }
                cx += 10 * scale;
            } else if let Some(glyph) = jpfont::glyph(cp) {
                for row in 0..16 {
                    let bits = u16::from_be_bytes([glyph[row * 2], glyph[row * 2 + 1]]);
                    for col in 0..16 {
                        if bits & (1 << (15 - col)) != 0 {
                            if scale == 1 {
                                self.set(cx + col, y + 2 + row as i32, color);
                            } else {
                                self.fill(
                                    cx + col * scale,
                                    y + (2 + row as i32) * scale,
                                    scale,
                                    scale,
                                    color,
                                );
                            }
                        }
                    }
                }
                cx += 16 * scale;
            } else {
                self.border(cx + 1, y + 2 * scale, 14 * scale, 16 * scale, color);
                cx += 16 * scale;
            }
        }
        cx - x
    }

    /// Scale-1 text: glyph rows written straight into px with
    /// the clip applied once per row span, iterating set bits
    /// only (v0.13.1 glyph cache equivalent: the bitmaps are
    /// the cache; the win is skipping per-pixel set() checks).
    fn text1(&mut self, x: i32, y: i32, s: &str, color: u32) -> i32 {
        let bytes = s.as_bytes();
        let (ox, oy) = (self.ox + self.tx, self.oy + self.ty);
        let (clip_x0, clip_y0, clip_x1, clip_y1) = match self.clip {
            Some((cx, cy, cw, ch)) => (cx, cy, cx + cw, cy + ch),
            None => (0, 0, self.w as i32, self.h as i32),
        };
        let mut cx = x;
        let mut i = 0;
        while i < bytes.len() {
            let (cp, consumed) = jpfont::decode_utf8(&bytes[i..]);
            i += consumed.max(1);
            if cp < 0x80 {
                let idx = if (0x20..=0x7e).contains(&cp) {
                    (cp - 0x20) as usize
                } else {
                    0
                };
                let glyph = &font::FONT[idx];
                for (row, &bits) in glyph.iter().enumerate() {
                    if bits == 0 {
                        continue;
                    }
                    let yy = y + row as i32 + oy;
                    if yy < clip_y0 || yy >= clip_y1 || yy < 0 || yy as usize >= self.h {
                        continue;
                    }
                    let base = yy as usize * self.w;
                    let mut b = bits;
                    while b != 0 {
                        let col = b.trailing_zeros() as i32;
                        b &= b - 1;
                        // FONT rows are MSB-first across 10 cols.
                        let xx = cx + (9 - col) + ox;
                        if xx >= clip_x0 && xx < clip_x1 && xx >= 0 && (xx as usize) < self.w {
                            self.px[base + xx as usize] = color;
                        }
                    }
                }
                cx += 10;
            } else if let Some(glyph) = jpfont::glyph(cp) {
                for row in 0..16 {
                    let bits = u16::from_be_bytes([glyph[row * 2], glyph[row * 2 + 1]]);
                    if bits == 0 {
                        continue;
                    }
                    let yy = y + 2 + row as i32 + oy;
                    if yy < clip_y0 || yy >= clip_y1 || yy < 0 || yy as usize >= self.h {
                        continue;
                    }
                    let base = yy as usize * self.w;
                    let mut b = bits;
                    while b != 0 {
                        let col = b.trailing_zeros() as i32;
                        b &= b - 1;
                        let xx = cx + (15 - col) + ox;
                        if xx >= clip_x0 && xx < clip_x1 && xx >= 0 && (xx as usize) < self.w {
                            self.px[base + xx as usize] = color;
                        }
                    }
                }
                cx += 16;
            } else {
                self.border(cx + 1, y + 2, 14, 16, color);
                cx += 16;
            }
        }
        cx - x
    }

    fn text_right(&mut self, right: i32, y: i32, s: &str, color: u32, scale: i32) {
        let w = text_width(s, scale);
        self.text(right - w, y, s, color, scale);
    }

    /// Nearest-neighbour scale-blit of a guest framebuffer into
    /// `dst`, optionally only the part covered by source-space
    /// `dirty` (v0.13.1 console path). The old code divided
    /// floats per pixel and went through set() with clip checks
    /// for the whole guest rect every frame (~9ms at 1080p on a
    /// fast host, far worse on the real machine): now column/
    /// row maps are integer, writes go straight into px rows,
    /// 1:1 is a row memcpy, and a small dirty rect (cursor
    /// blink, one window) touches only its destination span.
    fn scale_blit(&mut self, src: &[u32], sw: usize, sh: usize, dst: Rect, dirty: Option<Rect>) {
        let (dx, dy, dw, dh) = dst;
        if sw == 0 || sh == 0 || dw <= 0 || dh <= 0 || src.len() < sw * sh {
            return;
        }
        // Destination span to write (dirty mapped to dst space,
        // padded 1px for rounding), in canvas coords.
        let (mut x0, mut y0, mut x1, mut y1) = (dx, dy, dx + dw, dy + dh);
        if let Some((gx, gy, gw, gh)) = dirty {
            if gw <= 0 || gh <= 0 {
                return;
            }
            x0 = dx + (gx.max(0) as i64 * dw as i64 / sw as i64) as i32 - 1;
            y0 = dy + (gy.max(0) as i64 * dh as i64 / sh as i64) as i32 - 1;
            x1 = dx + ((gx + gw).max(0) as i64 * dw as i64 / sw as i64) as i32 + 1;
            y1 = dy + ((gy + gh).max(0) as i64 * dh as i64 / sh as i64) as i32 + 1;
            x0 = x0.max(dx);
            y0 = y0.max(dy);
            x1 = x1.min(dx + dw);
            y1 = y1.min(dy + dh);
        }
        // Apply orbit/translation/clip once.
        let (ox, oy) = (self.ox + self.tx, self.oy + self.ty);
        let mut cx0 = (x0 + ox).max(0);
        let mut cy0 = (y0 + oy).max(0);
        let mut cx1 = (x1 + ox).min(self.w as i32);
        let mut cy1 = (y1 + oy).min(self.h as i32);
        if let Some((ccx, ccy, ccw, cch)) = self.clip {
            cx0 = cx0.max(ccx);
            cy0 = cy0.max(ccy);
            cx1 = cx1.min(ccx + ccw);
            cy1 = cy1.min(ccy + cch);
        }
        if cx1 <= cx0 || cy1 <= cy0 {
            return;
        }
        if dw as usize == sw && dh as usize == sh {
            // 1:1 direct transfer.
            for yy in cy0..cy1 {
                let sy = (yy - oy - dy) as usize;
                let sx = (cx0 - ox - dx) as usize;
                let n = (cx1 - cx0) as usize;
                let dst_row = yy as usize * self.w + cx0 as usize;
                self.px[dst_row..dst_row + n]
                    .copy_from_slice(&src[sy * sw + sx..sy * sw + sx + n]);
            }
            return;
        }
        // Column map for the written span only, compressed
        // into copy/fill segments once and reused for every
        // row (near-1:1 = long memcpy segments, upscale =
        // fill segments; per-pixel gather was several times
        // slower, and re-detecting runs per row wasted the win
        // at 1.5x upscale where runs are 1-2px).
        let cols: Vec<usize> = (cx0..cx1)
            .map(|xx| {
                let rel = (xx - ox - dx).max(0) as usize;
                (rel * sw / dw as usize).min(sw - 1)
            })
            .collect();
        // (dst_off, len, src_off, is_fill)
        let mut segs: Vec<(usize, usize, usize, bool)> = Vec::new();
        let mut i = 0;
        while i < cols.len() {
            let start = i;
            if i + 1 < cols.len() && cols[i + 1] == cols[i] + 1 {
                while i + 1 < cols.len() && cols[i + 1] == cols[i] + 1 {
                    i += 1;
                }
                i += 1;
                segs.push((start, i - start, cols[start], false));
            } else if i + 1 < cols.len() && cols[i + 1] == cols[i] {
                while i + 1 < cols.len() && cols[i + 1] == cols[i] {
                    i += 1;
                }
                i += 1;
                segs.push((start, i - start, cols[start], true));
            } else {
                segs.push((start, 1, cols[start], true));
                i += 1;
            }
        }
        let mut prev_sy: Option<usize> = None;
        for yy in cy0..cy1 {
            let rel_y = (yy - oy - dy).max(0) as usize;
            let sy = (rel_y * sh / dh as usize).min(sh - 1);
            let dst_row = yy as usize * self.w + cx0 as usize;
            if prev_sy == Some(sy) && yy > cy0 {
                // Upscale row repeat: memcpy the row above.
                self.px.copy_within(dst_row - self.w..dst_row - self.w + cols.len(), dst_row);
                continue;
            }
            prev_sy = Some(sy);
            let src_row = &src[sy * sw..(sy + 1) * sw];
            let out = &mut self.px[dst_row..dst_row + cols.len()];
            for &(off, len, src_off, is_fill) in &segs {
                if is_fill {
                    out[off..off + len].fill(src_row[src_off]);
                } else {
                    out[off..off + len].copy_from_slice(&src_row[src_off..src_off + len]);
                }
            }
        }
    }

    /// Paste a cached sprite (drag window image, gauge face)
    /// at (x, y). Pixels equal to `transparent` are skipped
    /// when Some. Row memcpy when opaque.
    fn blit_sprite(&mut self, sprite: &[u32], sw: usize, sh: usize, x: i32, y: i32, transparent: Option<u32>) {
        if sw == 0 || sh == 0 || sprite.len() < sw * sh {
            return;
        }
        let (ox, oy) = (self.ox + self.tx, self.oy + self.ty);
        let mut cx0 = (x + ox).max(0);
        let mut cy0 = (y + oy).max(0);
        let mut cx1 = (x + sw as i32 + ox).min(self.w as i32);
        let mut cy1 = (y + sh as i32 + oy).min(self.h as i32);
        if let Some((ccx, ccy, ccw, cch)) = self.clip {
            cx0 = cx0.max(ccx);
            cy0 = cy0.max(ccy);
            cx1 = cx1.min(ccx + ccw);
            cy1 = cy1.min(ccy + cch);
        }
        if cx1 <= cx0 || cy1 <= cy0 {
            return;
        }
        let sx0 = (cx0 - ox - x) as usize;
        let n = (cx1 - cx0) as usize;
        for yy in cy0..cy1 {
            let sy = (yy - oy - y) as usize;
            let src = &sprite[sy * sw + sx0..sy * sw + sx0 + n];
            let dst = yy as usize * self.w + cx0 as usize;
            match transparent {
                None => self.px[dst..dst + n].copy_from_slice(src),
                Some(t) => {
                    for (i, &px) in src.iter().enumerate() {
                        if px != t {
                            self.px[dst + i] = px;
                        }
                    }
                }
            }
        }
    }

    /// Copy a canvas rectangle out as a sprite (drag capture).
    fn capture(&self, r: Rect) -> Vec<u32> {
        let (x, y, w, h) = r;
        let mut out = vec![0u32; (w.max(0) * h.max(0)) as usize];
        for yy in 0..h.max(0) {
            let sy = y + yy;
            if sy < 0 || sy as usize >= self.h {
                continue;
            }
            let sx0 = x.max(0);
            let sx1 = (x + w).min(self.w as i32);
            if sx1 <= sx0 {
                continue;
            }
            let src = sy as usize * self.w + sx0 as usize;
            let dst = yy as usize * w.max(0) as usize + (sx0 - x) as usize;
            out[dst..dst + (sx1 - sx0) as usize]
                .copy_from_slice(&self.px[src..src + (sx1 - sx0) as usize]);
        }
        out
    }

    /// Plain thin progress bar: dark grey track, light fill.
    fn bar(&mut self, x: i32, y: i32, w: i32, frac: f32) {
        let h = 10;
        self.fill(x, y, w, h, HEADER);
        self.border(x, y, w, h, PANEL_EDGE);
        let inner_w = (w - 2).max(0);
        let filled = (inner_w as f32 * frac.clamp(0.0, 1.0)).round() as i32;
        if filled > 0 {
            self.fill(x + 1, y + 1, filled, h - 2, MUTED);
        }
    }
}

fn text_width(s: &str, scale: i32) -> i32 {
    jpfont::text_width(s.as_bytes()) as i32 * scale
}

enum Input {
    Key(u16),
    KeyUp(u16),
    MouseRel(i32, i32),
    MouseAbs(i32, i32, i32, i32), // x, y, max_x, max_y
    MouseButton(bool),            // left button down/up
    MouseButtonEx(u8, bool),      // RFB mask bit (2 middle, 4 right), down
    MouseWheel(i32),              // +1 up, -1 down
}

const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const REL_WHEEL: u16 = 0x08;
const KEY_ESC: u16 = 1;
const KEY_BACKSPACE: u16 = 14;
const KEY_TAB: u16 = 15;
const KEY_E: u16 = 18;
const KEY_R: u16 = 19;
const KEY_Y: u16 = 21;
const KEY_I: u16 = 23;
const KEY_P: u16 = 25;
const KEY_ENTER: u16 = 28;
const KEY_S: u16 = 31;
const KEY_SHIFT_L: u16 = 42;
const KEY_C: u16 = 46;
const KEY_N: u16 = 49;
const KEY_SHIFT_R: u16 = 54;
const KEY_CAPS: u16 = 58;
const KEY_F2: u16 = 60;
const KEY_F9: u16 = 67;
const KEY_F11: u16 = 87;
const KEY_HOME: u16 = 102;
const KEY_UP: u16 = 103;
const KEY_PAGEUP: u16 = 104;
const KEY_LEFT: u16 = 105;
const KEY_RIGHT: u16 = 106;
const KEY_END: u16 = 107;
const KEY_DOWN: u16 = 108;
const KEY_PAGEDOWN: u16 = 109;
const KEY_DELETE: u16 = 111;
const KEY_ALT_L: u16 = 56;
const KEY_ALT_R: u16 = 100;

fn spawn_input(tx: Sender<Input>) {
    std::thread::spawn(move || {
        // Shared seen set: a reader removes its device on exit
        // (unplug), so replugging the same eventN is recognized
        // again (audit C-M6).
        let seen = std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::HashSet::<String>::new(),
        ));
        loop {
            let mut present = std::collections::HashSet::new();
            if let Ok(entries) = std::fs::read_dir("/dev/input") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.starts_with("event") {
                        continue;
                    }
                    present.insert(name.clone());
                    {
                        let mut seen = seen.lock().unwrap();
                        if seen.contains(&name) {
                            continue;
                        }
                        seen.insert(name.clone());
                    }
                    let path = entry.path();
                    let tx = tx.clone();
                    let seen = seen.clone();
                    std::thread::spawn(move || {
                        input_reader(path, tx);
                        seen.lock().unwrap().remove(&name);
                    });
                }
            }
            // Devices that vanished without the reader noticing
            // yet also leave the seen set.
            seen.lock().unwrap().retain(|n| present.contains(n));
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

fn input_reader(path: std::path::PathBuf, tx: Sender<Input>) {
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    // Absolute axis ranges (USB tablet); (0,0) means relative-only.
    let abs_range = |axis: u16| -> (i32, i32) {
        let mut info = [0i32; 6]; // value, min, max, fuzz, flat, resolution
        let rc = unsafe { ioctl(file.as_raw_fd(), EVIOCGABS + axis as u64, info.as_mut_ptr()) };
        if rc < 0 {
            (0, 0)
        } else {
            (info[1], info[2])
        }
    };
    let (min_x, max_x) = abs_range(ABS_X);
    let (min_y, max_y) = abs_range(ABS_Y);
    let has_abs = max_x > min_x && max_y > min_y;
    println!(
        "[gui] input device {} ({})",
        path.display(),
        if has_abs {
            "absolute pointer"
        } else {
            "keyboard/relative"
        }
    );

    // struct input_event: timeval(16) + type u16 + code u16 + value i32.
    let mut buf = [0u8; 24];
    let (mut abs_x, mut abs_y) = (0i32, 0i32);
    let (mut rel_x, mut rel_y) = (0i32, 0i32);
    let mut abs_dirty = false;
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            match file.read(&mut buf[filled..]) {
                Ok(0) => return,
                Ok(n) => filled += n,
                Err(_) => return,
            }
        }
        let ty = u16::from_ne_bytes(buf[16..18].try_into().unwrap());
        let code = u16::from_ne_bytes(buf[18..20].try_into().unwrap());
        let value = i32::from_ne_bytes(buf[20..24].try_into().unwrap());
        // Coalesce pointer axes until EV_SYN: X and Y arrive as
        // separate events, and emitting each one would move the
        // cursor in an L shape (crossing neighbouring menu titles
        // and switching menus by accident).
        let event = match (ty, code) {
            (EV_KEY, BTN_LEFT) => Some(Input::MouseButton(value != 0)),
            (EV_KEY, BTN_RIGHT) => Some(Input::MouseButtonEx(4, value != 0)),
            (EV_KEY, BTN_MIDDLE) => Some(Input::MouseButtonEx(2, value != 0)),
            (EV_REL, REL_WHEEL) if value != 0 => {
                Some(Input::MouseWheel(if value > 0 { 1 } else { -1 }))
            }
            (EV_KEY, _) if value == 1 => Some(Input::Key(code)),
            (EV_KEY, _) if value == 0 => Some(Input::KeyUp(code)),
            (EV_REL, REL_X) => {
                rel_x += value;
                None
            }
            (EV_REL, REL_Y) => {
                rel_y += value;
                None
            }
            (EV_ABS, ABS_X) if has_abs => {
                abs_x = value;
                abs_dirty = true;
                None
            }
            (EV_ABS, ABS_Y) if has_abs => {
                abs_y = value;
                abs_dirty = true;
                None
            }
            (0, 0) => {
                // EV_SYN / SYN_REPORT: flush coalesced pointer motion.
                if abs_dirty {
                    abs_dirty = false;
                    Some(Input::MouseAbs(
                        abs_x - min_x,
                        abs_y - min_y,
                        max_x - min_x,
                        max_y - min_y,
                    ))
                } else if rel_x != 0 || rel_y != 0 {
                    let e = Input::MouseRel(rel_x, rel_y);
                    rel_x = 0;
                    rel_y = 0;
                    Some(e)
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(event) = event {
            if tx.send(event).is_err() {
                return;
            }
        }
    }
}

fn inside(x: i32, y: i32, r: (i32, i32, i32, i32)) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

impl Canvas {
    fn panel(&mut self, x: i32, y: i32, w: i32, h: i32) {
        self.fill(x, y, w, h, PANEL);
        self.border(x, y, w, h, PANEL_EDGE);
    }

    fn disc(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
        for dy in -r..=r {
            let dx = ((r * r - dy * dy) as f64).sqrt() as i32;
            self.fill(cx - dx, cy + dy, dx * 2 + 1, 1, color);
        }
    }
}

// --------------------------------------------------- console screens ----

type Rect = (i32, i32, i32, i32);

fn truncate_px(s: &str, max_w: i32) -> String {
    if text_width(s, 1) <= max_w {
        return s.to_string();
    }
    let mut out = String::new();
    for c in s.chars() {
        let mut trial = out.clone();
        trial.push(c);
        if text_width(&trial, 1) > max_w - 10 {
            break;
        }
        out = trial;
    }
    out.push('…');
    out
}

/// Keep the tail of a string visible (text-entry buffer).
fn truncate_tail_px(s: &str, max_w: i32) -> String {
    if text_width(s, 1) <= max_w {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut start = chars.len();
    while start > 0 {
        let trial: String = chars[start - 1..].iter().collect();
        if text_width(&trial, 1) > max_w - 10 {
            break;
        }
        start -= 1;
    }
    let mut out = String::from("…");
    out.extend(&chars[start..]);
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum App {
    Host,
    Vms,
    Settings,
    Console,
    Snapshots,
    Storage,
    Network,
    Log,
    Installer,
    Backup,
    About,
}

const APPS: [App; 11] = [
    App::Host,
    App::Vms,
    App::Settings,
    App::Console,
    App::Snapshots,
    App::Storage,
    App::Network,
    App::Log,
    App::Installer,
    App::Backup,
    App::About,
];

impl App {
    fn title(&self) -> &'static str {
        match self {
            App::Host => "ホスト概要",
            App::Vms => "仮想マシン",
            App::Settings => "VM設定",
            App::Console => "コンソール",
            App::Snapshots => "スナップショット",
            App::Storage => "ストレージ",
            App::Network => "ネットワーク",
            App::Log => "ログ",
            App::Installer => "インストーラー",
            App::Backup => "バックアップ/運用",
            App::About => "バージョン情報",
        }
    }
    fn code(&self) -> &'static str {
        match self {
            App::Host => "HO",
            App::Vms => "VM",
            App::Settings => "SE",
            App::Console => "CO",
            App::Snapshots => "SN",
            App::Storage => "ST",
            App::Network => "NE",
            App::Log => "LO",
            App::Installer => "IN",
            App::Backup => "BK",
            App::About => "AB",
        }
    }
    fn key(&self) -> &'static str {
        match self {
            App::Host => "host",
            App::Vms => "vms",
            App::Settings => "settings",
            App::Console => "console",
            App::Snapshots => "snapshots",
            App::Storage => "storage",
            App::Network => "network",
            App::Log => "log",
            App::Installer => "installer",
            App::Backup => "backup",
            App::About => "about",
        }
    }
    fn from_key(s: &str) -> Option<App> {
        APPS.iter().copied().find(|a| a.key() == s)
    }
    /// Default window rectangle on a 1280x800 desktop, clamped to
    /// smaller screens by the caller.
    fn default_rect(&self) -> Rect {
        match self {
            App::Host => (140, 30, 660, 440),
            App::Vms => (150, 150, 660, 540),
            App::Settings => (250, 54, 820, 650),
            App::Console => (300, 90, 820, 600),
            App::Snapshots => (330, 120, 760, 500),
            App::Storage => (260, 60, 820, 640),
            App::Network => (320, 110, 760, 520),
            App::Log => (280, 100, 840, 560),
            App::Installer => (290, 80, 800, 600),
            App::Backup => (240, 50, 840, 640),
            App::About => (340, 80, 680, 600),
        }
    }
}

#[derive(Clone)]
struct Win {
    app: App,
    rect: Rect,
    restore: Rect,
    minimized: bool,
    maximized: bool,
}

const TASKBAR_H: i32 = 44;
const TITLE_H: i32 = 34;

/// UI scale for a framebuffer size. Common modes render native
/// 1:1 (fast present, crisp text); small firmware GOP modes lay
/// out slightly larger and scale down so gauges/layout survive,
/// huge modes scale up a little.
fn ui_scale(fb_w: i32, fb_h: i32) -> f32 {
    let _ = fb_w;
    // v0.5.8: native 1:1 for the common real-hardware modes
    // (720..=1200 tall: 1366x768, 1280x800, 1920x1080). The
    // v0.5.6/0.5.7 scaled blit ran a float bilinear over every
    // output pixel with byte-wise framebuffer writes; on the
    // NS100Ti (efifb, no write-combining guarantee) that made
    // the whole desktop feel heavy, and the gauge cluster
    // repainted ~290k scaled pixels every frame. At 1:1 the
    // present path is row memcpy of changed spans only.
    // Below 720 the logical height is fb_h*4/3 clamped to
    // [640, 960] (800x600 -> 1067x800 @75%, near-native and
    // sharp); above 1200 scale grows to the 1.3 cap so text
    // does not turn microscopic on 1440p/4K.
    if (720..=1200).contains(&fb_h) {
        return 1.0;
    }
    if fb_h > 1200 {
        return (fb_h as f32 / 1200.0).clamp(1.0, 1.3);
    }
    let logical_h = ((fb_h as f32 * 4.0 / 3.0).clamp(640.0, 960.0)).max(fb_h as f32 / 1.3);
    (fb_h as f32 / logical_h).clamp(0.5, 1.3)
}

/// Logical canvas size for a framebuffer size.
fn logical_size(fb_w: i32, fb_h: i32) -> (i32, i32) {
    let scale = ui_scale(fb_w, fb_h);
    (
        ((fb_w as f32 / scale).round() as i32).max(320),
        ((fb_h as f32 / scale).round() as i32).max(240),
    )
}

fn clamp_rect(r: Rect, screen: (i32, i32)) -> Rect {
    let (sw, sh) = (screen.0.max(1), screen.1.max(1));
    let avail_h = (sh - TASKBAR_H).max(1);
    let w = r.2.clamp(420.min(sw), sw);
    let h = r.3.clamp(300.min(avail_h), avail_h);
    // Position clamped by size: the whole window (including
    // title-bar buttons) stays reachable at 640x480.
    let x = r.0.clamp(0, (sw - w).max(0));
    let y = r.1.clamp(0, (avail_h - h).max(0));
    (x, y, w, h)
}

/// Start-menu geometry shared by render + click ownership;
/// shrinks item height so all entries fit 640x480.
fn start_menu_rect(screen: (i32, i32)) -> (Rect, i32) {
    let (sw, sh) = screen;
    let header_h = 52;
    let items = APPS.len() as i32 + 3;
    let avail = (sh - TASKBAR_H - 16).max(120);
    let item_h = ((avail - header_h - 12) / items).clamp(24, 38);
    let h = header_h + items * item_h + 12;
    let w = 320.min((sw - 16).max(200));
    ((8, (sh - TASKBAR_H - h - 8).max(0), w, h), item_h)
}

/// Which layer a clickable region belongs to. Clicks only reach the
/// topmost layer covering the point, so occluded windows and desktop
/// icons never receive clicks through a window above them.
#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Desktop,
    Window(App),
    Taskbar,
    StartMenu,
    Modal,
}

#[derive(Clone)]
struct Btn {
    rect: Rect,
    action: Action,
    enabled: bool,
    owner: Owner,
}

#[derive(Clone, PartialEq)]
enum VmOp {
    Toggle,
    Reset,
    ForceStop,
    PauseResume,
}

#[derive(Clone, PartialEq)]
enum Action {
    SelectVm(u32),
    VmOp(VmOp),
    OpenSettings,
    CreateVm,
    RegenPin,
    AskReboot,
    AskShutdown,
    AskDeleteVm,
    ConfirmYes,
    ConfirmNo,
    SelectDisk(String),
    ToggleMigrate,
    ToggleAck,
    AskInstall,
    EditRow(usize, i32),
    SaveEdit,
    CancelEdit,
    WizardStep(usize),
    WizardBack,
    WizardNext,
    OpenApp(App),
    DesktopIcon(App),
    CloseWindow(App),
    MinimizeWindow(App),
    MaximizeWindow(App),
    TaskbarApp(App),
    ToggleStart,
    ConsoleKey(&'static str),
    ConsoleTextFocus,
    ConsoleRefresh,
    ConsoleGrab,
    ConsoleReconnect,
    ConsoleFullscreen,
    SelectSnapshot(String),
    CreateSnapshot,
    AskSnapshotRollback,
    AskSnapshotDelete,
    RefreshSnapshots,
    LogScroll(i32),
    DhcpRenew,
    NetDiag,
    BridgeCreateUplink,
    BridgeCreateInternal,
    BridgeDelete(String),
    BridgeConfirm,
    BridgeRevert,
    NicRoleCycle(String),
    CreateFloppy(u32),
    AttachLatestFloppy,
    AskRollbackOs,
    ToggleMeters,
    RamAck,
    OpsTab(usize),
    SelectBackup(String),
    BackupSelectedVm,
    BackupAll,
    BackupConfigOnly,
    AskRestoreBackup(bool),
    AskDeleteBackup,
    SelectHistory(String),
    AskRestoreHistory,
    TokenCreateRead,
    TokenCreateRw,
    SelectToken(String),
    AskRevokeToken,
    CdCycle(usize),
    DiskGrowSelected,
    VirtioDownload,
    SelectAccount(String),
    AccountCreateAdmin,
    AccountToggle,
    AccountCycleRole,
    AccountRegenPassword,
    AccountRegenVnc,
    AskDeleteAccount,
    AskResetAccounts,
    // v0.12.0 operations (setup / external backup / notify / history).
    DiagBundleSave,
    NotifyTestSend,
    ExtBackupRun,
    ExtBackupRunConfigured,
    ExtBackupSelect(String),
    SetupAckTcg,
    OpenInstallerMigrate,
    Ops2Refresh,
    HistoryRange(usize),
    // v0.13.0 storage pools / peers / migration / replication.
    StorageTab(usize),
    PoolSelect(String),
    PoolRefresh,
    PoolRemount,
    PoolMode(usize),
    PoolToggleDisk(String),
    PoolKindCycle,
    AskPoolCreate,
    AskPoolAdd,
    FormFocus(FormField),
    ListScroll(u8, i32),
    PeerSelect(String),
    PeerSubTab(usize),
    PeerCycle(i32),
    PeerCheck,
    AskDeletePeer,
    PeerRegister,
    PeerVmCycle(i32),
    AskStartMigration,
    MigrationCancel,
    ReplicaNow,
    ReplicaIntervalCycle,
    ReplicaAdd,
    ReplicaSelect(u32, String),
    ReplicaDelete,
    AskClearMigrated,
}

/// Text fields outside the VM editor (pool / peer forms). Values
/// live in Ui; typing mutates them directly, validation happens
/// on submit. The peer token field is always masked on screen.
#[derive(Clone, Copy, Debug, PartialEq)]
enum FormField {
    PoolId,
    PoolName,
    PoolConfirm,
    PeerId,
    PeerName,
    PeerAddress,
    PeerToken,
}

impl FormField {
    fn app(&self) -> App {
        match self {
            FormField::PoolId | FormField::PoolName | FormField::PoolConfirm => App::Storage,
            _ => App::Backup,
        }
    }
    fn max_chars(&self) -> usize {
        match self {
            FormField::PoolId => 24,
            FormField::PoolName | FormField::PeerName => 48,
            FormField::PoolConfirm => 40,
            FormField::PeerId => 32,
            FormField::PeerAddress => 120,
            FormField::PeerToken => 80,
        }
    }
    fn masked(&self) -> bool {
        matches!(self, FormField::PeerToken)
    }
    fn next(&self) -> FormField {
        match self {
            FormField::PoolId => FormField::PoolName,
            FormField::PoolName => FormField::PoolConfirm,
            FormField::PoolConfirm => FormField::PoolId,
            FormField::PeerId => FormField::PeerName,
            FormField::PeerName => FormField::PeerAddress,
            FormField::PeerAddress => FormField::PeerToken,
            FormField::PeerToken => FormField::PeerId,
        }
    }
}

#[derive(Clone, PartialEq)]
enum Confirm {
    Reboot,
    Shutdown,
    Install,
    DeleteVm(u32),
    SnapshotRollback(u32, String),
    SnapshotDelete(u32, String),
    RollbackOs,
    RestoreBackup(String, bool),
    DeleteBackup(String),
    RestoreHistory(String),
    RevokeToken(String),
    DeleteAccount(String),
    ResetAccounts,
    // v0.13.0: destructive pool format (typed FORMAT <id> is the
    // first confirmation, this modal is the second), peer
    // deletion, live migration start, migrated-mark clearing.
    PoolCreate,
    PoolAdd,
    DeletePeer(String),
    StartMigration(u32, String),
    ClearMigrated(u32),
}

struct Snap {
    statuses: Vec<crate::vm::VmStatus>,
    host: crate::vm::HostInfo,
    ip: String,
    pin: String,
    slot: String,
    fingerprint: String,
    disks: Vec<crate::installer::DiskInfo>,
    install: crate::installer::InstallStatus,
    update: crate::update::UpdateStatus,
    log: Vec<String>,
}

impl Snap {
    fn take(need_disks: bool, need_log: bool) -> Snap {
        Snap {
            statuses: crate::vm::statuses(),
            host: crate::vm::host_info(),
            ip: crate::state::shared()
                .ip
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "-".into()),
            pin: crate::web::pin(),
            slot: crate::update::status_cached().booted_slot,
            fingerprint: crate::tls::fingerprint(),
            disks: if need_disks {
                crate::installer::list_disks()
            } else {
                Vec::new()
            },
            install: crate::installer::status(),
            update: crate::update::status_cached(),
            // Cloning the whole log Vec<String> twice a second
            // was pure waste when the Log app is closed.
            log: if need_log {
                crate::state::shared().log.lock().unwrap().clone()
            } else {
                Vec::new()
            },
        }
    }
    fn signature(&self) -> u64 {
        // FNV-1a over the same fields the old String signature
        // used, allocation-free (called every snapshot).
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |v: u64| {
            h ^= v;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        for s in &self.statuses {
            mix(s.def.id as u64);
            for b in s.def.name.bytes() {
                mix(b as u64);
            }
            mix(s.running as u64);
            mix(s.def.vcpu as u64);
            mix(s.def.ram_mib as u64);
            mix(s.def.autostart as u64);
            for b in s
                .def
                .migrated_to
                .bytes()
                .chain(s.def.pool.bytes())
                .chain(s.def.video.bytes())
            {
                mix(b as u64);
            }
            mix(s.def.spice_enabled as u64);
        }
        mix((self.host.load1 * 10.0) as u64);
        mix(self.host.mem_available_mib / 32);
        for b in self.ip.bytes().chain(self.pin.bytes()) {
            mix(b as u64);
        }
        for b in self.install.phase.bytes() {
            mix(b as u64);
        }
        mix(self.install.percent as u64);
        mix(crate::state::shared().log.lock().unwrap().len() as u64);
        for b in self.update.last_result.bytes() {
            mix(b as u64);
        }
        h
    }
    fn is_running(&self, id: u32) -> bool {
        self.statuses.iter().any(|s| s.def.id == id && s.running)
    }
    fn status_of(&self, id: u32) -> Option<&crate::vm::VmStatus> {
        self.statuses.iter().find(|s| s.def.id == id)
    }
}

// ------------------------------------------- window geometry file ----

fn geometry_path() -> std::path::PathBuf {
    crate::vm::data_dir().join("gui-windows.conf")
}

/// Serialize open windows (z-order = line order) for persistence on
/// the data partition: `app=x,y,w,h,minimized,maximized`.
fn serialize_windows(windows: &[Win], meters_on: bool) -> String {
    let mut out = String::from("# YadoOS console desktop window geometry\n");
    out.push_str(&format!("meters={}\n", meters_on as u8));
    for w in windows {
        out.push_str(&format!(
            "{}={},{},{},{},{},{}\n",
            w.app.key(),
            w.rect.0,
            w.rect.1,
            w.rect.2,
            w.rect.3,
            w.minimized as u8,
            w.maximized as u8
        ));
    }
    out
}

fn parse_windows(text: &str, screen: (i32, i32)) -> Vec<Win> {
    let mut out: Vec<Win> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        let Some(app) = App::from_key(key.trim()) else {
            continue;
        };
        if out.iter().any(|w| w.app == app) {
            continue;
        }
        // Strict: exactly 6 integer fields, flags 0/1. A
        // malformed line is skipped whole, never field-shifted.
        let parts: Vec<&str> = rest.split(',').collect();
        if parts.len() != 6 {
            continue;
        }
        let mut nums = Vec::new();
        let mut valid = true;
        for part in parts {
            match part.trim().parse::<i32>() {
                Ok(v) => nums.push(v),
                Err(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid || !(0..=1).contains(&nums[4]) || !(0..=1).contains(&nums[5]) {
            continue;
        }
        let rect = clamp_rect((nums[0], nums[1], nums[2], nums[3]), screen);
        out.push(Win {
            app,
            rect,
            restore: rect,
            minimized: nums.get(4).copied().unwrap_or(0) != 0,
            maximized: nums.get(5).copied().unwrap_or(0) != 0,
        });
    }
    out
}

fn save_windows(windows: &[Win], meters_on: bool) {
    let path = geometry_path();
    static SAVE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SAVE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("conf.tmp-{}-{n}", std::process::id()));
    if std::fs::write(&tmp, serialize_windows(windows, meters_on)).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
        crate::sys::sync_disks();
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn load_meters_on() -> bool {
    // Default on; only an explicit meters=0 turns the cluster off.
    std::fs::read_to_string(geometry_path())
        .map(|text| !text.lines().any(|l| l.trim() == "meters=0"))
        .unwrap_or(true)
}

fn load_windows(screen: (i32, i32)) -> Vec<Win> {
    if let Ok(text) = std::fs::read_to_string(geometry_path()) {
        let wins = parse_windows(&text, screen);
        if !wins.is_empty() {
            return wins;
        }
    }
    // First boot desktop: host summary behind, VM list focused.
    [App::Host, App::Vms]
        .iter()
        .map(|app| {
            let rect = clamp_rect(app.default_rect(), screen);
            Win {
                app: *app,
                rect,
                restore: rect,
                minimized: false,
                maximized: false,
            }
        })
        .collect()
}

// ------------------------------------------------------- VM editor ----

#[derive(Clone, PartialEq)]
enum FieldId {
    Id,
    Name,
    GuestOs,
    Arch,
    Sockets,
    Cores,
    Threads,
    CpuModel,
    Machine,
    NestedVirt,
    HvEnlighten,
    Ram,
    Balloon,
    DiskSize(usize),
    DiskBus(usize),
    DiskCache(usize),
    DiskDiscard(usize),
    DiskBoot(usize),
    DiskSource(usize),
    DiskSourceMode(usize),
    DiskReadonly(usize),
    DiskAdd,
    DiskRemove,
    Cdrom(usize),
    NicModel(usize),
    NicMac(usize),
    NicConnected(usize),
    NicMode(usize),
    NicBridge(usize),
    NicVlan(usize),
    NicForwards(usize),
    NicAdd,
    NicRemove,
    Video,
    Vram,
    Vnc,
    VncExternal,
    VncBind,
    VncPassword,
    Pool,
    Spice,
    SpiceExternal,
    SpicePassword,
    MigratedClear,
    Sound,
    AudioBackend,
    AudioDevice,
    Usb,
    UsbPassthrough,
    PciAddr(usize),
    PciRomfile(usize),
    PciXvga(usize),
    PciAcsAck,
    SerialBackend(usize),
    SerialTarget(usize),
    SerialAdd,
    SerialRemove,
    FloppyImage(usize),
    FloppyWp(usize),
    FloppyAdd,
    FloppyRemove,
    Rtc,
    Hpet,
    Firmware,
    BootOrder,
    BootMenu,
    BootDelay,
    Autostart,
    AutostartOrder,
    AutostartDelay,
    LowLatency,
    LowLatencyPreset,
    CpuPin,
    Sched,
    MemPrealloc,
    Hugepages,
    IoThread,
    VhostNet,
    DiskAio,
    Watchdog,
    WatchdogRetries,
    WatchdogBackoff,
    WatchdogHealth,
    WatchdogHealthPort,
    Wol,
    TownsRom,
    RetroCart,
    SecureBoot,
    Tpm,
    FwEnabled(usize),
    FwDirection(usize),
    FwAction(usize),
    FwProto(usize),
    FwSrc(usize),
    FwDst(usize),
    FwPort(usize),
    FwNote(usize),
    FwDelete(usize),
    FwAdd,
    Kernel,
    Initrd,
    KernelAppend,
    Icount,
    Parallel,
    Notes,
    WizardPreset,
    WizardMediaKind,
    WizardMedia,
    WizardStartAfter,
    WizardAdvanced,
    WizardBackToSteps,
    WizardGoto(usize),
    Save,
    Cancel,
}

#[derive(Clone, Copy, PartialEq)]
enum RowKind {
    Text,
    Cycle,
    Stepper,
    Toggle,
    Action,
}

enum Row {
    Section(String),
    Field {
        field: FieldId,
        label: String,
        value: String,
        kind: RowKind,
    },
}

impl Row {
    fn field(&self) -> Option<&FieldId> {
        match self {
            Row::Field { field, .. } => Some(field),
            Row::Section(_) => None,
        }
    }
}

struct TextEdit {
    buffer: String,
    field: FieldId,
}

const GUEST_OS: [&str; 9] = [
    "other", "linux", "windows", "freebsd", "sabaos", "tokios", "rust-os", "dos", "fmtowns",
];
const CPU_MODELS: [&str; 11] = [
    "auto",
    "host",
    "qemu64",
    "Nehalem",
    "SandyBridge",
    "Haswell",
    "486",
    "pentium",
    "pentium2",
    "pentium3",
    "qemu32",
];
const DISK_BUSES: [&str; 5] = ["virtio", "ide", "sata", "scsi", "none"];
const DISK_CACHES: [&str; 4] = ["none", "writeback", "writethrough", "unsafe"];
const NIC_MODELS: [&str; 11] = [
    "virtio", "e1000", "rtl8139", "ne2k_isa", "ne2k_pci", "sungem", "sunhme", "lance", "pcnet",
    "onboard", "none",
];
const VIDEO_MODELS: [&str; 5] = ["std", "virtio", "cirrus", "qxl", "none"];
const SOUND_MODELS: [&str; 4] = ["none", "hda", "ac97", "sb16"];
const USB_MODELS: [&str; 4] = ["none", "uhci", "ehci", "xhci"];
const RTC_BASES: [&str; 2] = ["utc", "localtime"];
const FIRMWARES: [&str; 2] = ["bios", "uefi"];
const BOOT_ORDERS: [&str; 10] = [
    "cdrom,floppy,disk",
    "disk,cdrom,network",
    "cdrom,disk,network",
    "floppy,disk,cdrom",
    "disk,floppy,cdrom",
    "disk,cdrom",
    "cdrom,disk",
    "floppy,disk",
    "disk",
    "network,disk",
];
const SERIAL_BACKENDS: [&str; 7] = [
    "none",
    "device",
    "tcp-listen",
    "tcp-connect",
    "file",
    "pty",
    "null",
];
const AUDIO_BACKENDS: [&str; 3] = ["none", "host", "device"];

fn serial_backend_label(v: &str) -> String {
    match v {
        "none" => "なし".into(),
        "device" => "ホストデバイス".into(),
        "tcp-listen" => "TCP待ち受け".into(),
        "tcp-connect" => "TCP接続".into(),
        "file" => "ファイルログ".into(),
        "pty" => "PTY".into(),
        "null" => "null".into(),
        other => other.to_string(),
    }
}

fn audio_backend_label(v: &str) -> String {
    match v {
        "none" => "なし（破棄）".into(),
        "host" => "ホスト出力（ALSA既定）".into(),
        "device" => "ALSAデバイス指定".into(),
        other => other.to_string(),
    }
}

fn guest_os_label(v: &str) -> String {
    match v {
        "other" => "その他 (other)".into(),
        "linux" => "Linux".into(),
        "windows" => "Windows".into(),
        "freebsd" => "FreeBSD".into(),
        "sabaos" => "SabaOS".into(),
        "tokios" => "TokiOS".into(),
        "rust-os" => "rust-os".into(),
        "dos" => "DOS（レガシー）".into(),
        "fmtowns" => "FM TOWNS".into(),
        other => other.to_string(),
    }
}

fn on_off(on: bool) -> &'static str {
    if on {
        "有効"
    } else {
        "無効"
    }
}

/// ROM-zip row (towns_rom, reused for the retro machines in
/// v0.12.0): label/value follow the selected arch.
fn rom_row_label(arch: &str) -> String {
    if crate::retro::is_retro_arch(arch) {
        format!("{} ROM zip", retro_short_label(arch))
    } else {
        "FM TOWNS ROM".into()
    }
}

fn rom_row_value(def: &crate::vm::VmDef) -> String {
    if !def.towns_rom.is_empty() {
        return def.towns_rom.clone();
    }
    match crate::retro::spec_for_arch(&def.arch) {
        Some(spec) if spec.rom_optional => {
            "（未設定：ROMなしで起動可。実機ROM zipで精度向上）".into()
        }
        Some(_) => "（未設定・必須）Web GUI「イメージ」へROM zipをアップロード".into(),
        None => "（未設定）Web GUI「イメージ」へROM zipをアップロード".into(),
    }
}

fn cart_row_label(arch: &str) -> String {
    match arch {
        "msx" => "カートリッジ (cart1)".into(),
        _ => format!("{} 起動メディア", retro_short_label(arch)),
    }
}

fn cart_row_value(def: &crate::vm::VmDef) -> String {
    if !def.retro_cart.is_empty() {
        return def.retro_cart.clone();
    }
    match crate::retro::spec_for_arch(&def.arch) {
        Some(spec) => {
            let exts: Vec<&str> = spec
                .media
                .iter()
                .flat_map(|m| m.extensions.iter().copied())
                .collect();
            format!("（なし）対応: {}", exts.join(" "))
        }
        None => "（なし）".into(),
    }
}

fn pool_row_value(def: &crate::vm::VmDef) -> String {
    if def.pool.is_empty() || def.pool == crate::pool::DEFAULT_POOL_ID {
        return "既定プール（データパーティション）".into();
    }
    match crate::settings::get()
        .pools
        .iter()
        .find(|p| p.id == def.pool)
    {
        Some(pool) => format!(
            "{}（{} / {}）",
            pool.name,
            pool.id,
            if pool.kind == "mirror" {
                "mirror"
            } else {
                "single"
            }
        ),
        None => format!("{}（未登録プール：保存できません）", def.pool),
    }
}

/// Build the editor rows from the working copy. Selectable-row order
/// is deterministic (integration tests drive the keyboard):
/// name, guest OS, sockets, cores, threads, CPU model, RAM, balloon,
/// per-disk size/bus/cache/TRIM/boot + add/remove, CD/DVD 1-2,
/// per-NIC model/MAC/connected/forwards + add/remove, video/VRAM/VNC,
/// sound/USB/RTC/HPET, firmware/boot order/boot menu/boot delay,
/// autostart/order/delay, notes, save, cancel. Creation inserts the
/// VM ID stepper before the name.
fn build_rows(def: &crate::vm::VmDef, is_new: bool) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    macro_rules! sec {
        ($t:expr) => {
            rows.push(Row::Section($t.to_string()))
        };
    }
    macro_rules! fld {
        ($f:expr, $l:expr, $v:expr, $k:expr) => {
            rows.push(Row::Field {
                field: $f,
                label: $l,
                value: $v,
                kind: $k,
            })
        };
    }
    sec!("一般");
    if is_new {
        fld!(
            FieldId::Id,
            "VM ID".into(),
            format!("{}", def.id),
            RowKind::Stepper
        );
    }
    fld!(
        FieldId::Name,
        "VM名".into(),
        def.name.clone(),
        RowKind::Text
    );
    fld!(
        FieldId::GuestOs,
        "ゲストOS".into(),
        guest_os_label(&def.guest_os),
        RowKind::Cycle
    );
    fld!(
        FieldId::Arch,
        "アーキテクチャ".into(),
        format!(
            "{}{}",
            crate::vm::arch_label(&def.arch),
            arch_engine_suffix(&def.arch)
        ),
        RowKind::Cycle
    );
    fld!(
        FieldId::TownsRom,
        rom_row_label(&def.arch),
        rom_row_value(def),
        RowKind::Cycle
    );
    if crate::retro::is_retro_arch(&def.arch) {
        fld!(
            FieldId::RetroCart,
            cart_row_label(&def.arch),
            cart_row_value(def),
            RowKind::Cycle
        );
        if let Some(spec) = crate::retro::spec_for_arch(&def.arch) {
            sec!(truncate_px(&format!("{}: {}", spec.label, spec.note), 760));
            sec!(truncate_px(spec.rom_hint, 760));
        }
    }
    if is_new {
        fld!(
            FieldId::WizardBackToSteps,
            "作成ウィザード".into(),
            "ステップ形式に戻る".into(),
            RowKind::Action
        );
    }
    sec!("CPU");
    fld!(
        FieldId::Sockets,
        "CPUソケット".into(),
        format!("{}", def.sockets),
        RowKind::Stepper
    );
    fld!(
        FieldId::Cores,
        "コア/ソケット".into(),
        format!("{}", def.cores),
        RowKind::Stepper
    );
    fld!(
        FieldId::Threads,
        "スレッド/コア".into(),
        format!("{}", def.threads),
        RowKind::Stepper
    );
    fld!(
        FieldId::CpuModel,
        "CPUモデル".into(),
        def.cpu_model.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::Machine,
        "マシンタイプ".into(),
        match def.machine.as_str() {
            "q35" => "q35（GPUパススルー向け）".into(),
            "fmtowns" => "fmtowns（FM TOWNS / MAME）".into(),
            "pc98" => "pc98（PC-98 / DOSBox-X）".into(),
            "x68000" => "x68000（X68000 / MAME）".into(),
            "msx" => "msx（MSX2 / MAME）".into(),
            _ => "pc (i440FX)".into(),
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::NestedVirt,
        "ゲスト内仮想化 (VT-x/AMD-V)".into(),
        on_off(def.nested_virt).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::HvEnlighten,
        "Hyper-V拡張 (hv_*)".into(),
        def.hv_enlighten.clone(),
        RowKind::Cycle
    );
    sec!("メモリ");
    fld!(
        FieldId::Ram,
        "メモリ".into(),
        format!("{} MiB", def.ram_mib),
        RowKind::Stepper
    );
    fld!(
        FieldId::Balloon,
        "バルーン".into(),
        on_off(def.balloon).into(),
        RowKind::Toggle
    );
    sec!("ハードディスク");
    for (i, disk) in def.disks.iter().enumerate() {
        fld!(
            FieldId::DiskSize(i),
            format!("ディスク{} 容量", i + 1),
            format!("{} GiB", disk.size_gib),
            RowKind::Stepper
        );
        fld!(
            FieldId::DiskBus(i),
            format!("ディスク{} バス", i + 1),
            disk.bus.clone(),
            RowKind::Cycle
        );
        fld!(
            FieldId::DiskCache(i),
            format!("ディスク{} キャッシュ", i + 1),
            disk.cache.clone(),
            RowKind::Cycle
        );
        fld!(
            FieldId::DiskDiscard(i),
            format!("ディスク{} TRIM (discard)", i + 1),
            on_off(disk.discard).into(),
            RowKind::Toggle
        );
        fld!(
            FieldId::DiskBoot(i),
            format!("ディスク{} ブートディスク", i + 1),
            if def.boot_disk as usize == i {
                "[*] はい".into()
            } else {
                "[ ] いいえ".into()
            },
            RowKind::Toggle
        );
        fld!(
            FieldId::DiskSource(i),
            format!("ディスク{} 接続イメージ (.img等)", i + 1),
            if disk.source.is_empty() {
                "（なし：VM専用ディスク）".into()
            } else {
                disk.source.clone()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::DiskSourceMode(i),
            format!("ディスク{} イメージの扱い", i + 1),
            if disk.copy_source {
                "コピーしてVM専用にする（元は保持）".into()
            } else {
                "そのまま接続".into()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::DiskReadonly(i),
            format!("ディスク{} 読み取り専用で接続", i + 1),
            on_off(disk.readonly).into(),
            RowKind::Toggle
        );
    }
    fld!(
        FieldId::DiskAdd,
        "ディスク追加".into(),
        format!("現在 {} 台（最大8台）", def.disks.len()),
        RowKind::Action
    );
    fld!(
        FieldId::DiskRemove,
        "ディスク削除（最後）".into(),
        "最後のディスクを削除".into(),
        RowKind::Action
    );
    sec!("CD/DVD（.imgは通常起動しません）");
    for i in 0..2 {
        let iso = def.cdroms.get(i).cloned().unwrap_or_default();
        fld!(
            FieldId::Cdrom(i),
            format!("CD/DVD{} イメージ", i + 1),
            if iso.is_empty() {
                "（なし）".into()
            } else {
                iso
            },
            RowKind::Cycle
        );
    }
    sec!("ネットワーク");
    for (i, nic) in def.nics.iter().enumerate() {
        fld!(
            FieldId::NicModel(i),
            format!("NIC{} モデル", i + 1),
            nic.model.clone(),
            RowKind::Cycle
        );
        fld!(
            FieldId::NicMac(i),
            format!("NIC{} MACアドレス", i + 1),
            if nic.mac.is_empty() {
                format!("{}（自動）", def.mac_for(i))
            } else {
                nic.mac.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::NicConnected(i),
            format!("NIC{} 接続", i + 1),
            if nic.connected {
                "接続".into()
            } else {
                "切断".into()
            },
            RowKind::Toggle
        );
        fld!(
            FieldId::NicMode(i),
            format!("NIC{} 接続方式", i + 1),
            if nic.mode == "bridge" {
                "ブリッジ（LAN直接）".into()
            } else {
                "NAT".into()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::NicBridge(i),
            format!("NIC{} ブリッジ名", i + 1),
            if nic.bridge.is_empty() {
                "vmbr0".into()
            } else {
                nic.bridge.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::NicVlan(i),
            format!("NIC{} VLAN ID (0=なし)", i + 1),
            format!("{}", nic.vlan),
            RowKind::Stepper
        );
        let forwards = crate::vm::render_forwards(&nic.forwards);
        fld!(
            FieldId::NicForwards(i),
            format!("NIC{} ポート転送", i + 1),
            if forwards.is_empty() {
                "（なし）".into()
            } else {
                forwards
            },
            RowKind::Text
        );
    }
    fld!(
        FieldId::NicAdd,
        "NIC追加".into(),
        format!("現在 {} 個（最大4個）", def.nics.len()),
        RowKind::Action
    );
    fld!(
        FieldId::NicRemove,
        "NIC削除（最後）".into(),
        "最後のNICを削除".into(),
        RowKind::Action
    );
    sec!("ビデオ");
    fld!(
        FieldId::Video,
        "ビデオ".into(),
        if def.video == "qxl" {
            "qxl（SPICE向け・x86_64/i386のみ）".into()
        } else {
            def.video.clone()
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::Vram,
        "VRAM".into(),
        format!("{} MiB", def.vram_mib),
        RowKind::Stepper
    );
    fld!(
        FieldId::Vnc,
        "VNC".into(),
        if def.vnc_enabled {
            format!("有効（ポート {}）", def.vnc_port())
        } else {
            "無効".into()
        },
        RowKind::Toggle
    );
    fld!(
        FieldId::VncExternal,
        "外部VNCを許可 (LAN)".into(),
        if def.vnc_external {
            "許可（専用パスワード、LAN内のみ）".into()
        } else {
            "不許可（localhostのみ）".into()
        },
        RowKind::Toggle
    );
    fld!(
        FieldId::VncBind,
        "外部VNCの待ち受け".into(),
        if def.vnc_bind == "all" {
            "全インターフェース (0.0.0.0)".into()
        } else {
            "ホストIPのみ（推奨）".into()
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::VncPassword,
        "外部VNCパスワード (4-8文字)".into(),
        if def.vnc_password.is_empty() {
            "（未設定：外部VNCを許可すると自動生成）".into()
        } else {
            // Console GUI is the physical admin surface (the
            // PIN is shown here too); showing it lets the user
            // read the generated password. Enter edits it.
            def.vnc_password.clone()
        },
        RowKind::Text
    );
    fld!(
        FieldId::Pool,
        "ストレージプール".into(),
        pool_row_value(def),
        RowKind::Cycle
    );
    sec!(truncate_px(
        "配置プールの変更は保存時に自前ディスクを移動します（停止中のみ）。プール作成は「ストレージ」→「プール」タブ。",
        760
    ));
    fld!(
        FieldId::Spice,
        "SPICEコンソール".into(),
        if def.spice_enabled {
            format!(
                "有効（Web GUIから接続・内部ポート {}）",
                crate::spice::spice_internal_port(def.id)
            )
        } else if matches!(def.arch.as_str(), "x86_64" | "i386") {
            "無効".into()
        } else {
            "無効（x86_64/i386のみ）".into()
        },
        RowKind::Toggle
    );
    fld!(
        FieldId::SpiceExternal,
        "外部SPICEを許可 (LAN)".into(),
        if def.spice_external {
            format!(
                "許可（ホストIP:{}・専用パスワード）",
                crate::spice::spice_port(def.id)
            )
        } else {
            "不許可（localhostのみ）".into()
        },
        RowKind::Toggle
    );
    fld!(
        FieldId::SpicePassword,
        "SPICEパスワード (8-32文字)".into(),
        if def.spice_password.is_empty() {
            "（未設定：SPICEを有効にすると自動生成）".into()
        } else {
            // Physical console surface, same as the VNC
            // password above: readable here, never logged.
            def.spice_password.clone()
        },
        RowKind::Text
    );
    sec!(truncate_px(
        "本体GUIのコンソールはVNCのままです（フレームバッファ直描画でSPICEクライアント描画基盤がないため、同一画面をVNCで操作します）。",
        760
    ));
    sec!(truncate_px(
        "SPICEはWeb GUI（spice-html5）と外部クライアント（virt-viewer等）向けです。QXLビデオ＋ゲストのspice-vdagent推奨。",
        760
    ));
    fld!(
        FieldId::MigratedClear,
        "移行済みマーク".into(),
        if def.migrated_to.is_empty() {
            "（なし）".into()
        } else {
            format!(
                "{} へ移行済み（Enterで解除を予約・保存で確定）",
                def.migrated_to
            )
        },
        RowKind::Action
    );
    sec!("デバイス");
    fld!(
        FieldId::Sound,
        "サウンド".into(),
        def.sound.clone(),
        RowKind::Cycle
    );
    fld!(FieldId::Usb, "USB".into(), def.usb.clone(), RowKind::Cycle);
    fld!(
        FieldId::Rtc,
        "RTC".into(),
        def.rtc_base.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::Hpet,
        "HPET".into(),
        on_off(def.hpet).into(),
        RowKind::Toggle
    );
    sec!("音声出力");
    fld!(
        FieldId::AudioBackend,
        "出力先".into(),
        audio_backend_label(&def.audio_backend),
        RowKind::Cycle
    );
    fld!(
        FieldId::AudioDevice,
        "ALSAデバイス".into(),
        if def.audio_device.is_empty() {
            "（未指定）".into()
        } else {
            def.audio_device.clone()
        },
        RowKind::Text
    );
    sec!("シリアルポート (RS-232C)");
    for (i, serial) in def.serials.iter().enumerate() {
        fld!(
            FieldId::SerialBackend(i),
            format!("COM{} バックエンド", i + 1),
            serial_backend_label(&serial.backend),
            RowKind::Cycle
        );
        fld!(
            FieldId::SerialTarget(i),
            format!("COM{} 接続先", i + 1),
            if serial.target.is_empty() {
                "（未指定）".into()
            } else {
                serial.target.clone()
            },
            RowKind::Text
        );
    }
    fld!(
        FieldId::SerialAdd,
        "シリアル追加".into(),
        format!("現在 {} 個（最大4個）", def.serials.len()),
        RowKind::Action
    );
    fld!(
        FieldId::SerialRemove,
        "シリアル削除（最後）".into(),
        "最後のシリアルを削除".into(),
        RowKind::Action
    );
    sec!("フロッピードライブ");
    for (i, floppy) in def.floppies.iter().enumerate() {
        fld!(
            FieldId::FloppyImage(i),
            format!("フロッピー{} イメージ", if i == 0 { "A:" } else { "B:" }),
            if floppy.image.is_empty() {
                "（空）".into()
            } else {
                floppy.image.clone()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::FloppyWp(i),
            format!(
                "フロッピー{} 書き込み禁止",
                if i == 0 { "A:" } else { "B:" }
            ),
            on_off(floppy.write_protect).into(),
            RowKind::Toggle
        );
    }
    fld!(
        FieldId::FloppyAdd,
        "フロッピー追加".into(),
        format!("現在 {} 台（最大2台）", def.floppies.len()),
        RowKind::Action
    );
    fld!(
        FieldId::FloppyRemove,
        "フロッピー削除（最後）".into(),
        "最後のフロッピーを削除".into(),
        RowKind::Action
    );
    sec!("USBパススルー");
    fld!(
        FieldId::UsbPassthrough,
        "USBデバイス".into(),
        if def.usb_passthrough.is_empty() {
            "（なし）".into()
        } else {
            def.usb_passthrough.join(",")
        },
        RowKind::Text
    );
    sec!("PCIパススルー (VFIO)");
    for i in 0..4 {
        let entry = def.pci_passthrough.get(i);
        fld!(
            FieldId::PciAddr(i),
            format!("PCI{} デバイス", i + 1),
            entry
                .map(|d| d.addr.clone())
                .unwrap_or_else(|| "（なし）".into()),
            RowKind::Cycle
        );
        fld!(
            FieldId::PciRomfile(i),
            format!("PCI{} ROMファイル", i + 1),
            entry
                .map(|d| d.romfile.clone())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "（なし）".into()),
            RowKind::Text
        );
        fld!(
            FieldId::PciXvga(i),
            format!("PCI{} x-vga (BIOSのみ)", i + 1),
            on_off(entry.map(|d| d.x_vga).unwrap_or(false)).into(),
            RowKind::Toggle
        );
    }
    fld!(
        FieldId::PciAcsAck,
        "IOMMUグループ不完全を承知".into(),
        on_off(def.pci_acs_ack).into(),
        RowKind::Toggle
    );
    sec!("カーネル直接起動 / レガシー");
    fld!(
        FieldId::Kernel,
        "カーネル (-kernel)".into(),
        if def.kernel.is_empty() {
            "（なし）alpha/mips/m68k等で必須".into()
        } else {
            def.kernel.clone()
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::Initrd,
        "initrd (-initrd)".into(),
        if def.initrd.is_empty() {
            "（なし）".into()
        } else {
            def.initrd.clone()
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::KernelAppend,
        "カーネル引数 (-append)".into(),
        if def.kernel_append.is_empty() {
            "（なし）例 root=md0a".into()
        } else {
            def.kernel_append.clone()
        },
        RowKind::Text
    );
    fld!(
        FieldId::Icount,
        "icount（速度調整・TCG）".into(),
        def.icount.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::Parallel,
        "パラレルポート LPT1".into(),
        if def.parallel == "file" {
            "ファイル出力 (parallel.log)".into()
        } else {
            "なし".into()
        },
        RowKind::Cycle
    );
    sec!("起動オプション");
    fld!(
        FieldId::Firmware,
        "ファームウェア".into(),
        match def.firmware.as_str() {
            "bios" => "BIOS".into(),
            "uefi" => "UEFI".into(),
            other => other.to_string(),
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::BootOrder,
        "起動順".into(),
        def.boot_order.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::BootMenu,
        "ブートメニュー".into(),
        on_off(def.boot_menu).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::BootDelay,
        "ブート遅延".into(),
        format!("{} 秒", def.boot_delay_secs),
        RowKind::Stepper
    );
    sec!("セキュリティ（Secure Boot / TPM・Windows 11向け）");
    fld!(
        FieldId::SecureBoot,
        "Secure Boot".into(),
        if def.secure_boot {
            "有効（UEFI+q35必須・切替でNVRAM再作成）".into()
        } else {
            "無効".into()
        },
        RowKind::Toggle
    );
    fld!(
        FieldId::Tpm,
        "TPM".into(),
        format!(
            "{}{}",
            tpm_label(&def.tpm),
            if def.tpm == "none" || def.tpm.is_empty() {
                ""
            } else {
                "（状態はVMと一緒に保存・複製時は新規）"
            }
        ),
        RowKind::Cycle
    );
    sec!(format!(
        "VMファイアウォール（{}件・ブリッジNICのみ適用・既定は全許可）",
        def.fw_rules.len()
    ));
    for warning in crate::ops2::fw_warnings(def, &def.fw_rules) {
        sec!(truncate_px(&format!("注意: {warning}"), 760));
    }
    for (i, rule) in def.fw_rules.iter().enumerate() {
        sec!(format!("FW{}: {}", i + 1, rule.describe()));
        fld!(
            FieldId::FwEnabled(i),
            format!("FW{} 有効", i + 1),
            on_off(rule.enabled).into(),
            RowKind::Toggle
        );
        fld!(
            FieldId::FwDirection(i),
            format!("FW{} 方向", i + 1),
            match rule.direction.as_str() {
                "in" => "受信（外→ゲスト）".into(),
                "both" => "送受信".into(),
                _ => "送信（ゲスト→外）".into(),
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::FwAction(i),
            format!("FW{} 動作", i + 1),
            if rule.action == "accept" {
                "許可（後ろの拒否への例外）".into()
            } else {
                "拒否".into()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::FwProto(i),
            format!("FW{} プロトコル", i + 1),
            if rule.proto == "any" {
                "すべて".into()
            } else {
                rule.proto.to_uppercase()
            },
            RowKind::Cycle
        );
        fld!(
            FieldId::FwSrc(i),
            format!("FW{} 送信元CIDR", i + 1),
            if rule.src.is_empty() {
                "（すべて）例 192.168.1.0/24".into()
            } else {
                rule.src.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::FwDst(i),
            format!("FW{} 宛先CIDR", i + 1),
            if rule.dst.is_empty() {
                "（すべて）例 10.0.0.0/8".into()
            } else {
                rule.dst.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::FwPort(i),
            format!("FW{} 宛先ポート", i + 1),
            if rule.dst_port.is_empty() {
                "（すべて）例 443 / 8000-8010".into()
            } else {
                rule.dst_port.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::FwNote(i),
            format!("FW{} メモ", i + 1),
            if rule.note.is_empty() {
                "（なし）".into()
            } else {
                rule.note.clone()
            },
            RowKind::Text
        );
        fld!(
            FieldId::FwDelete(i),
            format!("FW{} 削除", i + 1),
            "このルールを削除".into(),
            RowKind::Action
        );
    }
    fld!(
        FieldId::FwAdd,
        "FWルール追加".into(),
        format!("現在 {} 件（最大64件）", def.fw_rules.len()),
        RowKind::Action
    );
    sec!("自動起動");
    fld!(
        FieldId::Autostart,
        "自動起動".into(),
        on_off(def.autostart).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::AutostartOrder,
        "自動起動順序".into(),
        format!("{}", def.autostart_order),
        RowKind::Stepper
    );
    fld!(
        FieldId::AutostartDelay,
        "自動起動遅延".into(),
        format!("{} 秒", def.autostart_delay_secs),
        RowKind::Stepper
    );
    sec!("低遅延（TokiOS向け）");
    fld!(
        FieldId::LowLatencyPreset,
        "TokiOS向け低遅延プリセット".into(),
        "Enterで適用".into(),
        RowKind::Action
    );
    fld!(
        FieldId::LowLatency,
        "低遅延プロファイル".into(),
        on_off(def.low_latency).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::CpuPin,
        "CPUピン留め".into(),
        if def.cpu_pin.is_empty() {
            "（なし）".into()
        } else {
            def.cpu_pin.clone()
        },
        RowKind::Cycle
    );
    fld!(
        FieldId::Sched,
        "スケジューリング".into(),
        def.sched.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::MemPrealloc,
        "メモリ事前確保+ロック".into(),
        on_off(def.mem_prealloc).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::Hugepages,
        "Hugepages".into(),
        on_off(def.hugepages).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::IoThread,
        "専用IOThread".into(),
        on_off(def.iothread).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::DiskAio,
        "ディスクAIO".into(),
        def.disk_aio.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::VhostNet,
        "vhost-net希望（ブリッジ+KVM）".into(),
        on_off(def.vhost_net).into(),
        RowKind::Toggle
    );
    sec!("ウォッチドッグ / Wake-on-LAN");
    fld!(
        FieldId::Watchdog,
        "ウォッチドッグ（クラッシュ時自動再起動）".into(),
        on_off(def.watchdog).into(),
        RowKind::Toggle
    );
    fld!(
        FieldId::WatchdogRetries,
        "最大再起動回数".into(),
        format!("{} 回", def.watchdog_max_retries),
        RowKind::Stepper
    );
    fld!(
        FieldId::WatchdogBackoff,
        "再起動間隔（2倍ずつ）".into(),
        format!("{} 秒", def.watchdog_backoff_secs),
        RowKind::Stepper
    );
    fld!(
        FieldId::WatchdogHealth,
        "ヘルスチェック".into(),
        def.watchdog_health.clone(),
        RowKind::Cycle
    );
    fld!(
        FieldId::WatchdogHealthPort,
        "ヘルスチェックTCPポート".into(),
        format!("{}", def.watchdog_health_port),
        RowKind::Stepper
    );
    fld!(
        FieldId::Wol,
        "Wake-on-LANで起動".into(),
        on_off(def.wol).into(),
        RowKind::Toggle
    );
    sec!("その他");
    fld!(
        FieldId::Notes,
        "備考".into(),
        if def.notes.is_empty() {
            "（なし）".into()
        } else {
            def.notes.clone()
        },
        RowKind::Text
    );
    fld!(
        FieldId::Save,
        "保存".into(),
        "設定を保存する (F9)".into(),
        RowKind::Action
    );
    fld!(
        FieldId::Cancel,
        "キャンセル".into(),
        "変更を破棄して戻る (Esc)".into(),
        RowKind::Action
    );
    rows
}

// ------------------------------------------------ creation wizard ----
//
// New VMs are created Proxmox-style in 7 steps (general / media /
// disk / CPU / memory / network / confirm) with defaults prefilled;
// the full detailed editor stays reachable from the confirm step.

const WIZARD_STEPS: [&str; 7] = [
    "一般",
    "メディア",
    "ディスク",
    "CPU",
    "メモリ",
    "ネット",
    "確認",
];
const WIZARD_PRESETS: [&str; 12] = [
    "tokios", "sabaos", "linux", "windows", "freebsd", "legacy", "dos", "fmtowns", "pc98",
    "x68000", "msx", "other",
];
const WIZARD_MEDIA_KINDS: [&str; 4] = ["none", "iso", "img", "template"];

fn wizard_preset_label(v: &str) -> String {
    match v {
        "tokios" => "TokiOS（UEFI/512MiB/virtio）".into(),
        "sabaos" => "SabaOS（UEFI/1GiB/virtio）".into(),
        "linux" => "Linux（UEFI/2GiB/virtio）".into(),
        "windows" => "Windows（UEFI/4GiB/SATA+e1000）".into(),
        "freebsd" => "FreeBSD（UEFI/2GiB/virtio）".into(),
        "legacy" => "レガシーBIOS（BIOS/IDE/rtl8139）".into(),
        "dos" => "DOS（BIOS/64MiB/IDE/NE2000 ISA/SB16）".into(),
        "fmtowns" => "FM TOWNS（MAME/4MiB/CD+FD+SCSI HDD/ROM持ち込み）".into(),
        "pc98" => "PC-98（DOSBox-X/16MiB/ROM不要・任意ROM zip）".into(),
        "x68000" => "X68000（MAME/4MiB/ROM持ち込み必須）".into(),
        "msx" => "MSX2（MAME/1MiB/C-BIOS同梱・カートリッジ）".into(),
        "other" => "その他（UEFI/2GiB/virtio）".into(),
        other => other.to_string(),
    }
}

fn wizard_media_kind_label(v: &str) -> String {
    match v {
        "none" => "メディアなし（空のディスク）".into(),
        "iso" => "ISOイメージ（CD/DVDから起動）".into(),
        "img" => "ディスクイメージ（.img等を起動ディスクに）".into(),
        "template" => "テンプレート（クローン）".into(),
        other => other.to_string(),
    }
}

fn build_wizard_rows(ui: &Ui, def: &crate::vm::VmDef, step: usize) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    macro_rules! sec {
        ($t:expr) => {
            rows.push(Row::Section($t.to_string()))
        };
    }
    macro_rules! fld {
        ($f:expr, $l:expr, $v:expr, $k:expr) => {
            rows.push(Row::Field {
                field: $f,
                label: $l,
                value: $v,
                kind: $k,
            })
        };
    }
    match step {
        0 => {
            sec!("1. 一般");
            fld!(
                FieldId::Id,
                "VM ID".into(),
                format!("{}", def.id),
                RowKind::Stepper
            );
            fld!(
                FieldId::Name,
                "VM名".into(),
                def.name.clone(),
                RowKind::Text
            );
            fld!(
                FieldId::Arch,
                "アーキテクチャ".into(),
                format!(
                    "{}{}",
                    crate::vm::arch_label(&def.arch),
                    arch_engine_suffix(&def.arch)
                ),
                RowKind::Cycle
            );
            fld!(
                FieldId::WizardPreset,
                "ゲストOSプリセット".into(),
                wizard_preset_label(&ui.edit_preset),
                RowKind::Cycle
            );
            if def.arch == "fmtowns"
                || ui.edit_preset == "fmtowns"
                || crate::retro::is_retro_arch(&def.arch)
                || crate::retro::is_retro_arch(&ui.edit_preset)
            {
                fld!(
                    FieldId::TownsRom,
                    rom_row_label(&def.arch),
                    rom_row_value(def),
                    RowKind::Cycle
                );
            }
            if crate::retro::is_retro_arch(&def.arch) {
                fld!(
                    FieldId::RetroCart,
                    cart_row_label(&def.arch),
                    cart_row_value(def),
                    RowKind::Cycle
                );
                if let Some(spec) = crate::retro::spec_for_arch(&def.arch) {
                    sec!(truncate_px(spec.rom_hint, 760));
                }
            }
            fld!(
                FieldId::Firmware,
                "ファームウェア".into(),
                if def.firmware == "uefi" {
                    "UEFI".into()
                } else {
                    "BIOS".into()
                },
                RowKind::Cycle
            );
            if ui.edit_preset == "tokios" {
                fld!(
                    FieldId::LowLatencyPreset,
                    "低遅延プリセット".into(),
                    if def.low_latency {
                        "適用済み（Enterで再適用）".into()
                    } else {
                        "Enterで適用（TokiOS向け）".into()
                    },
                    RowKind::Action
                );
            }
        }
        1 => {
            sec!("2. OS / メディア");
            fld!(
                FieldId::WizardMediaKind,
                "メディア種別".into(),
                wizard_media_kind_label(&ui.edit_media_kind),
                RowKind::Cycle
            );
            if ui.edit_media_kind != "none" {
                let label = match ui.edit_media_kind.as_str() {
                    "iso" => "ISOイメージ",
                    "img" => "ディスクイメージ",
                    _ => "テンプレート",
                };
                let value = if ui.edit_media_name.is_empty() {
                    "（なし）アップロードはWeb GUIの「イメージ」から".into()
                } else if ui.edit_media_kind == "template" {
                    ui.edit_templates
                        .iter()
                        .find(|(slug, _, _)| *slug == ui.edit_media_name)
                        .map(|(slug, name, gib)| format!("{name}（{slug} / {gib} GiB）"))
                        .unwrap_or_else(|| ui.edit_media_name.clone())
                } else {
                    ui.edit_media_name.clone()
                };
                fld!(FieldId::WizardMedia, label.into(), value, RowKind::Cycle);
            }
            if ui.edit_media_kind == "img" {
                if let Some(d0) = def.disks.first() {
                    fld!(
                        FieldId::DiskSourceMode(0),
                        "イメージの扱い".into(),
                        if d0.copy_source {
                            "コピーしてVM専用（元は保持）".into()
                        } else {
                            "そのまま接続".into()
                        },
                        RowKind::Cycle
                    );
                    fld!(
                        FieldId::DiskReadonly(0),
                        "読み取り専用".into(),
                        on_off(d0.readonly).into(),
                        RowKind::Toggle
                    );
                }
            }
        }
        2 => {
            sec!("3. ディスク");
            if let Some(d0) = def.disks.first() {
                fld!(
                    FieldId::DiskSize(0),
                    "容量 (GiB)".into(),
                    format!("{}", d0.size_gib),
                    RowKind::Stepper
                );
                fld!(
                    FieldId::DiskBus(0),
                    "バス".into(),
                    d0.bus.clone(),
                    RowKind::Cycle
                );
                fld!(
                    FieldId::DiskCache(0),
                    "キャッシュ".into(),
                    d0.cache.clone(),
                    RowKind::Cycle
                );
                fld!(
                    FieldId::DiskDiscard(0),
                    "TRIM (discard)".into(),
                    on_off(d0.discard).into(),
                    RowKind::Toggle
                );
            }
        }
        3 => {
            sec!("4. CPU");
            fld!(
                FieldId::Cores,
                "コア数".into(),
                format!("{}（合計 {} vCPU）", def.cores, def.vcpu),
                RowKind::Stepper
            );
            fld!(
                FieldId::CpuModel,
                "CPUモデル".into(),
                def.cpu_model.clone(),
                RowKind::Cycle
            );
            fld!(
                FieldId::Sockets,
                "ソケット数".into(),
                format!("{}", def.sockets),
                RowKind::Stepper
            );
            fld!(
                FieldId::Threads,
                "スレッド/コア".into(),
                format!("{}", def.threads),
                RowKind::Stepper
            );
            fld!(
                FieldId::Machine,
                "マシンタイプ".into(),
                match def.machine.as_str() {
                    "q35" => "q35（GPUパススルー向け）".into(),
                    "fmtowns" => "fmtowns（FM TOWNS）".into(),
                    "pc98" => "pc98（PC-98）".into(),
                    "x68000" => "x68000（X68000）".into(),
                    "msx" => "msx（MSX2）".into(),
                    _ => "pc".into(),
                },
                RowKind::Cycle
            );
            fld!(
                FieldId::NestedVirt,
                "ゲスト内仮想化".into(),
                on_off(def.nested_virt).into(),
                RowKind::Toggle
            );
        }
        4 => {
            sec!("5. メモリ");
            fld!(
                FieldId::Ram,
                "メモリ (MiB)".into(),
                format!("{} MiB", def.ram_mib),
                RowKind::Stepper
            );
            fld!(
                FieldId::Balloon,
                "バルーンドライバ".into(),
                on_off(def.balloon).into(),
                RowKind::Toggle
            );
        }
        5 => {
            sec!("6. ネットワーク");
            if let Some(nic) = def.nics.first() {
                fld!(
                    FieldId::NicModel(0),
                    "モデル".into(),
                    nic.model.clone(),
                    RowKind::Cycle
                );
                fld!(
                    FieldId::NicConnected(0),
                    "接続".into(),
                    on_off(nic.connected).into(),
                    RowKind::Toggle
                );
                fld!(
                    FieldId::NicMode(0),
                    "接続方式".into(),
                    if nic.mode == "bridge" {
                        "ブリッジ（LAN直接）".into()
                    } else {
                        "NAT".into()
                    },
                    RowKind::Cycle
                );
                fld!(
                    FieldId::NicBridge(0),
                    "ブリッジ名".into(),
                    if nic.bridge.is_empty() {
                        "vmbr0".into()
                    } else {
                        nic.bridge.clone()
                    },
                    RowKind::Text
                );
                fld!(
                    FieldId::NicVlan(0),
                    "VLAN ID (0=なし)".into(),
                    format!("{}", nic.vlan),
                    RowKind::Stepper
                );
                fld!(
                    FieldId::NicForwards(0),
                    "ポート転送".into(),
                    {
                        let f = crate::vm::render_forwards(&nic.forwards);
                        if f.is_empty() {
                            "（なし）例 tcp:8080:80".into()
                        } else {
                            f
                        }
                    },
                    RowKind::Text
                );
            }
        }
        _ => {
            sec!("7. 確認（Enterでそのステップへ戻れます）");
            let d0 = def.disks.first();
            let nic = def.nics.first();
            let media = match ui.edit_media_kind.as_str() {
                "iso" => format!("ISO: {}", ui.edit_media_name),
                "img" => format!("イメージ: {}", ui.edit_media_name),
                "template" => format!("テンプレート: {}", ui.edit_media_name),
                _ => "なし".into(),
            };
            fld!(
                FieldId::WizardGoto(0),
                "一般".into(),
                format!(
                    "VM {} {} / {} / {}",
                    def.id,
                    def.name,
                    wizard_preset_label(&ui.edit_preset),
                    if def.firmware == "uefi" {
                        "UEFI"
                    } else {
                        "BIOS"
                    }
                ),
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(1),
                "OS / メディア".into(),
                media,
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(2),
                "ディスク".into(),
                d0.map(|d| format!("{} GiB / {} / {}", d.size_gib, d.bus, d.cache))
                    .unwrap_or_default(),
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(3),
                "CPU".into(),
                format!(
                    "{} vCPU（{}x{}x{} / {}）",
                    def.vcpu, def.sockets, def.cores, def.threads, def.cpu_model
                ),
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(4),
                "メモリ".into(),
                format!(
                    "{} MiB{}",
                    def.ram_mib,
                    if def.balloon {
                        "（バルーン有効）"
                    } else {
                        ""
                    }
                ),
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(5),
                "ネットワーク".into(),
                nic.map(|n| {
                    let f = crate::vm::render_forwards(&n.forwards);
                    format!(
                        "{} / {}{}",
                        n.model,
                        if n.mode == "bridge" {
                            format!("ブリッジ {}", n.bridge)
                        } else if f.is_empty() {
                            "NAT".into()
                        } else {
                            format!("NAT / {f}")
                        },
                        if n.vlan > 0 {
                            format!(" VLAN{}", n.vlan)
                        } else {
                            String::new()
                        }
                    )
                })
                .unwrap_or_default(),
                RowKind::Action
            );
            fld!(
                FieldId::WizardGoto(0),
                "セキュリティ/レトロ".into(),
                format!(
                    "{} / Secure Boot{} / {} / FW{}件{}{}",
                    crate::vm::arch_label(&def.arch),
                    if def.secure_boot { "有効" } else { "無効" },
                    tpm_label(&def.tpm),
                    def.fw_rules.len(),
                    if def.towns_rom.is_empty() {
                        String::new()
                    } else {
                        format!(" / ROM {}", def.towns_rom)
                    },
                    if def.retro_cart.is_empty() {
                        String::new()
                    } else {
                        format!(" / メディア {}", def.retro_cart)
                    }
                ),
                RowKind::Action
            );
            fld!(
                FieldId::WizardStartAfter,
                "作成後に起動".into(),
                on_off(ui.edit_start_after).into(),
                RowKind::Toggle
            );
            fld!(
                FieldId::WizardAdvanced,
                "詳細設定".into(),
                "全項目のエディタを開く".into(),
                RowKind::Action
            );
            fld!(
                FieldId::Save,
                "完了".into(),
                "この内容で作成する (F9)".into(),
                RowKind::Action
            );
            fld!(
                FieldId::Cancel,
                "キャンセル".into(),
                "作成をやめる (Esc)".into(),
                RowKind::Action
            );
        }
    }
    rows
}

/// Rows currently shown in the settings window: wizard steps for a
/// new VM, the full detailed editor otherwise.
fn current_rows(ui: &Ui, def: &crate::vm::VmDef) -> Vec<Row> {
    if ui.edit_is_new {
        if let Some(step) = ui.edit_step {
            return build_wizard_rows(ui, def, step);
        }
    }
    build_rows(def, ui.edit_is_new)
}

/// Apply the wizard media selection to the working definition,
/// inferring the guest preset from the media name.
fn apply_wizard_media(ui: &mut Ui) {
    let kind = ui.edit_media_kind.clone();
    let name = ui.edit_media_name.clone();
    if (kind == "iso" || kind == "img") && !name.is_empty() {
        if let Some(preset) = crate::vm::infer_guest_preset(&name) {
            ui.edit_preset = preset.to_string();
            if let Some(def) = &mut ui.edit_def {
                let keep_name = def.name.clone();
                let _ = crate::vm::apply_guest_preset(def, preset);
                def.name = keep_name;
            }
        }
    }
    let Some(def) = &mut ui.edit_def else { return };
    match kind.as_str() {
        "iso" => {
            def.cdroms = if name.is_empty() {
                Vec::new()
            } else {
                vec![name]
            };
            if let Some(d0) = def.disks.first_mut() {
                d0.source.clear();
                d0.copy_source = false;
                d0.readonly = false;
            }
            def.boot_order = if ui.edit_preset == "fmtowns" {
                "cdrom,floppy,disk".into()
            } else {
                "cdrom,disk,network".into()
            };
        }
        "img" => {
            def.cdroms.clear();
            if let Some(d0) = def.disks.first_mut() {
                d0.source = name.clone();
                d0.copy_source = true;
                d0.readonly = false;
                if !name.is_empty() {
                    if let Ok((_fmt, virtual_bytes)) =
                        crate::vm::media_image_info(&crate::vm::data_dir(), &name)
                    {
                        d0.size_gib = (((virtual_bytes + (1 << 30) - 1) >> 30).max(1)) as u32;
                    }
                }
            }
            if !matches!(
                ui.edit_preset.as_str(),
                "legacy" | "dos" | "fmtowns" | "pc98" | "x68000" | "msx"
            ) {
                def.firmware = "uefi".into();
            }
            def.boot_order = "disk,cdrom,network".into();
        }
        "template" => {
            def.cdroms.clear();
            if let Some(d0) = def.disks.first_mut() {
                d0.source.clear();
                d0.copy_source = false;
                d0.readonly = false;
                if let Some((_, _, gib)) =
                    ui.edit_templates.iter().find(|(slug, _, _)| *slug == name)
                {
                    d0.size_gib = d0.size_gib.max((*gib).max(1));
                }
            }
            if !matches!(
                ui.edit_preset.as_str(),
                "legacy" | "dos" | "fmtowns" | "pc98" | "x68000" | "msx"
            ) {
                def.firmware = "uefi".into();
            }
            def.boot_order = "disk,cdrom,network".into();
        }
        _ => {
            def.cdroms.clear();
            if let Some(d0) = def.disks.first_mut() {
                d0.source.clear();
                d0.copy_source = false;
                d0.readonly = false;
            }
            def.boot_order = "disk,cdrom,network".into();
        }
    }
    def.normalize();
}

fn wizard_goto(ui: &mut Ui, step: usize) {
    ui.edit_step = Some(step.min(6));
    ui.edit_last_step = step.min(6);
    ui.edit_row = 0;
    ui.edit_scroll = 0;
    ui.edit_error.clear();
}

/// Validate the current step and advance (Tab / 次へ button).
fn wizard_next(ui: &mut Ui) {
    let Some(step) = ui.edit_step else { return };
    if step >= 6 {
        return;
    }
    let Some(def) = ui.edit_def.clone() else {
        return;
    };
    let cfg = crate::vm::config_snapshot();
    match crate::vm::wizard_validate_step(
        step,
        &def,
        &cfg,
        &ui.edit_media_kind,
        &ui.edit_media_name,
    ) {
        Ok(()) => wizard_goto(ui, step + 1),
        Err(e) => ui.edit_error = e,
    }
}

fn wizard_back(ui: &mut Ui) {
    if let Some(step) = ui.edit_step {
        if step > 0 {
            wizard_goto(ui, step - 1);
        }
    }
}

fn selectable_fields(rows: &[Row]) -> Vec<FieldId> {
    rows.iter().filter_map(|r| r.field().cloned()).collect()
}

struct ConsoleShot {
    vm: u32,
    w: usize,
    h: usize,
    px: Vec<u32>,
    err: String,
    at: Instant,
}

struct Drag {
    app: App,
    dx: i32,
    dy: i32,
    resize: bool,
    moved: bool,
    start_rect: Rect,
}

struct EditResult {
    is_new: bool,
    result: Result<(u32, String), String>,
}

/// Cached pool statuses + candidate disks. pool_status() shells
/// out to `btrfs device stats` (15s timeout per pool), so it is
/// collected on a worker and refreshed on tab open / after an
/// operation / manually, never per frame.
struct PoolCache {
    statuses: Vec<crate::pool::PoolStatus>,
    candidates: Vec<crate::pool::PoolDiskInfo>,
    at: Instant,
}

/// Results from the v0.13.0 worker (pool create/add/remount,
/// peer check, replication): one busy slot serializes them so
/// config writes and destructive disk work never overlap.
enum V013Msg {
    Done(String),
    Pools(Vec<crate::pool::PoolStatus>, Vec<crate::pool::PoolDiskInfo>),
}

struct Ui {
    /// Logical screen size (layout coords; see ui_scale).
    screen: (i32, i32),
    /// Real framebuffer size + UI scale, for display/diagnosis.
    fb_size: (i32, i32),
    ui_scale: f32,
    windows: Vec<Win>, // z-order, last = topmost
    start_open: bool,
    icon_selected: Option<App>,
    last_icon_click: Option<(App, Instant)>,
    last_title_click: Option<(App, Instant)>,
    drag: Option<Drag>,
    geom_dirty: bool,
    selected: Option<u32>,
    confirm: Option<Confirm>,
    message: String,
    message_at: Instant,
    install_disk: Option<String>,
    migrate: bool,
    ack: bool,
    buttons: Vec<Btn>,
    current_owner: Owner,
    // VM settings editor state. edit_def is a working copy; snapshot
    // refreshes never touch it.
    edit_def: Option<crate::vm::VmDef>,
    edit_is_new: bool,
    edit_row: usize,    // index into selectable rows
    edit_scroll: usize, // first visible display row (sections included)
    edit_error: String,
    edit_isos: Vec<String>,
    edit_disk_images: Vec<String>,
    edit_kernel_images: Vec<String>,
    edit_floppies: Vec<String>,
    edit_roms: Vec<String>,
    // Creation wizard (new VMs only; None = full detailed editor).
    edit_step: Option<usize>,
    edit_last_step: usize,
    edit_preset: String,
    edit_media_kind: String,
    edit_media_name: String,
    edit_iso_images: Vec<String>,
    edit_templates: Vec<(String, String, u32)>,
    edit_start_after: bool,
    // Editor save worker (create/edit/clone can take minutes on
    // convert; never block the GUI thread, audit C-M5).
    edit_busy: bool,
    edit_tx: Sender<EditResult>,
    edit_rx: std::sync::mpsc::Receiver<EditResult>,
    text_edit: Option<TextEdit>,
    shift: bool,
    caps: bool,
    alt: bool,
    // Snapshots app cache (list_snapshots shells out to qemu-img/HMP,
    // so it is refreshed on open/action and every few seconds, never
    // per frame).
    snap_cache: Option<(u32, Vec<crate::vm::Snapshot>, String, Instant)>,
    snap_selected: Option<String>,
    snap_scroll: usize,
    // Console app: guest screenshot fetched on a worker thread.
    console_shot: Option<ConsoleShot>,
    console_pending: bool,
    console_tx: Sender<ConsoleShot>,
    console_rx: std::sync::mpsc::Receiver<ConsoleShot>,
    console_text: String,
    console_typing: bool,
    // Live RFB console (embedded VNC client worker thread).
    live: Option<LiveConsole>,
    console_grabbed: bool,
    console_buttons: u8,
    console_keys: Vec<(u16, u32)>, // (evdev code, keysym sent) held in guest
    console_guest_rect: Option<(i32, i32, i32, i32)>, // displayed guest image
    /// Guest-space union of RFB dirty rects not yet rendered
    /// (v0.13.1: scale/present only this span).
    console_dirty: Option<Rect>,
    /// RFB decode cost EMA (reader thread, ms/frame).
    console_decode_ms: f32,
    /// Console fullscreen: guest fills the whole display
    /// (display-main VM use). F11 / 全画面 button toggles.
    console_fullscreen: bool,
    console_fs_hint_until: Instant,
    /// During drag-base capture: hide this window but keep it
    /// focused (taskbar/title colours must match the drag).
    drag_base_app: Option<App>,
    /// Destination rect of the last partial console frame
    /// (mapped dirty span), for a tight present.
    console_present_rect: Option<Rect>,
    ctrl: bool,
    log_scroll: usize, // lines scrolled up from the tail
    net_diag: Vec<String>,
    ops_tab: usize,
    backup_selected: Option<String>,
    history_selected: Option<String>,
    token_selected: Option<String>,
    account_selected: Option<String>,
    ops_secret: String,
    meters: Meters,
    meters_on: bool,
    /// Frame cost EMA (render+present ms) and recent fps, shown
    /// in Host summary so GUI heaviness is measurable on real
    /// hardware instead of guessed.
    gui_frame_ms: f32,
    gui_fps: u32,
    /// Render/present split + active display backend label,
    /// shown next to draw ms/fps (v0.13.1).
    gui_render_ms: f32,
    gui_present_ms: f32,
    display_label: String,
    ifaces_cache: (Vec<crate::hostdev::IfaceInfo>, Instant),
    // v0.12.0 operations tabs. Heavy collection (setup facts,
    // external-device scan, history file) is cached and refreshed
    // at most every 5s while those tabs render, never per frame;
    // blocking work (diag bundle / notify / external copy) runs on
    // a worker and reports back through ops2_rx.
    ops2_cache: Option<Ops2Cache>,
    ops2_result: String,
    ops2_busy: bool,
    ops2_tx: Sender<String>,
    ops2_rx: std::sync::mpsc::Receiver<String>,
    ext_selected: Option<String>,
    hist_range: usize, // 0 = 24h, 1 = 7d, 2 = all retained
    edit_retro_media: Vec<String>,
    // v0.13.0 pools / peers / migration / replication.
    storage_tab: usize, // 0 = overview, 1 = pools
    pool_selected: Option<String>,
    pool_mode: usize, // 0 = create, 1 = add device
    pool_scroll: usize,
    cand_scroll: usize,
    pool_cache: Option<PoolCache>,
    pool_loading: bool,
    pool_form_id: String,
    pool_form_name: String,
    pool_form_kind: String, // "single" | "mirror"
    pool_form_members: Vec<String>,
    pool_form_confirm: String,
    peer_selected: Option<String>,
    peer_subtab: usize, // 0 = peers, 1 = migration/replication
    peer_scroll: usize,
    peer_form_id: String,
    peer_form_name: String,
    peer_form_address: String,
    peer_form_token: String,
    replica_interval_hours: u32,
    replica_selected: Option<(u32, String)>,
    replica_scroll: usize,
    form_edit: Option<FormField>,
    v013_busy: bool,
    v013_result: String,
    v013_tx: Sender<V013Msg>,
    v013_rx: std::sync::mpsc::Receiver<V013Msg>,
    /// migrated_to as loaded into the editor, so the clear
    /// action can toggle back before saving.
    edit_migrated_orig: String,
}

/// Cached v0.12.0 operations data for the Backup/運用 window.
struct Ops2Cache {
    at: Instant,
    setup: crate::ops2::SetupProgress,
    live_mode: bool,
    kvm_guide: Vec<String>,
    ext_candidates: Vec<crate::ops2::ExtCandidate>,
    history: Vec<crate::ops2::HistorySample>,
}

fn refresh_ops2_cache(ui: &mut Ui) {
    let stale = ui
        .ops2_cache
        .as_ref()
        .map(|c| c.at.elapsed() >= Duration::from_secs(5))
        .unwrap_or(true);
    if !stale {
        return;
    }
    let settings = crate::settings::get();
    let facts = crate::ops2::collect_setup_facts(
        &settings.notify,
        &settings.ext_backup,
        settings.setup_ack_kvm_tcg,
    );
    let live_mode = facts.live_mode;
    ui.ops2_cache = Some(Ops2Cache {
        at: Instant::now(),
        setup: crate::ops2::evaluate_setup(&facts),
        live_mode,
        kvm_guide: crate::ops2::kvm_guide(&crate::vm::kvm_probe(), &crate::hostdev::virt_info()),
        ext_candidates: crate::ops2::list_ext_candidates(),
        history: crate::ops2::load_history(&crate::vm::data_dir()),
    });
}

/// Word-wrap by pixel width (Japanese has no spaces to break on,
/// so wrap per character). At most `max_lines` lines; the last
/// line is truncated with an ellipsis when text remains.
fn wrap_px(text: &str, max_w: i32, max_lines: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for part in text.lines() {
        let mut cur = String::new();
        for ch in part.chars() {
            let mut cand = cur.clone();
            cand.push(ch);
            if !cur.is_empty() && text_width(&cand, 1) > max_w {
                lines.push(cur);
                cur = ch.to_string();
                if lines.len() >= max_lines {
                    break;
                }
            } else {
                cur = cand;
            }
        }
        if lines.len() >= max_lines {
            break;
        }
        lines.push(cur);
        if lines.len() >= max_lines {
            break;
        }
    }
    if lines.len() > max_lines {
        lines.truncate(max_lines);
    }
    lines
}

fn tpm_label(v: &str) -> String {
    match v {
        "tpm2-tis" => "TPM 2.0 (TIS・推奨)".into(),
        "tpm2-crb" => "TPM 2.0 (CRB)".into(),
        "tpm1.2-tis" => "TPM 1.2 (TIS・旧ゲスト用)".into(),
        _ => "なし".into(),
    }
}

fn retro_short_label(arch: &str) -> &'static str {
    match arch {
        "pc98" => "PC-98",
        "x68000" => "X68000",
        "msx" => "MSX",
        _ => "レトロ機",
    }
}

fn arch_engine_suffix(arch: &str) -> &'static str {
    match arch {
        "x86_64" | "i386" => "",
        "fmtowns" | "x68000" | "msx" => "（MAME）",
        "pc98" => "（DOSBox-X）",
        _ => "（TCG・実機の1/5〜1/20速度）",
    }
}

impl Ui {
    fn new(screen: (i32, i32), fb_size: (i32, i32), ui_scale: f32) -> Ui {
        let (console_tx, console_rx) = channel::<ConsoleShot>();
        let (edit_tx, edit_rx) = channel::<EditResult>();
        let (ops2_tx, ops2_rx) = channel::<String>();
        let (v013_tx, v013_rx) = channel::<V013Msg>();
        Ui {
            screen,
            fb_size,
            ui_scale,
            windows: load_windows(screen),
            start_open: false,
            icon_selected: None,
            last_icon_click: None,
            last_title_click: None,
            drag: None,
            geom_dirty: false,
            selected: None,
            confirm: None,
            message: String::new(),
            message_at: Instant::now(),
            install_disk: None,
            migrate: true,
            ack: false,
            buttons: Vec::with_capacity(256),
            current_owner: Owner::Desktop,
            edit_def: None,
            edit_is_new: false,
            edit_row: 0,
            edit_scroll: 0,
            edit_error: String::new(),
            edit_isos: Vec::new(),
            edit_disk_images: Vec::new(),
            edit_kernel_images: Vec::new(),
            edit_floppies: Vec::new(),
            edit_roms: Vec::new(),
            edit_step: None,
            edit_last_step: 0,
            edit_preset: "linux".into(),
            edit_media_kind: "none".into(),
            edit_media_name: String::new(),
            edit_iso_images: Vec::new(),
            edit_templates: Vec::new(),
            edit_start_after: false,
            edit_busy: false,
            edit_tx,
            edit_rx,
            text_edit: None,
            shift: false,
            caps: false,
            alt: false,
            snap_cache: None,
            snap_selected: None,
            snap_scroll: 0,
            console_shot: None,
            console_pending: false,
            console_tx,
            console_rx,
            console_text: String::new(),
            console_typing: false,
            live: None,
            console_grabbed: false,
            console_buttons: 0,
            console_keys: Vec::new(),
            console_guest_rect: None,
            console_dirty: None,
            console_decode_ms: 0.0,
            console_fullscreen: false,
            console_fs_hint_until: Instant::now(),
            drag_base_app: None,
            console_present_rect: None,
            ctrl: false,
            log_scroll: 0,
            net_diag: Vec::new(),
            ops_tab: 0,
            backup_selected: None,
            history_selected: None,
            token_selected: None,
            account_selected: None,
            ops_secret: String::new(),
            meters: Meters::new(),
            meters_on: load_meters_on(),
            gui_frame_ms: 0.0,
            gui_fps: 0,
            gui_render_ms: 0.0,
            gui_present_ms: 0.0,
            display_label: String::new(),
            ifaces_cache: (Vec::new(), Instant::now() - Duration::from_secs(10)),
            ops2_cache: None,
            ops2_result: String::new(),
            ops2_busy: false,
            ops2_tx,
            ops2_rx,
            ext_selected: None,
            hist_range: 0,
            edit_retro_media: Vec::new(),
            storage_tab: 0,
            pool_selected: None,
            pool_mode: 0,
            pool_scroll: 0,
            cand_scroll: 0,
            pool_cache: None,
            pool_loading: false,
            pool_form_id: String::new(),
            pool_form_name: String::new(),
            pool_form_kind: "single".into(),
            pool_form_members: Vec::new(),
            pool_form_confirm: String::new(),
            peer_selected: None,
            peer_subtab: 0,
            peer_scroll: 0,
            peer_form_id: String::new(),
            peer_form_name: String::new(),
            peer_form_address: String::new(),
            peer_form_token: String::new(),
            replica_interval_hours: 24,
            replica_selected: None,
            replica_scroll: 0,
            form_edit: None,
            v013_busy: false,
            v013_result: String::new(),
            v013_tx,
            v013_rx,
            edit_migrated_orig: String::new(),
        }
    }

    fn editor_running(&self, snap: &Snap) -> bool {
        !self.edit_is_new
            && self
                .edit_def
                .as_ref()
                .map(|d| snap.is_running(d.id))
                .unwrap_or(false)
    }

    fn set_message(&mut self, msg: impl Into<String>) {
        self.message = msg.into();
        self.message_at = Instant::now();
    }

    fn btn(&mut self, rect: Rect, action: Action, enabled: bool) {
        let owner = self.current_owner;
        self.buttons.push(Btn {
            rect,
            action,
            enabled,
            owner,
        });
    }

    fn win(&self, app: App) -> Option<&Win> {
        self.windows.iter().find(|w| w.app == app)
    }

    fn is_open(&self, app: App) -> bool {
        self.win(app).is_some()
    }

    /// Focused app = topmost non-minimized window.
    fn focused(&self) -> Option<App> {
        if let Some(app) = self.drag_base_app {
            return Some(app);
        }
        self.windows
            .iter()
            .rev()
            .find(|w| !w.minimized)
            .map(|w| w.app)
    }

    fn open_app(&mut self, app: App) {
        self.start_open = false;
        if let Some(pos) = self.windows.iter().position(|w| w.app == app) {
            let mut win = self.windows.remove(pos);
            win.minimized = false;
            self.windows.push(win);
        } else {
            let rect = clamp_rect(app.default_rect(), self.screen);
            self.windows.push(Win {
                app,
                rect,
                restore: rect,
                minimized: false,
                maximized: false,
            });
        }
        self.geom_dirty = true;
    }

    fn close_app(&mut self, app: App) {
        self.windows.retain(|w| w.app != app);
        if self.form_edit.map(|f| f.app()) == Some(app) {
            self.form_edit = None;
        }
        if app == App::Backup {
            self.peer_form_token.clear();
        }
        if app == App::Storage {
            self.pool_form_confirm.clear();
        }
        if app == App::Settings {
            self.edit_def = None;
            self.text_edit = None;
            self.edit_error.clear();
        }
        if app == App::Console {
            self.console_typing = false;
        }
        self.geom_dirty = true;
    }

    fn focus_app(&mut self, app: App) {
        if let Some(pos) = self.windows.iter().position(|w| w.app == app) {
            let win = self.windows.remove(pos);
            self.windows.push(win);
            self.geom_dirty = true;
        }
    }

    fn minimize_app(&mut self, app: App) {
        if let Some(win) = self.windows.iter_mut().find(|w| w.app == app) {
            win.minimized = true;
        }
        if app == App::Console {
            self.console_typing = false;
        }
        self.geom_dirty = true;
    }

    fn toggle_maximize(&mut self, app: App) {
        let (sw, sh) = self.screen;
        if let Some(win) = self.windows.iter_mut().find(|w| w.app == app) {
            if win.maximized {
                win.rect = clamp_rect(win.restore, self.screen);
                win.maximized = false;
            } else {
                win.restore = win.rect;
                win.rect = (0, 0, sw, sh - TASKBAR_H);
                win.maximized = true;
            }
            win.minimized = false;
        }
        self.focus_app(app);
        self.geom_dirty = true;
    }

    /// Alt+Tab: cycle focus through non-minimized windows.
    fn cycle_focus(&mut self) {
        let visible: Vec<App> = self
            .windows
            .iter()
            .filter(|w| !w.minimized)
            .map(|w| w.app)
            .collect();
        if visible.len() < 2 {
            return;
        }
        // Bring the bottom-most visible window to the top: repeated
        // Alt+Tab walks through every window.
        let next = visible[0];
        self.focus_app(next);
    }
}

fn open_editor(ui: &mut Ui, snap: &Snap, is_new: bool) {
    let mut def = if is_new {
        let cfg = crate::vm::config_snapshot();
        let id = crate::vm::next_free_room(&cfg);
        if id > 999 || cfg.vms.iter().any(|v| v.id == id) {
            ui.set_message("VM IDに空きがありません");
            return;
        }
        let mut def = crate::vm::new_default(id, &format!("vm{id}"));
        let _ = crate::vm::apply_guest_preset(&mut def, "linux");
        def
    } else {
        let Some(id) = ui.selected else {
            ui.set_message("VMを選択してください");
            return;
        };
        let Some(status) = snap.statuses.iter().find(|s| s.def.id == id) else {
            ui.set_message(format!("VM {id} がありません"));
            return;
        };
        status.def.clone()
    };
    def.normalize();
    ui.edit_migrated_orig = def.migrated_to.clone();
    ui.edit_def = Some(def);
    ui.edit_is_new = is_new;
    ui.edit_row = 0;
    ui.edit_scroll = 0;
    ui.edit_error.clear();
    ui.text_edit = None;
    ui.edit_isos = crate::vm::list_media_all()
        .into_iter()
        .filter(|m| matches!(m.kind, "iso" | "disk"))
        .map(|m| m.name)
        .collect();
    ui.edit_kernel_images = crate::vm::list_media_all()
        .into_iter()
        .filter(|m| matches!(m.kind, "kernel" | "disk"))
        .map(|m| m.name)
        .collect();
    ui.edit_disk_images = crate::vm::list_disk_images()
        .into_iter()
        .map(|m| m.name)
        .collect();
    ui.edit_floppies = crate::vm::list_floppy()
        .into_iter()
        .map(|m| m.name)
        .collect();
    ui.edit_roms = crate::vm::list_media_all()
        .into_iter()
        .filter(|m| m.kind == "rom")
        .map(|m| m.name)
        .collect();
    ui.edit_retro_media = crate::vm::list_media_all()
        .into_iter()
        .map(|m| m.name)
        .collect();
    // Creation starts in the step wizard; editing uses the full editor.
    ui.edit_step = if is_new { Some(0) } else { None };
    ui.edit_last_step = 0;
    ui.edit_preset = "linux".into();
    ui.edit_media_kind = "none".into();
    ui.edit_media_name.clear();
    ui.edit_start_after = false;
    ui.edit_iso_images = crate::vm::list_media_all()
        .into_iter()
        .filter(|m| m.kind == "iso")
        .map(|m| m.name)
        .collect();
    ui.edit_templates = crate::vm::config_snapshot()
        .templates
        .iter()
        .map(|t| (t.slug.clone(), t.name.clone(), t.virtual_gib))
        .collect();
    ui.open_app(App::Settings);
}

fn cancel_editor(ui: &mut Ui) {
    ui.set_message(if ui.edit_is_new {
        "VM作成をキャンセルしました"
    } else {
        "変更を破棄しました"
    });
    ui.close_app(App::Settings);
    if ui.is_open(App::Vms) {
        ui.focus_app(App::Vms);
    }
}

/// Mirror the structured settings into the legacy flat fields, so the
/// saved definition is consistent whichever side normalize() favours.
fn sync_legacy(def: &mut crate::vm::VmDef) {
    if let Some(disk) = def.disks.first() {
        def.disk_gib = disk.size_gib;
        def.disk_bus = disk.bus.clone();
    }
    if let Some(nic) = def.nics.first() {
        def.nic_model = nic.model.clone();
        def.forwards = nic.forwards.clone();
    }
    def.iso = def.cdroms.first().cloned().unwrap_or_default();
    def.boot = if def.boot_order.starts_with("cdrom") {
        "cdrom".into()
    } else {
        "disk".into()
    };
}

fn save_editor(ui: &mut Ui, snap: &Snap) {
    if ui.edit_busy {
        ui.edit_error = "処理中です（完了を待ってください）".into();
        return;
    }
    crate::vm::set_config_source("gui");
    if ui.editor_running(snap) {
        ui.edit_error = "稼働中のため変更できません（停止してから編集）".into();
        return;
    }
    let Some(mut def) = ui.edit_def.clone() else {
        return;
    };
    // Preserve empty CD slots (unit positions); only trailing
    // empties are dropped.
    while def.cdroms.last().map(|c| c.is_empty()).unwrap_or(false) {
        def.cdroms.pop();
    }
    sync_legacy(&mut def);
    def.normalize();
    sync_legacy(&mut def);
    def.vcpu = def
        .sockets
        .saturating_mul(def.cores)
        .saturating_mul(def.threads)
        .max(1);
    let is_new = ui.edit_is_new;
    if is_new {
        // Wizard media selection must be complete before creating
        // (e.g. ISO kind with nothing chosen).
        let cfg = crate::vm::config_snapshot();
        if let Err(e) =
            crate::vm::wizard_validate_step(1, &def, &cfg, &ui.edit_media_kind, &ui.edit_media_name)
        {
            if ui.edit_step.is_some() {
                wizard_goto(ui, 1);
            }
            ui.edit_error = e;
            return;
        }
    }
    // Run create/edit/clone (+ optional start) on a worker: a
    // large convert must not freeze the desktop for minutes, and
    // input queued meanwhile is drained, not replayed (C-M5).
    ui.edit_busy = true;
    ui.edit_error = "処理中です…（ディスク変換中は時間がかかります）".into();
    let media_kind = ui.edit_media_kind.clone();
    let media_name = ui.edit_media_name.clone();
    let start_after = ui.edit_start_after;
    let tx = ui.edit_tx.clone();
    std::thread::spawn(move || {
        crate::vm::set_config_source("gui");
        let result = if is_new && media_kind == "template" {
            crate::vm::clone_template(&media_name, def)
        } else if is_new {
            crate::vm::create_vm(def)
        } else {
            crate::vm::edit_vm(def)
        };
        let result = result.map(|saved| {
            let mut message = if is_new {
                format!("VM {} を作成しました", saved.id)
            } else {
                format!("VM {} の設定を保存しました", saved.id)
            };
            if is_new && start_after {
                match crate::vm::start_vm(saved.id) {
                    Ok(_) => message.push_str("（起動しました）"),
                    Err(e) => message.push_str(&format!("。ただし起動に失敗しました: {e}")),
                }
            }
            (saved.id, message)
        });
        let _ = tx.send(EditResult { is_new, result });
    });
}

fn cycle(options: &[&str], current: &str, delta: i32) -> String {
    match options.iter().position(|o| *o == current) {
        Some(p) => {
            let n = options.len() as i32;
            options[(p as i32 + delta).rem_euclid(n) as usize].to_string()
        }
        // Unknown current value (from config): first step lands on a
        // known option instead of silently keeping the unknown one.
        None => {
            if delta < 0 {
                options[options.len() - 1].to_string()
            } else {
                options[0].to_string()
            }
        }
    }
}

fn step(current: u32, delta: i32, amount: i32, min: i64, max: i64) -> u32 {
    // Directional clamp: stepping down from an out-of-range
    // config value moves toward the range by one step instead
    // of jumping straight to the bound (and vice versa).
    let cur = current as i64;
    let next = cur + delta as i64 * amount as i64;
    let clamped = if delta > 0 {
        if cur >= max {
            cur
        } else {
            next.min(max)
        }
    } else if delta < 0 {
        if cur <= min {
            cur
        } else {
            next.max(min)
        }
    } else {
        cur
    };
    clamped.max(0) as u32
}

fn start_text_edit(ui: &mut Ui, field: &FieldId) {
    let Some(def) = &ui.edit_def else { return };
    let buffer = match field {
        FieldId::Name => def.name.clone(),
        FieldId::NicMac(i) => def.nics.get(*i).map(|n| n.mac.clone()).unwrap_or_default(),
        FieldId::NicForwards(i) => def
            .nics
            .get(*i)
            .map(|n| crate::vm::render_forwards(&n.forwards))
            .unwrap_or_default(),
        FieldId::Notes => def.notes.clone(),
        FieldId::KernelAppend => def.kernel_append.clone(),
        FieldId::SerialTarget(i) => def
            .serials
            .get(*i)
            .map(|s| s.target.clone())
            .unwrap_or_default(),
        FieldId::NicBridge(i) => def
            .nics
            .get(*i)
            .map(|n| {
                if n.bridge.is_empty() {
                    "vmbr0".into()
                } else {
                    n.bridge.clone()
                }
            })
            .unwrap_or_default(),
        FieldId::PciRomfile(i) => def
            .pci_passthrough
            .get(*i)
            .map(|d| d.romfile.clone())
            .unwrap_or_default(),
        FieldId::AudioDevice => def.audio_device.clone(),
        FieldId::VncPassword => def.vnc_password.clone(),
        FieldId::SpicePassword => def.spice_password.clone(),
        FieldId::UsbPassthrough => def.usb_passthrough.join(","),
        FieldId::FwSrc(i) => def
            .fw_rules
            .get(*i)
            .map(|r| r.src.clone())
            .unwrap_or_default(),
        FieldId::FwDst(i) => def
            .fw_rules
            .get(*i)
            .map(|r| r.dst.clone())
            .unwrap_or_default(),
        FieldId::FwPort(i) => def
            .fw_rules
            .get(*i)
            .map(|r| r.dst_port.clone())
            .unwrap_or_default(),
        FieldId::FwNote(i) => def
            .fw_rules
            .get(*i)
            .map(|r| r.note.clone())
            .unwrap_or_default(),
        _ => return,
    };
    ui.text_edit = Some(TextEdit {
        buffer,
        field: field.clone(),
    });
    ui.edit_error.clear();
}

/// Commit the text buffer. On a validation error the editor stays in
/// text-entry mode and shows the error.
fn commit_text_edit(ui: &mut Ui) -> bool {
    let Some(edit) = &ui.text_edit else {
        return true;
    };
    let (field, buffer) = (edit.field.clone(), edit.buffer.clone());
    let Some(def) = &mut ui.edit_def else {
        ui.text_edit = None;
        return true;
    };
    let result: Result<(), String> = (|| {
        match &field {
            FieldId::Name => {
                let name = buffer.trim().to_string();
                if name.is_empty() {
                    return Err("VM名を入力してください".into());
                }
                if name.chars().count() > 48 {
                    return Err("VM名は48文字以内にしてください".into());
                }
                def.name = name;
            }
            FieldId::NicMac(i) => {
                let mac = buffer.trim().to_string();
                if !mac.is_empty() && !crate::vm::valid_mac(&mac) {
                    return Err("MACアドレスは 52:54:00:xx:xx:xx 形式、空欄で自動生成です".into());
                }
                if let Some(nic) = def.nics.get_mut(*i) {
                    nic.mac = mac;
                }
            }
            FieldId::NicForwards(i) => {
                let forwards = crate::vm::parse_forwards(buffer.trim())?;
                if let Some(nic) = def.nics.get_mut(*i) {
                    nic.forwards = forwards;
                }
            }
            FieldId::Notes => def.notes = buffer.clone(),
            FieldId::KernelAppend => {
                let v = buffer.trim().to_string();
                if v.chars().count() > 512 || v.chars().any(|c| c.is_control()) {
                    return Err("カーネル引数は512文字以内の1行にしてください".into());
                }
                def.kernel_append = v;
            }
            FieldId::SerialTarget(i) => {
                let target = buffer.trim().to_string();
                if target.contains('|') || target.contains(';') {
                    return Err("接続先に | と ; は使えません".into());
                }
                if let Some(serial) = def.serials.get_mut(*i) {
                    serial.target = target;
                }
            }
            FieldId::NicBridge(i) => {
                let name = buffer.trim().to_string();
                if !crate::vm::valid_iface_name(&name) {
                    return Err("ブリッジ名が不正です（例 vmbr0）".into());
                }
                if let Some(nic) = def.nics.get_mut(*i) {
                    nic.bridge = name;
                }
            }
            FieldId::PciRomfile(i) => {
                let name = buffer.trim().to_string();
                if let Some(entry) = def.pci_passthrough.get_mut(*i) {
                    entry.romfile = name;
                } else if !name.is_empty() {
                    return Err("先にPCIデバイスを選択してください".into());
                }
            }
            FieldId::AudioDevice => def.audio_device = buffer.trim().to_string(),
            FieldId::VncPassword => {
                let pw = buffer.trim().to_string();
                if !pw.is_empty() && !crate::vm::valid_vnc_password(&pw) {
                    return Err(
                        "外部VNCパスワードは4〜8文字の半角英数記号（空白・=・,・;不可）です".into(),
                    );
                }
                def.vnc_password = pw;
            }
            FieldId::SpicePassword => {
                let pw = buffer.trim().to_string();
                if !pw.is_empty() && !crate::spice::valid_spice_password(&pw) {
                    return Err("SPICEパスワードは英数字8〜32文字です（空欄で自動生成）".into());
                }
                def.spice_password = pw;
            }
            FieldId::UsbPassthrough => {
                let entries: Vec<String> = buffer
                    .split(',')
                    .map(|e| e.trim().to_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect();
                for entry in &entries {
                    if crate::vm::parse_usb_passthrough(entry).is_none() {
                        return Err(format!(
                            "USB指定が不正です: {entry}（例 0403:6001 または @2:3、カンマ区切り）"
                        ));
                    }
                }
                def.usb_passthrough = entries;
            }
            FieldId::FwSrc(i) | FieldId::FwDst(i) | FieldId::FwPort(i) | FieldId::FwNote(i) => {
                let Some(rule) = def.fw_rules.get_mut(*i) else {
                    return Err("対象のFWルールがありません".into());
                };
                let mut cand = rule.clone();
                match field {
                    FieldId::FwSrc(_) => cand.src = buffer.trim().to_string(),
                    FieldId::FwDst(_) => cand.dst = buffer.trim().to_string(),
                    FieldId::FwPort(_) => cand.dst_port = buffer.trim().to_string(),
                    _ => cand.note = buffer.trim().to_string(),
                }
                cand.validate()?;
                *rule = cand;
            }
            _ => {}
        }
        Ok(())
    })();
    match result {
        Ok(()) => {
            ui.text_edit = None;
            ui.edit_error.clear();
            true
        }
        Err(e) => {
            ui.edit_error = e;
            false
        }
    }
}

/// Adjust / activate one editor field. delta is -1/+1 for Left/Right
/// (and the [-]/[+] click zones); activate is Enter / value click.
fn adjust_field(ui: &mut Ui, snap: &Snap, field: &FieldId, delta: i32, activate: bool) {
    if *field == FieldId::Cancel {
        if activate {
            cancel_editor(ui);
        }
        return;
    }
    if ui.editor_running(snap) {
        ui.edit_error = "稼働中のため変更できません（停止してから編集）".into();
        return;
    }
    if *field == FieldId::Save {
        if activate {
            save_editor(ui, snap);
        }
        return;
    }
    // Creation-wizard fields manipulate wizard state + working def.
    match field {
        FieldId::WizardGoto(step) => {
            if activate {
                wizard_goto(ui, *step);
            }
            return;
        }
        FieldId::WizardAdvanced => {
            if activate {
                ui.edit_last_step = ui.edit_step.unwrap_or(6);
                ui.edit_step = None;
                ui.edit_row = 0;
                ui.edit_scroll = 0;
                ui.edit_error.clear();
            }
            return;
        }
        FieldId::WizardBackToSteps => {
            if activate {
                wizard_goto(ui, ui.edit_last_step);
            }
            return;
        }
        FieldId::WizardStartAfter => {
            ui.edit_start_after = !ui.edit_start_after;
            return;
        }
        FieldId::WizardPreset => {
            let dir = if delta != 0 { delta } else { 1 };
            let next = cycle(&WIZARD_PRESETS, &ui.edit_preset.clone(), dir);
            ui.edit_preset = next.clone();
            if let Some(def) = &mut ui.edit_def {
                let keep_name = def.name.clone();
                let keep_id = def.id;
                if let Err(e) = crate::vm::apply_guest_preset(def, &next) {
                    // Retro presets are arch presets first: if the
                    // core has no guest preset for them, applying
                    // the arch preset is the whole setup.
                    if crate::retro::is_retro_arch(&next) {
                        if let Err(e2) = crate::vm::apply_arch_preset(def, &next) {
                            ui.edit_error = e2;
                            return;
                        }
                    } else {
                        ui.edit_error = e;
                        return;
                    }
                }
                def.name = keep_name;
                def.id = keep_id;
            }
            apply_wizard_media(ui);
            ui.edit_error.clear();
            return;
        }
        FieldId::WizardMediaKind => {
            let dir = if delta != 0 { delta } else { 1 };
            ui.edit_media_kind = cycle(&WIZARD_MEDIA_KINDS, &ui.edit_media_kind.clone(), dir);
            let options: Vec<String> = match ui.edit_media_kind.as_str() {
                "iso" => ui.edit_iso_images.clone(),
                "img" => ui.edit_disk_images.clone(),
                "template" => ui
                    .edit_templates
                    .iter()
                    .map(|(slug, _, _)| slug.clone())
                    .collect(),
                _ => Vec::new(),
            };
            if !options.contains(&ui.edit_media_name) {
                ui.edit_media_name = options.first().cloned().unwrap_or_default();
            }
            apply_wizard_media(ui);
            ui.edit_error.clear();
            return;
        }
        FieldId::WizardMedia => {
            let dir = if delta != 0 { delta } else { 1 };
            let options: Vec<String> = match ui.edit_media_kind.as_str() {
                "iso" => ui.edit_iso_images.clone(),
                "img" => ui.edit_disk_images.clone(),
                "template" => ui
                    .edit_templates
                    .iter()
                    .map(|(slug, _, _)| slug.clone())
                    .collect(),
                _ => Vec::new(),
            };
            if options.is_empty() {
                ui.edit_error =
                    "選択できるメディアがありません（Web GUIの「イメージ」からアップロード）"
                        .into();
                return;
            }
            let refs: Vec<&str> = options.iter().map(|v| v.as_str()).collect();
            ui.edit_media_name = cycle(&refs, &ui.edit_media_name.clone(), dir);
            apply_wizard_media(ui);
            ui.edit_error.clear();
            return;
        }
        _ => {}
    }
    let dir = if delta != 0 { delta } else { 1 };
    let isos = ui.edit_isos.clone();
    let disk_images = ui.edit_disk_images.clone();
    let kernel_images = ui.edit_kernel_images.clone();
    let floppies = ui.edit_floppies.clone();
    let roms = ui.edit_roms.clone();
    let retro_media = ui.edit_retro_media.clone();
    let migrated_orig = ui.edit_migrated_orig.clone();
    let mut error = String::new();
    {
        let Some(def) = &mut ui.edit_def else { return };
        match field {
            FieldId::Id => def.id = step(def.id, dir, 1, 100, 999),
            FieldId::Name
            | FieldId::NicMac(_)
            | FieldId::NicForwards(_)
            | FieldId::Notes
            | FieldId::KernelAppend
            | FieldId::SerialTarget(_)
            | FieldId::NicBridge(_)
            | FieldId::PciRomfile(_)
            | FieldId::AudioDevice
            | FieldId::VncPassword
            | FieldId::SpicePassword
            | FieldId::UsbPassthrough
            | FieldId::FwSrc(_)
            | FieldId::FwDst(_)
            | FieldId::FwPort(_)
            | FieldId::FwNote(_) => {
                if activate {
                    // Handled below, outside the def borrow.
                }
            }
            FieldId::GuestOs => {
                def.guest_os = cycle(&GUEST_OS, &def.guest_os, dir);
                if def.guest_os == "fmtowns" && def.arch != "fmtowns" {
                    let _ = crate::vm::apply_arch_preset(def, "fmtowns");
                }
            }
            FieldId::TownsRom => {
                let mut options: Vec<String> = vec![String::new()];
                for name in &roms {
                    if !options.contains(name) {
                        options.push(name.clone());
                    }
                }
                if !def.towns_rom.is_empty() && !options.contains(&def.towns_rom) {
                    options.push(def.towns_rom.clone());
                }
                let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                def.towns_rom = cycle(&refs, &def.towns_rom.clone(), dir);
            }
            FieldId::RetroCart => {
                let mut options: Vec<String> = vec![String::new()];
                if let Some(spec) = crate::retro::spec_for_arch(&def.arch) {
                    for name in &retro_media {
                        let lower = name.to_lowercase();
                        let ok = spec
                            .media
                            .iter()
                            .flat_map(|m| m.extensions.iter())
                            .any(|ext| lower.ends_with(ext));
                        if ok && !options.contains(name) {
                            options.push(name.clone());
                        }
                    }
                }
                if !def.retro_cart.is_empty() && !options.contains(&def.retro_cart) {
                    options.push(def.retro_cart.clone());
                }
                if options.len() == 1 {
                    error =
                        "選択できるメディアがありません（Web GUIの「イメージ」からアップロード）"
                            .into();
                } else {
                    let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                    def.retro_cart = cycle(&refs, &def.retro_cart.clone(), dir);
                }
            }
            FieldId::SecureBoot => {
                if def.secure_boot {
                    def.secure_boot = false;
                } else {
                    // Secure Boot requires x86_64 + UEFI + q35
                    // (SMM); align the working copy instead of
                    // failing at save, and refuse other arches.
                    let cfg = crate::secboot::SecBootCfg::new(
                        true,
                        crate::secboot::TpmKind::parse(&def.tpm).unwrap_or_default(),
                    );
                    match cfg.validate(&def.arch, "uefi", "q35") {
                        Ok(()) => {
                            def.secure_boot = true;
                            def.firmware = "uefi".into();
                            def.machine = "q35".into();
                            error = "Secure Boot有効化に合わせUEFI+q35にしました（切替時はNVRAMが再作成されます）".into();
                        }
                        Err(e) => error = e,
                    }
                }
            }
            FieldId::Tpm => {
                let next = cycle(
                    &["none", "tpm2-tis", "tpm2-crb", "tpm1.2-tis"],
                    if def.tpm.is_empty() { "none" } else { &def.tpm },
                    dir,
                );
                let kind = crate::secboot::TpmKind::parse(&next).unwrap_or_default();
                let cfg = crate::secboot::SecBootCfg::new(def.secure_boot, kind);
                match cfg.validate(&def.arch, &def.firmware, &def.machine) {
                    Ok(()) => def.tpm = kind.as_str().to_string(),
                    Err(e) => {
                        // Keep the old value; say why (e.g. TPM on a
                        // retro/ARM guest, or Secure Boot already on
                        // with a non-q35 machine edited afterwards).
                        if kind == crate::secboot::TpmKind::None {
                            def.tpm = kind.as_str().to_string();
                        } else {
                            error = e;
                        }
                    }
                }
            }
            FieldId::FwEnabled(i) => {
                if let Some(rule) = def.fw_rules.get_mut(*i) {
                    rule.enabled = !rule.enabled;
                }
            }
            FieldId::FwDirection(i) => {
                if let Some(rule) = def.fw_rules.get_mut(*i) {
                    rule.direction = cycle(&["out", "in", "both"], &rule.direction.clone(), dir);
                }
            }
            FieldId::FwAction(i) => {
                if let Some(rule) = def.fw_rules.get_mut(*i) {
                    rule.action = cycle(&["drop", "accept"], &rule.action.clone(), dir);
                }
            }
            FieldId::FwProto(i) => {
                if let Some(rule) = def.fw_rules.get_mut(*i) {
                    let next = cycle(&["any", "tcp", "udp", "icmp"], &rule.proto.clone(), dir);
                    // A port with any/icmp is invalid; clear it
                    // when leaving tcp/udp so save cannot fail.
                    if !matches!(next.as_str(), "tcp" | "udp") {
                        rule.dst_port.clear();
                    }
                    rule.proto = next;
                }
            }
            FieldId::FwDelete(i) => {
                if activate && *i < def.fw_rules.len() {
                    def.fw_rules.remove(*i);
                }
            }
            FieldId::FwAdd => {
                if activate {
                    if def.fw_rules.len() >= 64 {
                        error = "ファイアウォールルールは1VMあたり64件までです".into();
                    } else {
                        def.fw_rules.push(crate::ops2::VmFwRule::default());
                    }
                }
            }
            FieldId::Arch => {
                let ids: Vec<&str> = crate::vm::ARCHES.iter().map(|a| a.id).collect();
                let next = cycle(&ids, &def.arch, dir);
                let _ = crate::vm::apply_arch_preset(def, &next);
                if !matches!(def.arch.as_str(), "x86_64" | "i386")
                    && (def.video == "qxl" || def.spice_enabled)
                {
                    if def.video == "qxl" {
                        def.video = "std".into();
                    }
                    def.spice_enabled = false;
                    def.spice_external = false;
                    error = "QXL/SPICEはx86_64/i386のみのため無効化しました".into();
                }
            }
            FieldId::Sockets => def.sockets = step(def.sockets, dir, 1, 1, 16),
            FieldId::Cores => def.cores = step(def.cores, dir, 1, 1, 64),
            FieldId::Threads => def.threads = step(def.threads, dir, 1, 1, 8),
            FieldId::CpuModel => def.cpu_model = cycle(&CPU_MODELS, &def.cpu_model, dir),
            FieldId::Machine => {
                def.machine = cycle(
                    &["pc", "q35", "fmtowns", "pc98", "x68000", "msx"],
                    &def.machine,
                    dir,
                )
            }
            FieldId::NestedVirt => def.nested_virt = !def.nested_virt,
            FieldId::HvEnlighten => {
                def.hv_enlighten = cycle(&["auto", "on", "off"], &def.hv_enlighten, dir)
            }
            FieldId::Ram => {
                if def.arch == "fmtowns" {
                    def.ram_mib = step(def.ram_mib, dir, 1, 1, 6)
                } else if let Some(spec) = crate::retro::spec_for_arch(&def.arch) {
                    def.ram_mib = step(def.ram_mib, dir, 1, 1, spec.max_ram_mib.max(1) as i64)
                } else {
                    let amount = if def.ram_mib < 128 { 16 } else { 256 };
                    def.ram_mib = step(def.ram_mib, dir, amount, 16, 262144)
                }
            }
            FieldId::Balloon => def.balloon = !def.balloon,
            FieldId::DiskSize(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    d.size_gib = step(d.size_gib, dir, 1, 1, 4096);
                }
            }
            FieldId::DiskBus(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    d.bus = cycle(&DISK_BUSES, &d.bus, dir);
                }
            }
            FieldId::DiskCache(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    d.cache = cycle(&DISK_CACHES, &d.cache, dir);
                }
            }
            FieldId::DiskDiscard(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    d.discard = !d.discard;
                }
            }
            FieldId::DiskBoot(i) => def.boot_disk = *i as u32,
            FieldId::DiskSource(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    let mut options: Vec<String> = vec![String::new()];
                    for name in &disk_images {
                        if !options.contains(name) {
                            options.push(name.clone());
                        }
                    }
                    if !d.source.is_empty() && !options.contains(&d.source) {
                        options.push(d.source.clone());
                    }
                    let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                    d.source = cycle(&refs, &d.source.clone(), dir);
                    if d.source.is_empty() {
                        d.format.clear();
                        d.readonly = false;
                        d.copy_source = false;
                    }
                }
            }
            FieldId::DiskSourceMode(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    if !d.source.is_empty() {
                        d.copy_source = !d.copy_source;
                    }
                }
            }
            FieldId::DiskReadonly(i) => {
                if let Some(d) = def.disks.get_mut(*i) {
                    d.readonly = !d.readonly;
                }
            }
            FieldId::DiskAdd => {
                if activate {
                    if def.disks.len() >= 8 {
                        error = "ディスクは最大8台です".into();
                    } else {
                        def.disks.push(crate::vm::DiskDef {
                            size_gib: 8,
                            bus: "virtio".into(),
                            cache: "writeback".into(),
                            discard: true,
                            source: String::new(),
                            format: String::new(),
                            readonly: false,
                            copy_source: false,
                        });
                    }
                }
            }
            FieldId::DiskRemove => {
                if activate {
                    if def.disks.len() <= 1 {
                        error = "ディスクは最低1台必要です".into();
                    } else {
                        def.disks.pop();
                        if def.boot_disk as usize >= def.disks.len() {
                            def.boot_disk = (def.disks.len() - 1) as u32;
                        }
                    }
                }
            }
            FieldId::Cdrom(i) => {
                while def.cdroms.len() <= *i {
                    def.cdroms.push(String::new());
                }
                let mut options: Vec<String> = vec![String::new()];
                for name in &isos {
                    if !options.contains(name) {
                        options.push(name.clone());
                    }
                }
                let current = def.cdroms[*i].clone();
                if !current.is_empty() && !options.contains(&current) {
                    options.push(current.clone());
                }
                let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                def.cdroms[*i] = cycle(&refs, &current, dir);
            }
            FieldId::NicModel(i) => {
                if let Some(n) = def.nics.get_mut(*i) {
                    n.model = cycle(&NIC_MODELS, &n.model, dir);
                }
            }
            FieldId::NicConnected(i) => {
                if let Some(n) = def.nics.get_mut(*i) {
                    n.connected = !n.connected;
                }
            }
            FieldId::NicMode(i) => {
                if let Some(n) = def.nics.get_mut(*i) {
                    n.mode = cycle(&["nat", "bridge"], &n.mode, dir);
                    if n.mode == "bridge" && n.bridge.is_empty() {
                        n.bridge = "vmbr0".into();
                    }
                }
            }
            FieldId::NicVlan(i) => {
                if let Some(n) = def.nics.get_mut(*i) {
                    let next = (n.vlan as i32 + dir).clamp(0, 4094);
                    n.vlan = next as u16;
                }
            }
            FieldId::PciAddr(i) => {
                let mut options: Vec<String> = vec![String::new()];
                for d in crate::hostdev::list_pci_devices() {
                    options.push(d.addr);
                }
                let current = def
                    .pci_passthrough
                    .get(*i)
                    .map(|d| d.addr.clone())
                    .unwrap_or_default();
                if !current.is_empty() && !options.contains(&current) {
                    options.push(current.clone());
                }
                let refs: Vec<&str> = options.iter().map(|v| v.as_str()).collect();
                let next = cycle(&refs, &current, dir);
                if next.is_empty() {
                    if *i < def.pci_passthrough.len() {
                        def.pci_passthrough.remove(*i);
                    }
                } else {
                    while def.pci_passthrough.len() <= *i {
                        def.pci_passthrough.push(crate::vm::PciDef {
                            addr: String::new(),
                            romfile: String::new(),
                            x_vga: false,
                        });
                    }
                    def.pci_passthrough[*i].addr = next;
                    def.pci_passthrough.retain(|d| !d.addr.is_empty());
                }
            }
            FieldId::PciXvga(i) => {
                if let Some(entry) = def.pci_passthrough.get_mut(*i) {
                    entry.x_vga = !entry.x_vga;
                } else {
                    error = "先にPCIデバイスを選択してください".into();
                }
            }
            FieldId::PciAcsAck => def.pci_acs_ack = !def.pci_acs_ack,
            FieldId::NicAdd => {
                if activate {
                    if def.nics.len() >= 4 {
                        error = "NICは最大4個です".into();
                    } else {
                        def.nics.push(crate::vm::NicDef::nat("virtio"));
                    }
                }
            }
            FieldId::NicRemove => {
                if activate {
                    if def.nics.len() <= 1 {
                        error = "NICは最低1個必要です".into();
                    } else {
                        def.nics.pop();
                    }
                }
            }
            FieldId::Video => {
                // qxl is x86-only; skip it in the cycle elsewhere
                // so an invalid combination cannot be picked.
                let mut next = cycle(&VIDEO_MODELS, &def.video, dir);
                if next == "qxl" && !matches!(def.arch.as_str(), "x86_64" | "i386") {
                    next = cycle(&VIDEO_MODELS, &next, dir);
                    error = "QXLビデオはx86_64/i386ゲストのみです".into();
                }
                def.video = next;
            }
            FieldId::Vram => def.vram_mib = step(def.vram_mib, dir, 4, 4, 256),
            FieldId::Vnc => def.vnc_enabled = !def.vnc_enabled,
            FieldId::VncExternal => {
                def.vnc_external = !def.vnc_external;
                if def.vnc_external {
                    def.vnc_enabled = true;
                    if def.vnc_password.is_empty() {
                        def.vnc_password = crate::vm::generate_vnc_password();
                    }
                }
            }
            FieldId::VncBind => def.vnc_bind = cycle(&["host", "all"], &def.vnc_bind.clone(), dir),
            FieldId::Pool => {
                let mut options: Vec<String> = vec![crate::pool::DEFAULT_POOL_ID.into()];
                for pool in crate::settings::get().pools {
                    if !options.contains(&pool.id) {
                        options.push(pool.id);
                    }
                }
                if !def.pool.is_empty() && !options.contains(&def.pool) {
                    options.push(def.pool.clone());
                }
                let refs: Vec<&str> = options.iter().map(|v| v.as_str()).collect();
                let current = if def.pool.is_empty() {
                    crate::pool::DEFAULT_POOL_ID.to_string()
                } else {
                    def.pool.clone()
                };
                def.pool = cycle(&refs, &current, dir);
            }
            FieldId::Spice => {
                if def.spice_enabled {
                    def.spice_enabled = false;
                    def.spice_external = false;
                } else if matches!(def.arch.as_str(), "x86_64" | "i386") {
                    def.spice_enabled = true;
                    if def.spice_password.is_empty() {
                        def.spice_password = crate::spice::generate_spice_password();
                    }
                } else {
                    error = "SPICEコンソールはx86_64/i386ゲストのみです".into();
                }
            }
            FieldId::SpiceExternal => {
                if def.spice_external {
                    def.spice_external = false;
                } else if matches!(def.arch.as_str(), "x86_64" | "i386") {
                    def.spice_external = true;
                    def.spice_enabled = true;
                    if def.spice_password.is_empty() {
                        def.spice_password = crate::spice::generate_spice_password();
                    }
                } else {
                    error = "SPICEコンソールはx86_64/i386ゲストのみです".into();
                }
            }
            FieldId::MigratedClear => {
                if activate {
                    if migrated_orig.is_empty() {
                        error = "移行済みマークはありません".into();
                    } else if def.migrated_to.is_empty() {
                        def.migrated_to = migrated_orig.clone();
                    } else {
                        def.migrated_to.clear();
                    }
                }
            }
            FieldId::Sound => def.sound = cycle(&SOUND_MODELS, &def.sound, dir),
            FieldId::Usb => def.usb = cycle(&USB_MODELS, &def.usb, dir),
            FieldId::Rtc => def.rtc_base = cycle(&RTC_BASES, &def.rtc_base, dir),
            FieldId::Hpet => def.hpet = !def.hpet,
            FieldId::AudioBackend => {
                def.audio_backend = cycle(&AUDIO_BACKENDS, &def.audio_backend, dir)
            }
            FieldId::SerialBackend(i) => {
                if let Some(serial) = def.serials.get_mut(*i) {
                    serial.backend = cycle(&SERIAL_BACKENDS, &serial.backend, dir);
                }
            }
            FieldId::SerialAdd => {
                if activate {
                    if def.serials.len() >= 4 {
                        error = "シリアルポートは最大4個です".into();
                    } else {
                        def.serials.push(crate::vm::SerialDef {
                            backend: "device".into(),
                            target: String::new(),
                        });
                    }
                }
            }
            FieldId::SerialRemove => {
                if activate {
                    if def.serials.is_empty() {
                        error = "シリアルポートがありません".into();
                    } else {
                        def.serials.pop();
                    }
                }
            }
            FieldId::FloppyImage(i) => {
                let mut options: Vec<String> = vec![String::new()];
                for name in &floppies {
                    if !options.contains(name) {
                        options.push(name.clone());
                    }
                }
                if let Some(floppy) = def.floppies.get_mut(*i) {
                    let current = floppy.image.clone();
                    if !current.is_empty() && !options.contains(&current) {
                        options.push(current.clone());
                    }
                    let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                    floppy.image = cycle(&refs, &current, dir);
                }
            }
            FieldId::FloppyWp(i) => {
                if let Some(floppy) = def.floppies.get_mut(*i) {
                    floppy.write_protect = !floppy.write_protect;
                }
            }
            FieldId::FloppyAdd => {
                if activate {
                    if def.floppies.len() >= 2 {
                        error = "フロッピードライブは最大2台です".into();
                    } else {
                        def.floppies.push(crate::vm::FloppyDef {
                            image: String::new(),
                            write_protect: false,
                        });
                    }
                }
            }
            FieldId::FloppyRemove => {
                if activate {
                    if def.floppies.is_empty() {
                        error = "フロッピードライブがありません".into();
                    } else {
                        def.floppies.pop();
                    }
                }
            }
            FieldId::Kernel | FieldId::Initrd => {
                let mut options: Vec<String> = vec![String::new()];
                for name in &kernel_images {
                    if !options.contains(name) {
                        options.push(name.clone());
                    }
                }
                let current = if *field == FieldId::Kernel {
                    def.kernel.clone()
                } else {
                    def.initrd.clone()
                };
                if !current.is_empty() && !options.contains(&current) {
                    options.push(current.clone());
                }
                let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                let next = cycle(&refs, &current, dir);
                if *field == FieldId::Kernel {
                    def.kernel = next;
                } else {
                    def.initrd = next;
                }
            }
            FieldId::Icount => {
                def.icount = cycle(&["off", "4", "5", "6", "7"], &def.icount.clone(), dir)
            }
            FieldId::Parallel => {
                def.parallel = cycle(&["none", "file"], &def.parallel.clone(), dir)
            }
            FieldId::Firmware => def.firmware = cycle(&FIRMWARES, &def.firmware, dir),
            FieldId::BootOrder => def.boot_order = cycle(&BOOT_ORDERS, &def.boot_order, dir),
            FieldId::BootMenu => def.boot_menu = !def.boot_menu,
            FieldId::BootDelay => def.boot_delay_secs = step(def.boot_delay_secs, dir, 1, 0, 30),
            FieldId::Autostart => def.autostart = !def.autostart,
            FieldId::LowLatencyPreset => {
                if activate {
                    crate::vm::apply_low_latency_preset(def);
                }
            }
            FieldId::LowLatency => {
                def.low_latency = !def.low_latency;
                if def.low_latency {
                    def.balloon = false;
                }
            }
            FieldId::CpuPin => {
                // Cycle: none -> auto -> each single core -> none.
                // Multi-core lists are set from the Web GUI.
                let host = crate::vm::host_cpu_count();
                let mut options: Vec<String> = vec![String::new(), "auto".into()];
                for core in 0..host {
                    options.push(core.to_string());
                }
                if !options.contains(&def.cpu_pin) {
                    options.push(def.cpu_pin.clone());
                }
                let refs: Vec<&str> = options.iter().map(|s| s.as_str()).collect();
                def.cpu_pin = cycle(&refs, &def.cpu_pin.clone(), dir);
            }
            FieldId::Sched => {
                def.sched = cycle(&["normal", "nice", "fifo"], &def.sched.clone(), dir)
            }
            FieldId::MemPrealloc => def.mem_prealloc = !def.mem_prealloc,
            FieldId::Hugepages => def.hugepages = !def.hugepages,
            FieldId::IoThread => def.iothread = !def.iothread,
            FieldId::VhostNet => def.vhost_net = !def.vhost_net,
            FieldId::DiskAio => {
                def.disk_aio = cycle(
                    &["threads", "native", "io_uring"],
                    &def.disk_aio.clone(),
                    dir,
                )
            }
            FieldId::Watchdog => def.watchdog = !def.watchdog,
            FieldId::WatchdogRetries => {
                def.watchdog_max_retries = step(def.watchdog_max_retries, dir, 1, 0, 20)
            }
            FieldId::WatchdogBackoff => {
                def.watchdog_backoff_secs = step(def.watchdog_backoff_secs, dir, 5, 1, 3600)
            }
            FieldId::WatchdogHealth => {
                def.watchdog_health = cycle(
                    &["process", "qmp", "tcp"],
                    &def.watchdog_health.clone(),
                    dir,
                )
            }
            FieldId::WatchdogHealthPort => {
                let cur = def.watchdog_health_port as u32;
                def.watchdog_health_port = step(cur, dir, 1, 0, 65535) as u16;
            }
            FieldId::Wol => def.wol = !def.wol,
            FieldId::AutostartOrder => {
                def.autostart_order = step(def.autostart_order, dir, 1, 0, 999)
            }
            FieldId::AutostartDelay => {
                def.autostart_delay_secs = step(def.autostart_delay_secs, dir, 5, 0, 3600)
            }
            FieldId::Save
            | FieldId::Cancel
            | FieldId::WizardPreset
            | FieldId::WizardMediaKind
            | FieldId::WizardMedia
            | FieldId::WizardStartAfter
            | FieldId::WizardAdvanced
            | FieldId::WizardBackToSteps
            | FieldId::WizardGoto(_) => {}
        }
        def.vcpu = def
            .sockets
            .saturating_mul(def.cores)
            .saturating_mul(def.threads)
            .max(1);
    }
    ui.edit_error = error;
    if activate
        && matches!(
            field,
            FieldId::Name
                | FieldId::NicMac(_)
                | FieldId::NicForwards(_)
                | FieldId::Notes
                | FieldId::KernelAppend
                | FieldId::SerialTarget(_)
                | FieldId::NicBridge(_)
                | FieldId::PciRomfile(_)
                | FieldId::AudioDevice
                | FieldId::VncPassword
                | FieldId::SpicePassword
                | FieldId::UsbPassthrough
                | FieldId::FwSrc(_)
                | FieldId::FwDst(_)
                | FieldId::FwPort(_)
                | FieldId::FwNote(_)
        )
    {
        start_text_edit(ui, field);
    }
    // Keep the selection on the same field after structural changes
    // (disk/NIC add/remove shifts selectable indices).
    if let Some(def) = &ui.edit_def {
        let fields = selectable_fields(&current_rows(ui, def));
        if let Some(pos) = fields.iter().position(|f| f == field) {
            ui.edit_row = pos;
        } else if !fields.is_empty() {
            ui.edit_row = ui.edit_row.min(fields.len() - 1);
        }
    }
}

/// evdev keycode -> ASCII character for text entry (US layout).
/// Japanese text entry is not feasible on the console; existing
/// Japanese values are preserved unless edited.
fn key_char(code: u16, shift: bool, caps: bool) -> Option<char> {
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
    if normal.is_ascii_alphabetic() {
        Some(if shift ^ caps { shifted } else { normal })
    } else {
        Some(if shift { shifted } else { normal })
    }
}

fn editor_key(ui: &mut Ui, snap: &Snap, code: u16) {
    if ui.text_edit.is_some() {
        match code {
            KEY_ESC => {
                ui.text_edit = None;
                ui.edit_error.clear();
            }
            KEY_ENTER => {
                commit_text_edit(ui);
            }
            KEY_TAB => {
                if commit_text_edit(ui) {
                    ui.edit_row += 1;
                }
            }
            KEY_F9 => {
                if commit_text_edit(ui) {
                    save_editor(ui, snap);
                }
            }
            KEY_BACKSPACE | KEY_DELETE => {
                if let Some(edit) = &mut ui.text_edit {
                    edit.buffer.pop();
                }
            }
            _ => {
                if let Some(ch) = key_char(code, ui.shift, ui.caps) {
                    if let Some(edit) = &mut ui.text_edit {
                        if edit.buffer.chars().count() < 240 {
                            edit.buffer.push(ch);
                        }
                    }
                }
            }
        }
        return;
    }
    let Some(def) = &ui.edit_def else { return };
    let rows = current_rows(ui, def);
    let fields = selectable_fields(&rows);
    if fields.is_empty() {
        return;
    }
    ui.edit_row = ui.edit_row.min(fields.len() - 1);
    match code {
        KEY_UP => ui.edit_row = ui.edit_row.saturating_sub(1),
        KEY_DOWN => ui.edit_row = (ui.edit_row + 1).min(fields.len() - 1),
        KEY_PAGEUP => ui.edit_row = ui.edit_row.saturating_sub(10),
        KEY_PAGEDOWN => ui.edit_row = (ui.edit_row + 10).min(fields.len() - 1),
        KEY_HOME => ui.edit_row = 0,
        KEY_END => ui.edit_row = fields.len() - 1,
        KEY_TAB if ui.edit_step.is_some() => {
            // Wizard: Tab validates and advances, Shift+Tab goes back.
            if ui.shift {
                wizard_back(ui);
            } else {
                wizard_next(ui);
            }
        }
        KEY_TAB => {
            // Jump to the first field of the next (Shift: previous)
            // section, wrapping around.
            let mut sections: Vec<usize> = Vec::new(); // selectable idx of section head
            let mut sel = 0usize;
            let mut current_section = 0usize;
            for row in &rows {
                match row {
                    Row::Section(_) => sections.push(sel),
                    Row::Field { .. } => {
                        if sel == ui.edit_row {
                            current_section = sections.len().saturating_sub(1);
                        }
                        sel += 1;
                    }
                }
            }
            if !sections.is_empty() {
                let next = if ui.shift {
                    (current_section + sections.len() - 1) % sections.len()
                } else {
                    (current_section + 1) % sections.len()
                };
                ui.edit_row = sections[next].min(fields.len() - 1);
            }
        }
        KEY_LEFT => {
            let field = fields[ui.edit_row].clone();
            adjust_field(ui, snap, &field, -1, false);
        }
        KEY_RIGHT => {
            let field = fields[ui.edit_row].clone();
            adjust_field(ui, snap, &field, 1, false);
        }
        KEY_ENTER => {
            let field = fields[ui.edit_row].clone();
            adjust_field(ui, snap, &field, 0, true);
        }
        KEY_F9 => save_editor(ui, snap),
        KEY_ESC => cancel_editor(ui),
        _ => {}
    }
}

// ------------------------------------------------------------ drawing ----

fn draw_button(c: &mut Canvas, r: Rect, label: &str, hover: bool, enabled: bool, primary: bool) {
    let bg = if !enabled {
        PANEL_DARK
    } else if primary {
        ACCENT
    } else if hover {
        FACE_LIGHT
    } else {
        PANEL
    };
    c.fill(r.0, r.1, r.2, r.3, bg);
    c.border(
        r.0,
        r.1,
        r.2,
        r.3,
        if hover && enabled && !primary {
            ACCENT
        } else {
            PANEL_EDGE
        },
    );
    let color = if !enabled {
        MUTED
    } else if primary {
        ON_ACCENT
    } else if hover {
        ACCENT
    } else {
        TEXT
    };
    let label = truncate_px(label, r.2 - 12);
    let tw = text_width(&label, 1);
    if primary {
        c.text_bold(r.0 + (r.2 - tw) / 2, r.1 + (r.3 - 20) / 2, &label, color, 1);
    } else {
        c.text(r.0 + (r.2 - tw) / 2, r.1 + (r.3 - 20) / 2, &label, color, 1);
    }
}

fn app_icon(c: &mut Canvas, app: App, x: i32, y: i32, size: i32, on_dark: bool) {
    let bg = if on_dark { 0x3d_4c_5a } else { 0xd6_de_e6 };
    c.fill(x, y, size, size, bg);
    c.border(
        x,
        y,
        size,
        size,
        if on_dark { 0x5b_6f_80 } else { PANEL_EDGE },
    );
    c.fill(x, y, size, 3, ACCENT);
    let code = app.code();
    let tw = text_width(code, 1);
    c.text_bold(
        x + (size - tw) / 2,
        y + (size - 20) / 2 + 2,
        code,
        if on_dark { WHITE } else { TEXT },
        1,
    );
}

/// Desktop gradient, pre-rendered once per canvas size
/// (v0.13.1): full-scene renders memcpy it instead of
/// recomputing 1080 row colours + fills every frame.
fn desktop_gradient(c: &mut Canvas) {
    thread_local! {
        static CACHE: std::cell::RefCell<Option<(usize, usize, Vec<u32>)>> =
            const { std::cell::RefCell::new(None) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let stale = cache
            .as_ref()
            .map(|(w, h, _)| *w != c.w || *h != c.h)
            .unwrap_or(true);
        if stale {
            let mut px = vec![0u32; c.w * c.h];
            for y in 0..c.h {
                let t = y as f32 / c.h.max(1) as f32;
                let r = (0x2b as f32 + (0x1f - 0x2b) as f32 * t) as u32;
                let g = (0x38 as f32 + (0x29 - 0x38) as f32 * t) as u32;
                let b = (0x45 as f32 + (0x34 - 0x45) as f32 * t) as u32;
                px[y * c.w..(y + 1) * c.w].fill((r << 16) | (g << 8) | b);
            }
            *cache = Some((c.w, c.h, px));
        }
        let (_, _, px) = cache.as_ref().unwrap();
        c.px.copy_from_slice(px);
    });
}

/// One gradient row colour (meters partial repaint).
fn gradient_row(sh: i32, y: i32) -> u32 {
    let t = y as f32 / sh.max(1) as f32;
    let r = (0x2b as f32 + (0x1f - 0x2b) as f32 * t) as u32;
    let g = (0x38 as f32 + (0x29 - 0x38) as f32 * t) as u32;
    let b = (0x45 as f32 + (0x34 - 0x45) as f32 * t) as u32;
    (r << 16) | (g << 8) | b
}

fn render(c: &mut Canvas, snap: &Snap, ui: &mut Ui, mouse: (i32, i32), mouse_seen: bool) {
    let (sw, sh) = (c.w as i32, c.h as i32);
    ui.screen = (sw, sh);
    ui.buttons.clear();
    c.clip = None;
    if ui.console_fullscreen && render_console_fullscreen(c, snap, ui, true) {
        c.clip = None;
        return;
    }
    // Desktop: calm dark slate with a subtle vertical gradient.
    desktop_gradient(c);
    render_desktop(c, snap, ui, mouse, mouse_seen);

    // Windows bottom-to-top; content is clipped to the window body.
    let windows = ui.windows.clone();
    let focused = ui.focused();
    for win in &windows {
        if win.minimized || ui.drag_base_app == Some(win.app) {
            continue;
        }
        render_window(
            c,
            snap,
            ui,
            win,
            focused == Some(win.app),
            mouse,
            mouse_seen,
        );
    }

    render_banners(c, ui, mouse, mouse_seen);
    if ui.start_open {
        render_start_menu(c, ui, mouse, mouse_seen);
    }
    render_taskbar(c, snap, ui, mouse, mouse_seen);

    // Transient message toast above the taskbar, right side.
    if !ui.message.is_empty() && ui.message_at.elapsed() < Duration::from_secs(8) {
        let text = truncate_px(&ui.message, 520);
        let w = text_width(&text, 1) + 32;
        let r = (sw - w - 16, sh - TASKBAR_H - 56, w, 44);
        c.fill(r.0, r.1, r.2, r.3, 0x24_2e_38);
        c.border(r.0, r.1, r.2, r.3, ACCENT);
        c.text(r.0 + 16, r.1 + 12, &text, WHITE, 1);
    }

    if let Some(confirm) = ui.confirm.clone() {
        render_confirm(c, &confirm, ui, mouse, mouse_seen);
    }
    c.clip = None;
}

// ------------------------------------------------- desktop gauges ----
// Car instrument-cluster style meters on the desktop background:
// CPU / RAM large dials, SWAP / IO-delay small dials, needle with
// damped motion and an ignition sweep on startup. All values are
// real measurements: CPU+iowait from /proc/stat deltas, RAM/SWAP
// from /proc/meminfo, IO delay from PSI (/proc/pressure/io "some"
// avg10 = % of time tasks stalled on IO; falls back to iowait%
// when PSI is unavailable), disk throughput from /proc/diskstats.

#[derive(Clone, Copy, Default)]
struct CpuTimes {
    total: u64,
    idle: u64, // idle + iowait
    iowait: u64,
}

fn parse_proc_stat(text: &str) -> Vec<CpuTimes> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(name) = parts.next() else { continue };
        if name != "cpu"
            && !(name.starts_with("cpu")
                && name[3..].chars().all(|c| c.is_ascii_digit())
                && name.len() > 3)
        {
            continue;
        }
        let v: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
        if v.len() < 5 {
            continue;
        }
        out.push(CpuTimes {
            // guest/guest_nice (fields 9/10) are already counted
            // inside user/nice; summing all fields double-counts
            // VM CPU time.
            total: v.iter().take(8).sum(),
            idle: v[3] + v[4],
            iowait: v[4],
        });
    }
    out
}

/// (busy%, iowait%) between two samples.
fn cpu_percents(prev: &CpuTimes, cur: &CpuTimes) -> (f32, f32) {
    let dt = cur.total.saturating_sub(prev.total) as f32;
    if dt <= 0.0 {
        return (0.0, 0.0);
    }
    let idle = cur.idle.saturating_sub(prev.idle) as f32;
    let iowait = cur.iowait.saturating_sub(prev.iowait) as f32;
    (
        ((dt - idle) / dt * 100.0).clamp(0.0, 100.0),
        (iowait / dt * 100.0).clamp(0.0, 100.0),
    )
}

fn parse_meminfo(text: &str) -> (u64, u64, u64, u64) {
    // (MemTotal, MemAvailable, SwapTotal, SwapFree) in KiB.
    let mut vals = (0, 0, 0, 0);
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(num)) = (parts.next(), parts.next()) else {
            continue;
        };
        let n: u64 = num.parse().unwrap_or(0);
        match key {
            "MemTotal:" => vals.0 = n,
            "MemAvailable:" => vals.1 = n,
            "SwapTotal:" => vals.2 = n,
            "SwapFree:" => vals.3 = n,
            _ => {}
        }
    }
    vals
}

fn parse_pressure_io(text: &str) -> Option<f32> {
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

/// Whole-disk sectors read/written (512B units), partitions and
/// loop/ram devices excluded to avoid double counting.
fn parse_diskstats(text: &str) -> (u64, u64) {
    let whole = |name: &str| -> bool {
        let letters = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase());
        if let Some(rest) = name
            .strip_prefix("sd")
            .or_else(|| name.strip_prefix("vd"))
            .or_else(|| name.strip_prefix("xvd"))
            .or_else(|| name.strip_prefix("hd"))
        {
            return letters(rest);
        }
        if let Some(rest) = name.strip_prefix("nvme") {
            // nvme0n1 yes, nvme0n1p1 no
            if let Some((ctrl, ns)) = rest.split_once('n') {
                return !ctrl.is_empty()
                    && ctrl.chars().all(|c| c.is_ascii_digit())
                    && !ns.is_empty()
                    && ns.chars().all(|c| c.is_ascii_digit());
            }
            return false;
        }
        if let Some(rest) = name.strip_prefix("mmcblk") {
            return !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit());
        }
        false
    };
    let (mut read, mut written) = (0u64, 0u64);
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 || !whole(f[2]) {
            continue;
        }
        read += f[5].parse::<u64>().unwrap_or(0);
        written += f[9].parse::<u64>().unwrap_or(0);
    }
    (read, written)
}

struct Meters {
    started: Instant,
    last_sample: Option<Instant>,
    prev_cpu: Vec<CpuTimes>,
    prev_disk: (u64, u64),
    // Measured values (percent unless noted).
    cpu: f32,
    per_core: Vec<f32>,
    iowait: f32,
    psi_io: Option<f32>,
    ram_used_gib: f32,
    ram_total_gib: f32,
    ram_pct: f32,
    swap_used_gib: f32,
    swap_total_gib: f32,
    swap_pct: f32,
    load: (f32, f32, f32),
    disk_read_mbs: f32,
    disk_write_mbs: f32,
    cpu_hist: Vec<f32>,
    // Displayed needle fractions (damped toward targets).
    needle: [f32; 4],
}

impl Meters {
    fn new() -> Meters {
        let mut m = Meters {
            started: Instant::now(),
            last_sample: None,
            prev_cpu: Vec::new(),
            prev_disk: (0, 0),
            cpu: 0.0,
            per_core: Vec::new(),
            iowait: 0.0,
            psi_io: None,
            ram_used_gib: 0.0,
            ram_total_gib: 0.0,
            ram_pct: 0.0,
            swap_used_gib: 0.0,
            swap_total_gib: 0.0,
            swap_pct: 0.0,
            load: (0.0, 0.0, 0.0),
            disk_read_mbs: 0.0,
            disk_write_mbs: 0.0,
            cpu_hist: Vec::new(),
            needle: [0.0; 4],
        };
        m.sample();
        m
    }

    fn io_pct(&self) -> f32 {
        self.psi_io.unwrap_or(self.iowait)
    }

    fn targets(&self) -> [f32; 4] {
        let q = |v: f32| (v * 100.0).round() / 100.0;
        [
            q((self.cpu / 100.0).clamp(0.0, 1.0)),
            q((self.ram_pct / 100.0).clamp(0.0, 1.0)),
            if self.swap_total_gib > 0.0 {
                (self.swap_pct / 100.0).clamp(0.0, 1.0)
            } else {
                0.0
            },
            (self.io_pct() / 100.0).clamp(0.0, 1.0),
        ]
    }

    fn sample(&mut self) {
        let now = Instant::now();
        let dt = self
            .last_sample
            .map(|t| now.duration_since(t).as_secs_f32())
            .unwrap_or(1.0)
            .max(0.05);
        self.last_sample = Some(now);
        if let Ok(text) = std::fs::read_to_string("/proc/stat") {
            let cur = parse_proc_stat(&text);
            if !cur.is_empty() && self.prev_cpu.len() == cur.len() {
                let (busy, iowait) = cpu_percents(&self.prev_cpu[0], &cur[0]);
                self.cpu = busy;
                self.iowait = iowait;
                self.per_core = (1..cur.len())
                    .map(|i| cpu_percents(&self.prev_cpu[i], &cur[i]).0)
                    .collect();
            }
            self.prev_cpu = cur;
        }
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            let (total, avail, swap_total, swap_free) = parse_meminfo(&text);
            let gib = |kib: u64| kib as f32 / 1_048_576.0;
            self.ram_total_gib = gib(total);
            self.ram_used_gib = gib(total.saturating_sub(avail));
            self.ram_pct = if total > 0 {
                (total.saturating_sub(avail)) as f32 / total as f32 * 100.0
            } else {
                0.0
            };
            self.swap_total_gib = gib(swap_total);
            self.swap_used_gib = gib(swap_total.saturating_sub(swap_free));
            self.swap_pct = if swap_total > 0 {
                swap_total.saturating_sub(swap_free) as f32 / swap_total as f32 * 100.0
            } else {
                0.0
            };
        }
        self.psi_io = std::fs::read_to_string("/proc/pressure/io")
            .ok()
            .and_then(|t| parse_pressure_io(&t));
        if let Ok(text) = std::fs::read_to_string("/proc/loadavg") {
            let v: Vec<f32> = text
                .split_whitespace()
                .take(3)
                .filter_map(|p| p.parse().ok())
                .collect();
            if v.len() == 3 {
                self.load = (v[0], v[1], v[2]);
            }
        }
        if let Ok(text) = std::fs::read_to_string("/proc/diskstats") {
            let cur = parse_diskstats(&text);
            if self.prev_disk != (0, 0) {
                let mbs = |a: u64, b: u64| a.saturating_sub(b) as f32 * 512.0 / dt / 1_000_000.0;
                self.disk_read_mbs = mbs(cur.0, self.prev_disk.0);
                self.disk_write_mbs = mbs(cur.1, self.prev_disk.1);
            }
            self.prev_disk = cur;
        }
        self.cpu_hist.push(self.cpu);
        if self.cpu_hist.len() > 60 {
            self.cpu_hist.remove(0);
        }
    }

    /// Advance sampling (1s) and needle damping. Returns true when
    /// the cluster needs repainting.
    fn tick(&mut self) -> bool {
        let mut changed = false;
        if self
            .last_sample
            .map(|t| t.elapsed() >= Duration::from_secs(1))
            .unwrap_or(true)
        {
            self.sample();
            // Not automatically "changed": repainting the whole
            // cluster every sample even when values are static
            // was idle waste. The needle loop below marks change
            // only when a needle actually moves (targets are
            // quantized to 1% so digital readouts still track).
        }
        // Ignition sweep: needles swing to full and settle back
        // over the first ~1.8s, like a car cluster self-test.
        let age = self.started.elapsed().as_secs_f32();
        let targets = self.targets();
        for i in 0..4 {
            let want = if age < 0.85 {
                let t = age / 0.85;
                t * t * (3.0 - 2.0 * t) // smoothstep up
            } else if age < 1.8 {
                let t = (age - 0.85) / 0.95;
                let e = t * t * (3.0 - 2.0 * t);
                1.0 + (targets[i] - 1.0) * e
            } else {
                targets[i]
            };
            let delta = want - self.needle[i];
            if delta.abs() > 0.002 {
                // Damped approach: fast when far, gentle settle,
                // no overshoot jitter. Epsilon/damping tuned so
                // needles settle in ~0.3s after each 1s sample
                // instead of repainting the cluster most of the
                // time (v0.5.8 GUI-heaviness fix).
                self.needle[i] += delta * 0.25;
                changed = true;
            } else if self.needle[i] != want {
                self.needle[i] = want;
            }
        }
        changed
    }
}

/// Cluster panel rectangle. The panel shrinks with the screen
/// (compact cluster) instead of disappearing: it only hides on
/// truly tiny logical screens. With UI scaling the logical size
/// is ~960 tall at any real resolution, so this is a fallback
/// for portrait / very narrow modes.
fn meters_rect(screen: (i32, i32)) -> Option<Rect> {
    let (sw, sh) = screen;
    if sw < 560 || sh < 480 {
        return None;
    }
    let w = 440.min(sw - 240).max(300);
    let avail_h = sh - TASKBAR_H - 160;
    let h = 522.min(avail_h).max(300);
    Some((sw - w - 20, 146.min((sh - TASKBAR_H - h).max(8)), w, h))
}

fn gauge_point(cx: i32, cy: i32, r: f32, frac: f32) -> (i32, i32) {
    // 240-degree sweep: 0 at lower-left, 50% at top, 100% lower-right.
    let angle = (210.0 - frac.clamp(0.0, 1.0) * 240.0).to_radians();
    (
        cx + (r * angle.cos()).round() as i32,
        cy - (r * angle.sin()).round() as i32,
    )
}

/// Static gauge face (bezel/discs/red arc/ticks/numbers/label)
/// pre-rendered per (radius, label, dimmed) with a transparent
/// sentinel outside the bezel (v0.13.1): needle frames paste
/// the face and draw only needle+hub, instead of ~40 disc/line/
/// text operations per dial at 15fps.
fn gauge_face(r: i32, label: &str, dimmed: bool) -> (std::rc::Rc<Vec<u32>>, usize) {
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<((i32, String, bool), std::rc::Rc<Vec<u32>>, usize)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some((_, px, side)) = cache
            .iter()
            .find(|(k, _, _)| k.0 == r && k.1 == label && k.2 == dimmed)
        {
            return (px.clone(), *side);
        }
        let side = (2 * r + 2).max(2) as usize;
        let mut tmp = Canvas::new(side, side);
        tmp.px.iter_mut().for_each(|p| *p = u32::MAX);
        draw_gauge_face(&mut tmp, r + 1, r + 1, r, label, dimmed);
        let px = std::rc::Rc::new(tmp.px);
        if cache.len() >= 16 {
            cache.remove(0);
        }
        cache.push(((r, label.to_string(), dimmed), px.clone(), side));
        (px, side)
    })
}

fn draw_gauge(c: &mut Canvas, cx: i32, cy: i32, r: i32, frac: f32, label: &str, dimmed: bool) {
    let (face_px, side) = gauge_face(r, label, dimmed);
    c.blit_sprite(&face_px, side, side, cx - r - 1, cy - r - 1, Some(u32::MAX));
    // Needle with a short tail.
    let (tx, ty) = gauge_point(cx, cy, (r as f32 * 0.83) as f32, frac);
    let (bx, by) = gauge_point(cx, cy, -(r as f32 * 0.22), frac);
    c.line(bx, by, tx, ty, 3, 0xe8_9c_2e);
    // Center hub.
    c.disc(cx, cy, (r / 10).clamp(5, 9), 0x8d_99_a5);
    c.disc(cx, cy, (r / 22).clamp(2, 4), 0x2b_36_42);
}

fn draw_gauge_face(c: &mut Canvas, cx: i32, cy: i32, r: i32, label: &str, dimmed: bool) {
    let face = 0x14_1c_24;
    let tick_col = if dimmed { 0x55_63_70 } else { 0xd7_de_e6 };
    // Bezel + face.
    c.disc(cx, cy, r, 0x3a_47_54);
    c.disc(cx, cy, (r - 3).max(1), face);
    c.ring(cx, cy, (r - 4).max(1), 0x5b_6f_80);
    // Red zone arc (85-100%).
    let arc_r = (r as f32 * 0.87) as i32;
    for step in 0..=30 {
        let f = 0.85 + 0.15 * step as f32 / 30.0;
        let (x, y) = gauge_point(cx, cy, arc_r as f32, f);
        c.disc(
            x,
            y,
            (r / 30).clamp(2, 3),
            if dimmed { 0x5a_3a_38 } else { RED },
        );
    }
    // Ticks every 5%, major + numbers every 25% (numbers only
    // when the dial is big enough for them not to collide).
    for i in 0..=20 {
        let f = i as f32 / 20.0;
        let major = i % 5 == 0;
        let inner = if major {
            (r as f32 * 0.74) as i32
        } else {
            (r as f32 * 0.81) as i32
        };
        let (x0, y0) = gauge_point(cx, cy, inner as f32, f);
        let (x1, y1) = gauge_point(cx, cy, (r as f32 * 0.89) as f32, f);
        c.line(x0, y0, x1, y1, if major { 2 } else { 1 }, tick_col);
        if major && r >= 68 {
            let num = format!("{}", i * 5);
            let (nx, ny) = gauge_point(cx, cy, (r as f32 * 0.60) as f32, f);
            let tw = text_width(&num, 1);
            c.text(nx - tw / 2, ny - 10, &num, tick_col, 1);
        }
    }
    // Label inside the dial, below the hub (car-cluster style).
    let tw = text_width(label, 1);
    c.text(cx - tw / 2, cy + r / 3, label, 0xa9_b8_c4, 1);
}

fn render_meters(c: &mut Canvas, ui: &Ui) {
    let Some((x, y, w, h)) = meters_rect(ui.screen) else {
        return;
    };
    let m = &ui.meters;
    // Panel (click-through: no buttons registered here).
    c.fill(x + 5, y + 5, w, h, 0x16_1e_26);
    c.fill(x, y, w, h, 0x23_2f_3a);
    c.border(x, y, w, h, 0x4a_5a_68);
    c.text_bold(x + 16, y + 10, "ホストメーター", WHITE, 1);
    c.text_right(
        x + w - 16,
        y + 10,
        &format!("load {:.2} {:.2} {:.2}", m.load.0, m.load.1, m.load.2),
        0xa9_b8_c4,
        1,
    );
    // Large dials: CPU / RAM. Radii follow the panel size so
    // the compact cluster keeps the same proportions.
    let large_r = (w / 4 - 16).clamp(52, 94);
    let large_cy = y + 36 + large_r;
    let cpu_cx = x + w / 4;
    let ram_cx = x + 3 * w / 4;
    draw_gauge(c, cpu_cx, large_cy, large_r, m.needle[0], "CPU", false);
    draw_gauge(c, ram_cx, large_cy, large_r, m.needle[1], "RAM", false);
    let readout = |c: &mut Canvas, cx: i32, top: i32, main: &str, sub: &str| {
        let tw = text_width(main, 1);
        c.text_bold(cx - tw / 2, top, main, WHITE, 1);
        let tw = text_width(sub, 1);
        c.text(cx - tw / 2, top + 24, sub, 0xa9_b8_c4, 1);
    };
    readout(
        c,
        cpu_cx,
        large_cy + large_r + 6,
        &format!("CPU {:.0}%", m.cpu),
        &format!("iowait {:.1}%", m.iowait),
    );
    readout(
        c,
        ram_cx,
        large_cy + large_r + 6,
        &format!("RAM {:.0}%", m.ram_pct),
        &format!("{:.1} / {:.1} GiB", m.ram_used_gib, m.ram_total_gib),
    );
    // Small dials: SWAP / IO delay.
    let small_r = (large_r * 2 / 3).clamp(38, 62);
    let small_cy = large_cy + large_r + 58 + small_r;
    draw_gauge(
        c,
        cpu_cx,
        small_cy,
        small_r,
        m.needle[2],
        "SWAP",
        m.swap_total_gib <= 0.0,
    );
    let io_label = if m.psi_io.is_some() {
        "IO PSI"
    } else {
        "IOWAIT"
    };
    draw_gauge(c, ram_cx, small_cy, small_r, m.needle[3], io_label, false);
    if m.swap_total_gib > 0.0 {
        readout(
            c,
            cpu_cx,
            small_cy + small_r + 4,
            &format!("SWAP {:.0}%", m.swap_pct),
            &format!("{:.1} / {:.1} GiB", m.swap_used_gib, m.swap_total_gib),
        );
    } else {
        readout(c, cpu_cx, small_cy + small_r + 4, "SWAP なし", "未設定");
    }
    readout(
        c,
        ram_cx,
        small_cy + small_r + 4,
        &format!("IO遅延 {:.1}%", m.io_pct()),
        &format!(
            "{} / R {:.1} W {:.1} MB/s",
            if m.psi_io.is_some() {
                "PSI avg10"
            } else {
                "iowait"
            },
            m.disk_read_mbs,
            m.disk_write_mbs
        ),
    );
    // Per-core mini bars + CPU history strip.
    let strip_y = small_cy + small_r + 56;
    if strip_y + 44 < y + h {
        c.text(x + 16, strip_y, "コア", 0xa9_b8_c4, 1);
        let cores = m.per_core.len().min(16);
        for i in 0..cores {
            let bx = x + 64 + i as i32 * 12;
            let bh = (m.per_core[i] / 100.0 * 30.0).round() as i32;
            c.fill(bx, strip_y, 8, 32, 0x14_1c_24);
            if bh > 0 {
                c.fill(bx, strip_y + 32 - bh, 8, bh, ACCENT);
            }
        }
        let hist_x = x + 64 + 16 * 12 + 14;
        let hist_w = x + w - 16 - hist_x;
        if hist_w > 60 {
            c.fill(hist_x, strip_y, hist_w, 32, 0x14_1c_24);
            let n = m.cpu_hist.len();
            for i in 1..n {
                let px = |j: usize| hist_x + (j as i32 * hist_w / 60);
                let py = |v: f32| strip_y + 31 - (v / 100.0 * 30.0).round() as i32;
                c.line(
                    px(i - 1),
                    py(m.cpu_hist[i - 1]),
                    px(i),
                    py(m.cpu_hist[i]),
                    1,
                    0x4d_b8_e8,
                );
            }
            c.text(hist_x, strip_y + 34, "CPU 60秒", 0x7e_90_a0, 1);
        }
    }
}

fn render_desktop(c: &mut Canvas, snap: &Snap, ui: &mut Ui, mouse: (i32, i32), mouse_seen: bool) {
    let (sw, sh) = (c.w as i32, c.h as i32);
    ui.current_owner = Owner::Desktop;
    // Icons wrap into columns so all fit above the taskbar
    // even at 640x480.
    let rows_per_col = (((sh - TASKBAR_H - 24) / 72).max(1)) as usize;
    for (i, app) in APPS.iter().enumerate() {
        let x = 14 + (i / rows_per_col) as i32 * 104;
        let y = 12 + (i % rows_per_col) as i32 * 72;
        let r = (x, y, 96, 68);
        let selected = ui.icon_selected == Some(*app);
        let hover = mouse_seen && inside(mouse.0, mouse.1, r);
        if selected {
            c.fill(r.0, r.1, r.2, r.3, 0x1d_5c_84);
            c.border(r.0, r.1, r.2, r.3, ACCENT);
        } else if hover {
            c.border(r.0, r.1, r.2, r.3, 0x5b_6f_80);
        }
        app_icon(c, *app, x + 27, y + 4, 42, true);
        let label = truncate_px(app.title(), 96);
        let tw = text_width(&label, 1);
        c.text(x + (96 - tw) / 2, y + 48, &label, WHITE, 1);
        ui.btn(r, Action::DesktopIcon(*app), true);
    }
    // Host identity, top right (windows may cover it; that is fine).
    let running = snap.statuses.iter().filter(|s| s.running).count();
    let lines = [
        format!("{} v{}", crate::brand::NAME, crate::state::VERSION),
        crate::settings::get().hostname,
        format!("IP {}", snap.ip),
        format!("稼働VM {running} / {}", snap.statuses.len()),
    ];
    for (i, line) in lines.iter().enumerate() {
        let color = if i == 0 { WHITE } else { 0xa9_b8_c4 };
        if i == 0 {
            let tw = text_width(line, 1);
            c.text_bold(sw - 24 - tw, 16 + i as i32 * 24, line, color, 1);
        } else {
            c.text_right(sw - 24, 16 + i as i32 * 24, line, color, 1);
        }
    }
    c.text_right(
        sw - 24,
        16 + 4 * 24,
        "アイコンをダブルクリックで起動",
        0x7e_90_a0,
        1,
    );
    if ui.meters_on {
        render_meters(c, ui);
    }
}

/// Loud persistence/config/live banners. Drawn after windows so
/// the live-mode warning is never hidden behind them.
fn render_banners(c: &mut Canvas, ui: &mut Ui, mouse: (i32, i32), mouse_seen: bool) {
    let sw = c.w as i32;
    ui.current_owner = Owner::Desktop;
    // Loud persistence/config banners (also in Web GUI).
    let mut banner_y = 12;
    let banner_w = (sw - 260).clamp(200, 760);
    let banner_x = (sw - banner_w) / 2;
    if let Some(msg) = crate::vm::config_degraded() {
        c.fill(banner_x, banner_y, banner_w, 44, 0x5a_1f_1f);
        c.border(banner_x, banner_y, banner_w, 44, RED);
        c.text(
            banner_x + 12,
            banner_y + 12,
            &truncate_px(&format!("設定ファイル異常: {msg}"), banner_w - 24),
            WHITE,
            1,
        );
        banner_y += 52;
    }
    if crate::vm::live_mode() {
        c.fill(banner_x, banner_y, banner_w, 44, 0x5a_1f_1f);
        c.border(banner_x, banner_y, banner_w, 44, RED);
        c.text(
            banner_x + 12,
            banner_y + 12,
            &truncate_px(
                "ライブモード：再起動で消えます、インストールしてください",
                banner_w - 24,
            ),
            WHITE,
            1,
        );
        banner_y += 52;
    }
    if !crate::vm::persistence_is_persistent() {
        c.fill(banner_x, banner_y, banner_w, 44, 0x5a_1f_1f);
        c.border(banner_x, banner_y, banner_w, 44, RED);
        let acked = crate::vm::ram_fallback_acknowledged();
        c.text(
            banner_x + 12,
            banner_y + 12,
            &truncate_px(
                if acked {
                    "警告: RAMのみ動作中。再起動でVM・設定は消えます"
                } else {
                    "警告: RAMのみ動作中。VM作成前に確認が必要です"
                },
                banner_w - if acked { 24 } else { 190 },
            ),
            WHITE,
            1,
        );
        if !acked {
            let br = (banner_x + banner_w - 170, banner_y + 6, 158, 32);
            draw_button(
                c,
                br,
                "理解して続行",
                mouse_seen && inside(mouse.0, mouse.1, br),
                true,
                true,
            );
            ui.btn(br, Action::RamAck, true);
        }
        banner_y += 52;
    }
    for alert in crate::ops::host_health().alerts.iter().take(2) {
        c.fill(banner_x, banner_y, banner_w, 44, 0x5a_1f_1f);
        c.border(banner_x, banner_y, banner_w, 44, RED);
        c.text(
            banner_x + 12,
            banner_y + 12,
            &truncate_px(
                &format!("[{}] {}", alert.level, alert.message),
                banner_w - 24,
            ),
            WHITE,
            1,
        );
        banner_y += 52;
    }
}

fn render_window(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    win: &Win,
    focused: bool,
    mouse: (i32, i32),
    mouse_seen: bool,
) {
    let (x, y, w, h) = win.rect;
    ui.current_owner = Owner::Window(win.app);
    // Shadow + body + title bar.
    c.fill(x + 6, y + 6, w, h, 0x16_1e_26);
    c.fill(x, y, w, h, PANEL);
    c.border(x, y, w, h, if focused { ACCENT } else { PANEL_EDGE });
    let title_bg = if focused { TITLE_BG } else { TITLE_INACTIVE };
    c.fill(x + 1, y + 1, w - 2, TITLE_H, title_bg);
    app_icon(c, win.app, x + 8, y + 6, 22, true);
    let title = if win.app == App::Settings {
        if ui.edit_is_new {
            "VM新規作成".to_string()
        } else if let Some(def) = &ui.edit_def {
            format!("VM設定 - VM {} {}", def.id, def.name)
        } else {
            "VM設定".to_string()
        }
    } else if matches!(win.app, App::Console | App::Snapshots) {
        match ui.selected {
            Some(id) => format!("{} - VM {}", win.app.title(), id),
            None => win.app.title().to_string(),
        }
    } else {
        win.app.title().to_string()
    };
    c.text_bold(
        x + 40,
        y + 7,
        &truncate_px(&title, w - 40 - 3 * 44 - 12),
        WHITE,
        1,
    );
    // Minimize / maximize / close.
    let glyphs = ["_", if win.maximized { "o" } else { "□" }, "X"];
    let actions = [
        Action::MinimizeWindow(win.app),
        Action::MaximizeWindow(win.app),
        Action::CloseWindow(win.app),
    ];
    for i in 0..3 {
        let r = (x + w - (3 - i as i32) * 44, y + 1, 43, TITLE_H);
        let hover = mouse_seen && inside(mouse.0, mouse.1, r);
        if hover {
            c.fill(r.0, r.1, r.2, r.3, if i == 2 { RED } else { 0x4a_5a_68 });
        }
        let tw = text_width(glyphs[i], 1);
        c.text(r.0 + (r.2 - tw) / 2, y + 7, glyphs[i], WHITE, 1);
        ui.btn(r, actions[i].clone(), true);
    }
    let content = (x + 1, y + TITLE_H + 1, w - 2, h - TITLE_H - 2);
    c.clip = Some(content);
    match win.app {
        App::Host => render_host(c, snap, ui, content, mouse, mouse_seen),
        App::Vms => render_vms(c, snap, ui, content, mouse, mouse_seen),
        App::Settings => render_editor(c, snap, ui, content, mouse, mouse_seen),
        App::Console => render_console(c, snap, ui, content, mouse, mouse_seen),
        App::Snapshots => render_snapshots(c, snap, ui, content, mouse, mouse_seen),
        App::Storage => render_storage(c, snap, ui, content, mouse, mouse_seen),
        App::Network => render_network(c, snap, ui, content, mouse, mouse_seen),
        App::Log => render_log(c, snap, ui, content, mouse, mouse_seen),
        App::Installer => render_installer(c, snap, ui, content, mouse, mouse_seen),
        App::Backup => render_backup(c, snap, ui, content, mouse, mouse_seen),
        App::About => render_about(c, snap, ui, content, mouse, mouse_seen),
    }
    c.clip = None;
    // Resize grip, bottom right.
    if !win.maximized {
        for i in 0..3 {
            let off = 4 + i * 5;
            c.fill(x + w - off - 8, y + h - 4, 8, 2, PANEL_EDGE);
            c.fill(x + w - 4, y + h - off - 8, 2, 8, PANEL_EDGE);
        }
    }
}

fn render_start_menu(c: &mut Canvas, ui: &mut Ui, mouse: (i32, i32), mouse_seen: bool) {
    ui.current_owner = Owner::StartMenu;
    let header_h = 52;
    let ((x, y, w, h), item_h) = start_menu_rect((c.w as i32, c.h as i32));
    c.fill(x + 5, y + 5, w, h, 0x16_1e_26);
    c.fill(x, y, w, h, 0x2b_36_42);
    c.border(x, y, w, h, PANEL_EDGE);
    c.text_bold(x + 16, y + 8, crate::brand::NAME, WHITE, 1);
    c.text(
        x + 16,
        y + 30,
        &format!(
            "v{} / {}",
            crate::state::VERSION,
            crate::settings::get().hostname
        ),
        0xa9_b8_c4,
        1,
    );
    let mut iy = y + header_h;
    for app in APPS.iter() {
        let r = (x + 6, iy, w - 12, item_h - 4);
        let hover = mouse_seen && inside(mouse.0, mouse.1, r);
        if hover {
            c.fill(r.0, r.1, r.2, r.3, 0x1d_5c_84);
        }
        app_icon(c, *app, r.0 + 8, r.1 + 5, 24, true);
        c.text(r.0 + 44, r.1 + 7, app.title(), WHITE, 1);
        ui.btn(r, Action::OpenApp(*app), true);
        iy += item_h;
    }
    c.fill(x + 12, iy + 2, w - 24, 1, 0x4a_5a_68);
    iy += 6;
    for (label, action) in [
        (
            if ui.meters_on {
                "メーター表示: ON"
            } else {
                "メーター表示: OFF"
            },
            Action::ToggleMeters,
        ),
        ("再起動", Action::AskReboot),
        ("シャットダウン", Action::AskShutdown),
    ] {
        let r = (x + 6, iy, w - 12, item_h - 4);
        let hover = mouse_seen && inside(mouse.0, mouse.1, r);
        if hover {
            c.fill(r.0, r.1, r.2, r.3, 0x1d_5c_84);
        }
        c.text(r.0 + 44, r.1 + 7, label, WHITE, 1);
        ui.btn(r, action, true);
        iy += item_h;
    }
}

fn render_taskbar(c: &mut Canvas, snap: &Snap, ui: &mut Ui, mouse: (i32, i32), mouse_seen: bool) {
    let (sw, sh) = (c.w as i32, c.h as i32);
    ui.current_owner = Owner::Taskbar;
    let y = sh - TASKBAR_H;
    c.fill(0, y, sw, TASKBAR_H, TASKBAR);
    c.fill(0, y, sw, 1, 0x4a_5a_68);
    // Start button.
    let start_w = if sw < 800 { 104 } else { 132 };
    let start_r = (8, y + 6, start_w, TASKBAR_H - 12);
    let hover = mouse_seen && inside(mouse.0, mouse.1, start_r);
    c.fill(
        start_r.0,
        start_r.1,
        start_r.2,
        start_r.3,
        if ui.start_open {
            ACCENT
        } else if hover {
            0x3d_4c_5a
        } else {
            0x2b_36_42
        },
    );
    c.border(start_r.0, start_r.1, start_r.2, start_r.3, 0x4a_5a_68);
    app_icon(c, App::Host, start_r.0 + 8, start_r.1 + 5, 22, true);
    c.text_bold(start_r.0 + 40, start_r.1 + 6, crate::brand::NAME, WHITE, 1);
    ui.btn(start_r, Action::ToggleStart, true);
    // Open-window buttons.
    let focused = ui.focused();
    let clock_w = 330.min((sw / 3).max(120));
    let buttons_x = start_w + 16;
    let avail = (sw - buttons_x - clock_w).max(60);
    let n = ui.windows.len().max(1) as i32;
    let bw = (avail / n).clamp(56, 190);
    let windows = ui.windows.clone();
    for (i, win) in windows.iter().enumerate() {
        let r = (buttons_x + i as i32 * (bw + 6), y + 6, bw, TASKBAR_H - 12);
        if r.0 + r.2 > sw - clock_w {
            break;
        }
        let is_focused = focused == Some(win.app) && !win.minimized;
        let hover = mouse_seen && inside(mouse.0, mouse.1, r);
        c.fill(
            r.0,
            r.1,
            r.2,
            r.3,
            if is_focused {
                0x1d_5c_84
            } else if hover {
                0x3d_4c_5a
            } else {
                0x2b_36_42
            },
        );
        c.border(r.0, r.1, r.2, r.3, 0x4a_5a_68);
        if is_focused {
            c.fill(r.0, r.1 + r.3 - 3, r.2, 3, ACCENT);
        }
        app_icon(c, win.app, r.0 + 6, r.1 + 5, 22, true);
        let label = if win.minimized {
            format!("{}（最小化）", win.app.title())
        } else {
            win.app.title().to_string()
        };
        c.text(
            r.0 + 36,
            r.1 + 6,
            &truncate_px(&label, r.2 - 42),
            if win.minimized { 0xa9_b8_c4 } else { WHITE },
            1,
        );
        ui.btn(r, Action::TaskbarApp(win.app), true);
    }
    // Right: IP, running VMs, clock.
    let running = snap.statuses.iter().filter(|s| s.running).count();
    let datetime = crate::state::fmt_jst(crate::state::unix_now());
    let clock = datetime.rsplit(' ').next().unwrap_or(&datetime);
    let info = format!(
        "{}  VM {running}/{}  {}",
        snap.ip,
        snap.statuses.len(),
        clock
    );
    c.text_right(sw - 16, y + 12, &truncate_px(&info, clock_w - 16), WHITE, 1);
}

// ------------------------------------------------------------- apps ----

fn kv(c: &mut Canvas, x: i32, y: i32, label: &str, value: &str, value_w: i32) {
    c.text(x, y, label, MUTED, 1);
    let vx = x + 150;
    c.text(vx, y, &truncate_px(value, value_w), TEXT, 1);
}

fn render_host(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 20;
    let running = snap.statuses.iter().filter(|s| s.running).count();
    let mem_used = snap
        .host
        .mem_total_mib
        .saturating_sub(snap.host.mem_available_mib);
    let load_pct = if snap.host.cpu_count > 0 {
        snap.host.load1 / snap.host.cpu_count as f64 * 100.0
    } else {
        0.0
    };
    let mem_pct = if snap.host.mem_total_mib > 0 {
        mem_used as f64 / snap.host.mem_total_mib as f64 * 100.0
    } else {
        0.0
    };
    let col_w = (w - pad * 2 - 24) / 2;
    let items: [(String, String); 12] = [
        ("ホスト名".into(), crate::settings::get().hostname),
        ("IPアドレス".into(), snap.ip.clone()),
        (
            "バージョン".into(),
            format!(
                "{} v{}（スロット{}）",
                crate::brand::NAME,
                crate::state::VERSION,
                snap.slot.to_uppercase()
            ),
        ),
        (
            "仮想化".into(),
            format!(
                "{} / {}",
                snap.host.accel.to_uppercase(),
                crate::hostdev::virt_info().summary()
            ),
        ),
        (
            "CPU".into(),
            format!("{}（{}コア）", snap.host.cpu_model, snap.host.cpu_count),
        ),
        (
            "負荷".into(),
            format!("{:.2}（{:.0}%）", snap.host.load1, load_pct),
        ),
        (
            "メモリ".into(),
            format!(
                "{} / {} MiB（{:.0}%）",
                mem_used, snap.host.mem_total_mib, mem_pct
            ),
        ),
        (
            "データ空き".into(),
            format!(
                "{} / {}",
                crate::vm::fmt_bytes(snap.host.data_free_bytes),
                crate::vm::fmt_bytes(snap.host.data_total_bytes)
            ),
        ),
        (
            "稼働VM".into(),
            format!("{running} / {}", snap.statuses.len()),
        ),
        (
            "稼働時間".into(),
            crate::state::fmt_uptime(snap.host.uptime_secs),
        ),
        (
            "画面解像度".into(),
            format!("{}x{}", ui.fb_size.0, ui.fb_size.1),
        ),
        (
            "UIスケール".into(),
            format!(
                "{:.0}%（論理 {}x{}）{} 描画 {:.1}ms（生成{:.1}+転送{:.1}）{}fps",
                ui.ui_scale * 100.0,
                ui.screen.0,
                ui.screen.1,
                ui.display_label,
                ui.gui_frame_ms,
                ui.gui_render_ms,
                ui.gui_present_ms,
                ui.gui_fps
            ),
        ),
    ];
    for (i, (label, value)) in items.iter().enumerate() {
        let cx = x + pad + (i as i32 % 2) * (col_w + 24);
        let cy = y + 16 + (i as i32 / 2) * 26;
        c.text(cx, cy, label, MUTED, 1);
        let vx = cx + 110;
        c.text(vx, cy, &truncate_px(value, cx + col_w - vx), TEXT, 1);
    }
    // Load / memory bars.
    let bar_y = y + 16 + 6 * 26 + 8;
    c.text(x + pad, bar_y, "CPU負荷", MUTED, 1);
    c.bar(
        x + pad + 110,
        bar_y + 5,
        col_w - 110,
        (load_pct / 100.0) as f32,
    );
    c.text(x + pad + col_w + 24, bar_y, "メモリ", MUTED, 1);
    c.bar(
        x + pad + col_w + 24 + 110,
        bar_y + 5,
        col_w - 110,
        (mem_pct / 100.0) as f32,
    );
    // Web GUI URL + PIN, prominent.
    let web_y = bar_y + 36;
    let web_h = 84;
    if web_y + web_h < y + h - 64 {
        c.fill(x + pad, web_y, w - pad * 2, web_h, HEADER);
        c.border(x + pad, web_y, w - pad * 2, web_h, ACCENT);
        c.text_bold(x + pad + 16, web_y + 8, "Web GUI", ACCENT, 1);
        let fingerprint = format!("証明書 {}", snap.fingerprint);
        c.text_right(
            x + w - pad - 270,
            web_y + 8,
            &truncate_px(&fingerprint, w - pad * 2 - 380),
            MUTED,
            1,
        );
        let url = format!("https://{}:{}/", snap.ip, crate::settings::get().https_port);
        if text_width(&url, 2) <= w - pad * 2 - 290 {
            c.text_bold(x + pad + 16, web_y + 34, &url, TEXT, 2);
        } else {
            c.text_bold(x + pad + 16, web_y + 42, &url, TEXT, 1);
        }
        let pin_x = x + w - pad - 240;
        c.fill(pin_x - 16, web_y + 12, 1, web_h - 24, PANEL_EDGE);
        c.text(pin_x, web_y + 8, "PIN", MUTED, 1);
        c.text_bold(pin_x, web_y + 30, &snap.pin, ACCENT, 2);
    }
    // Host devices summary (serial / USB / audio enumeration).
    let dev_y = web_y + web_h + 14;
    if dev_y + 66 < y + h - 60 {
        let serial = if snap.host.serial_devices.is_empty() {
            "なし".to_string()
        } else {
            snap.host
                .serial_devices
                .iter()
                .map(|d| d.path.clone())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let audio = if snap.host.audio_devices.is_empty() {
            "なし（ALSAデバイス未検出）".to_string()
        } else {
            snap.host.audio_devices.join(", ")
        };
        kv(c, x + pad, dev_y, "シリアル", &serial, w - pad * 2 - 150);
        kv(
            c,
            x + pad,
            dev_y + 24,
            "USBデバイス",
            &format!(
                "{} 個（詳細はネットワーク/VM設定）",
                snap.host.usb_devices.len()
            ),
            w - pad * 2 - 150,
        );
        kv(
            c,
            x + pad,
            dev_y + 48,
            "音声出力",
            &audio,
            w - pad * 2 - 150,
        );
    }
    // KVM condition checklist (why TCG, when it is).
    let virt = crate::hostdev::virt_info();
    let chk_y = dev_y + 78;
    if chk_y + 24 * (virt.kvm_rows.len() as i32 + 1) < y + h - 60 {
        c.text_bold(x + pad, chk_y, "KVM条件チェック", TEXT, 1);
        for (i, row) in virt.kvm_rows.iter().enumerate() {
            let ry = chk_y + 26 + i as i32 * 24;
            c.text(
                x + pad + 8,
                ry,
                if row.ok { "○" } else { "X" },
                if row.ok { GREEN } else { RED },
                1,
            );
            c.text(x + pad + 32, ry, &row.label, MUTED, 1);
            let vx = x + pad + 330;
            c.text(vx, ry, &truncate_px(&row.detail, x + w - pad - vx), TEXT, 1);
        }
    }
    // Buttons.
    let by = y + h - 56;
    let buttons: [(&str, Action); 3] = [
        ("PIN再生成 (P)", Action::RegenPin),
        ("仮想マシン", Action::OpenApp(App::Vms)),
        ("バックアップ/運用", Action::OpenApp(App::Backup)),
    ];
    let bw = (w - pad * 2 - 20) / 3;
    for (i, (label, action)) in buttons.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), by, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            false,
        );
        ui.btn(br, action.clone(), true);
    }
}

fn render_vms(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 16;
    let selected = ui
        .selected
        .and_then(|id| snap.statuses.iter().find(|s| s.def.id == id));
    // Toolbar.
    let toolbar: [(&str, Action, bool); 5] = [
        ("新規作成 (C)", Action::CreateVm, true),
        ("設定 (F2)", Action::OpenSettings, selected.is_some()),
        (
            "コンソール",
            Action::OpenApp(App::Console),
            selected.is_some(),
        ),
        (
            "スナップショット",
            Action::OpenApp(App::Snapshots),
            selected.is_some(),
        ),
        ("削除", Action::AskDeleteVm, selected.is_some()),
    ];
    let bw = (w - pad * 2 - 40) / 5;
    for (i, (label, action, enabled)) in toolbar.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), y + 12, bw, 38);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            false,
        );
        ui.btn(br, action.clone(), *enabled);
    }
    // Table.
    let header_y = y + 62;
    let rows_y = header_y + 28;
    let row_h = 30;
    let actions_y = y + h - 56;
    let visible = ((actions_y - 10 - rows_y) / row_h).max(1) as usize;
    let inner_w = w - pad * 2;
    let name_w = inner_w * 34 / 100;
    let col_id = x + pad + 12;
    let col_name = col_id + 70;
    let col_state = col_name + name_w;
    let col_vcpu = col_state + 120;
    let col_ram = col_vcpu + 80;
    let col_auto = x + w - pad - 100;
    c.fill(x + pad, header_y, inner_w, 28, HEADER);
    c.border(x + pad, header_y, inner_w, 28, PANEL_EDGE);
    for (cx, label) in [
        (col_id, "ID"),
        (col_name, "VM名"),
        (col_state, "状態"),
        (col_vcpu, "vCPU"),
        (col_ram, "メモリ"),
        (col_auto, "自動起動"),
    ] {
        c.text(cx, header_y + 4, label, MUTED, 1);
    }
    if snap.statuses.is_empty() {
        c.text(x + pad + 12, rows_y + 14, "まだVMがありません。", TEXT, 1);
        c.text(
            x + pad + 12,
            rows_y + 42,
            "「新規作成」から作成するか、Web GUIでテンプレートを取り込んでください。",
            MUTED,
            1,
        );
    } else {
        let sel_idx = ui
            .selected
            .and_then(|id| snap.statuses.iter().position(|s| s.def.id == id))
            .unwrap_or(0);
        let start = (sel_idx / visible) * visible;
        let end = (start + visible).min(snap.statuses.len());
        for (row, s) in snap.statuses[start..end].iter().enumerate() {
            let ry = rows_y + row as i32 * row_h;
            let is_sel = ui.selected == Some(s.def.id);
            if is_sel {
                c.fill(x + pad, ry, inner_w, row_h, ACCENT);
            } else if row % 2 == 1 {
                c.fill(x + pad, ry, inner_w, row_h, 0xdf_e6_ec);
            }
            c.fill(x + pad, ry + row_h - 1, inner_w, 1, PANEL_EDGE);
            let fg = if is_sel { WHITE } else { TEXT };
            let fg_muted = if is_sel { WHITE } else { MUTED };
            c.text(col_id, ry + 5, &format!("{}", s.def.id), fg, 1);
            c.text(
                col_name,
                ry + 5,
                &truncate_px(&s.def.name, name_w - 12),
                fg,
                1,
            );
            c.disc(
                col_state + 6,
                ry + row_h / 2,
                4,
                if s.running {
                    GREEN
                } else if !s.def.migrated_to.is_empty() {
                    RED
                } else {
                    0x8a_97_a3
                },
            );
            c.text(
                col_state + 18,
                ry + 5,
                &truncate_px(
                    &if s.running {
                        "稼働中".to_string()
                    } else if !s.def.migrated_to.is_empty() {
                        format!("移行済み→{}", s.def.migrated_to)
                    } else {
                        "停止中".to_string()
                    },
                    104,
                ),
                fg,
                1,
            );
            c.text(col_vcpu, ry + 5, &format!("{}", s.def.vcpu), fg, 1);
            c.text(col_ram, ry + 5, &format!("{} MiB", s.def.ram_mib), fg, 1);
            c.text(
                col_auto,
                ry + 5,
                if s.def.autostart { "自動" } else { "-" },
                fg_muted,
                1,
            );
            ui.btn(
                (x + pad, ry, inner_w, row_h),
                Action::SelectVm(s.def.id),
                true,
            );
        }
        if snap.statuses.len() > visible {
            c.text_right(
                x + w - pad,
                header_y - 24,
                &format!("{}-{} / {} 台", start + 1, end, snap.statuses.len()),
                MUTED,
                1,
            );
        }
    }
    // Power actions for the selected VM.
    let running = selected.map(|s| s.running).unwrap_or(false);
    let migrated = selected
        .map(|s| !s.def.migrated_to.is_empty())
        .unwrap_or(false);
    let actions: [(String, Action, bool); 4] = [
        (
            if running {
                "停止 (Enter)".into()
            } else if migrated {
                "移行済み（起動不可）".into()
            } else {
                "起動 (Enter)".into()
            },
            Action::VmOp(VmOp::Toggle),
            selected.is_some() && (running || !migrated),
        ),
        ("リセット".into(), Action::VmOp(VmOp::Reset), running),
        ("強制停止".into(), Action::VmOp(VmOp::ForceStop), running),
        if migrated && !running {
            ("移行済みマーク解除".into(), Action::AskClearMigrated, true)
        } else {
            (
                "一時停止/再開".into(),
                Action::VmOp(VmOp::PauseResume),
                running,
            )
        },
    ];
    let bw = (w - pad * 2 - 30) / 4;
    for (i, (label, action, enabled)) in actions.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), actions_y, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            i == 0,
        );
        ui.btn(br, action.clone(), *enabled);
    }
}

fn render_console(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let Some(id) = ui.selected else {
        c.text(x + pad, y + 20, "VMが選択されていません。", TEXT, 1);
        c.text(
            x + pad,
            y + 48,
            "仮想マシンウィンドウでVMを選んでください。",
            MUTED,
            1,
        );
        return;
    };
    let status = snap.status_of(id);
    let running = status.map(|s| s.running).unwrap_or(false);
    let name = status.map(|s| s.def.name.clone()).unwrap_or_default();
    c.text_bold(
        x + pad,
        y + 12,
        &truncate_px(&format!("VM {id} {name}"), w - pad * 2 - 260),
        TEXT,
        1,
    );
    let vnc = status
        .map(|s| {
            if s.def.vnc_enabled && s.def.vnc_external {
                let addr = if s.vnc_bind.is_empty() || s.vnc_bind == "0.0.0.0" {
                    crate::state::shared()
                        .ip
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| "<ホストIP>".into())
                } else {
                    s.vnc_bind.clone()
                };
                format!("外部VNC {addr}:{}（専用パスワード）", s.def.vnc_port())
            } else if s.def.vnc_enabled {
                format!("VNC {}番ポート（localhostのみ）", s.def.vnc_port())
            } else {
                "VNC無効".to_string()
            }
        })
        .unwrap_or_default();
    c.text_right(x + w - pad, y + 12, &vnc, MUTED, 1);
    let note = status
        .map(|s| {
            if !s.def.migrated_to.is_empty() {
                format!(
                    "{} へ移行済みです。このホストでは起動できません（解除はVM一覧/VM設定）。",
                    s.def.migrated_to
                )
            } else if s.def.spice_enabled {
                "SPICE有効: Web GUI/外部クライアント向けです。本体GUIはVNC表示のままです（SPICE描画基盤なし）。"
                    .to_string()
            } else {
                String::new()
            }
        })
        .unwrap_or_default();
    let screen_top = if note.is_empty() { 44 } else { 66 };
    if !note.is_empty() {
        let migrated = status
            .map(|s| !s.def.migrated_to.is_empty())
            .unwrap_or(false);
        c.text(
            x + pad,
            y + 36,
            &truncate_px(&note, w - pad * 2),
            if migrated { RED_LIGHT } else { MUTED },
            1,
        );
    }
    // Screen area.
    let screen = (x + pad, y + screen_top, w - pad * 2, h - screen_top - 108);
    c.fill(screen.0, screen.1, screen.2, screen.3, 0x10_14_18);
    c.border(screen.0, screen.1, screen.2, screen.3, PANEL_EDGE);
    let vnc_enabled = status.map(|s| s.def.vnc_enabled).unwrap_or(false);
    if !running {
        ui.console_guest_rect = None;
        let migrated = status
            .map(|s| !s.def.migrated_to.is_empty())
            .unwrap_or(false);
        c.text(
            screen.0 + 20,
            screen.1 + 20,
            if migrated {
                "VMは移行済みです（このホストでは起動できません）。"
            } else {
                "VMは停止しています。"
            },
            WHITE,
            1,
        );
        let br = (screen.0 + 20, screen.1 + 56, 200, 40);
        draw_button(
            c,
            br,
            "起動",
            seen && inside(mouse.0, mouse.1, br),
            !migrated,
            true,
        );
        ui.btn(br, Action::VmOp(VmOp::Toggle), !migrated);
    } else if vnc_enabled
        && ui
            .live
            .as_ref()
            .map(|l| l.vm == id && l.w > 0 && !l.px.is_empty())
            .unwrap_or(false)
    {
        // Live RFB framebuffer, nearest-neighbor scaled.
        let live = ui.live.as_ref().unwrap();
        let scale = (screen.2 as f32 / live.w as f32).min(screen.3 as f32 / live.h as f32);
        let dw = (live.w as f32 * scale) as i32;
        let dh = (live.h as f32 * scale) as i32;
        let dx = screen.0 + (screen.2 - dw) / 2;
        let dy = screen.1 + (screen.3 - dh) / 2;
        ui.console_guest_rect = Some((dx, dy, dw, dh));
        // Full scene render: the screen area was just filled
        // dark, so the whole guest image is drawn -- but via
        // the integer scale_blit, not per-pixel float/set().
        // (Dirty-only updates take the partial path in run().)
        let (lw, lh) = (live.w, live.h);
        let live_px = &ui.live.as_ref().unwrap().px;
        c.scale_blit(live_px, lw, lh, (dx, dy, dw, dh), None);
        let _ = scale;
        if ui.console_grabbed {
            c.border(dx - 2, dy - 2, dw + 4, dh + 4, ACCENT);
            c.border(dx - 3, dy - 3, dw + 6, dh + 6, ACCENT);
        }
        let label = if ui.console_grabbed {
            format!(
                "操作中 {}x{} / {} fps / デコード{:.1}ms（Ctrl+Altで解除、F11で全画面）",
                live.w, live.h, live.fps, ui.console_decode_ms
            )
        } else {
            format!(
                "{}x{} / {} fps / デコード{:.1}ms（画面クリックで操作開始、F11で全画面）",
                live.w, live.h, live.fps, ui.console_decode_ms
            )
        };
        c.fill(
            screen.0 + 4,
            screen.1 + screen.3 - 28,
            text_width(&label, 1) + 16,
            24,
            0x10_14_18,
        );
        c.text(
            screen.0 + 12,
            screen.1 + screen.3 - 24,
            &label,
            0xa9_b8_c4,
            1,
        );
        ui.btn(screen, Action::ConsoleGrab, true);
    } else if vnc_enabled && ui.live.as_ref().map(|l| l.vm == id).unwrap_or(false) {
        ui.console_guest_rect = None;
        let status_text = ui
            .live
            .as_ref()
            .map(|l| l.status.clone())
            .unwrap_or_default();
        c.text(
            screen.0 + 20,
            screen.1 + 20,
            &truncate_px(&status_text, screen.2 - 40),
            WHITE,
            1,
        );
    } else if !vnc_enabled {
        ui.console_guest_rect = None;
        c.text(
            screen.0 + 20,
            screen.1 + 20,
            "VNCが無効なためリアルタイムコンソールは使えません。",
            WHITE,
            1,
        );
        c.text(
            screen.0 + 20,
            screen.1 + 48,
            "設定でVNCを有効にして再起動してください。以下はスクリーンショット方式です。",
            0xa9_b8_c4,
            1,
        );
        if let Some(shot) = &ui.console_shot {
            if shot.vm == id && shot.w > 0 {
                let scale =
                    (screen.2 as f32 / (shot.w as f32)).min((screen.3 - 80) as f32 / shot.h as f32);
                let dw = (shot.w as f32 * scale) as i32;
                let dh = (shot.h as f32 * scale) as i32;
                let dx = screen.0 + (screen.2 - dw) / 2;
                let dy = screen.1 + 80 + ((screen.3 - 80) - dh) / 2;
                c.scale_blit(&shot.px, shot.w, shot.h, (dx, dy, dw, dh), None);
                let _ = scale;
            }
        }
    } else if let Some(shot) = &ui.console_shot {
        if shot.vm == id && shot.w > 0 {
            // Nearest-neighbor scale, preserve aspect.
            let scale = (screen.2 as f32 / shot.w as f32).min(screen.3 as f32 / shot.h as f32);
            let dw = (shot.w as f32 * scale) as i32;
            let dh = (shot.h as f32 * scale) as i32;
            let dx = screen.0 + (screen.2 - dw) / 2;
            let dy = screen.1 + (screen.3 - dh) / 2;
            c.scale_blit(&shot.px, shot.w, shot.h, (dx, dy, dw, dh), None);
            let _ = scale;
            c.text(
                screen.0 + 8,
                screen.1 + screen.3 - 24,
                &format!("{}x{} / 2秒ごと更新", shot.w, shot.h),
                0xa9_b8_c4,
                1,
            );
        } else if !shot.err.is_empty() {
            c.text(
                screen.0 + 20,
                screen.1 + 20,
                &truncate_px(&shot.err, screen.2 - 40),
                RED_LIGHT,
                1,
            );
        }
    } else {
        c.text(screen.0 + 20, screen.1 + 20, "画面取得中…", WHITE, 1);
    }
    // Key buttons + text send.
    let by = y + h - 96;
    let keys: [(&str, Action); 9] = [
        (
            if ui.console_grabbed {
                "解除 (Ctrl+Alt)"
            } else {
                "操作開始"
            },
            Action::ConsoleGrab,
        ),
        ("再接続", Action::ConsoleReconnect),
        ("Enter", Action::ConsoleKey("enter")),
        ("Esc", Action::ConsoleKey("esc")),
        ("Tab", Action::ConsoleKey("tab")),
        ("Ctrl+Alt+Del", Action::ConsoleKey("ctrl-alt-del")),
        ("F12", Action::ConsoleKey("f12")),
        ("画面更新", Action::ConsoleRefresh),
        ("全画面 (F11)", Action::ConsoleFullscreen),
    ];
    let bw = (w - pad * 2 - 80) / 9;
    for (i, (label, action)) in keys.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), by, bw, 38);
        // Screenshot refresh only applies when VNC is off;
        // disable it in live mode instead of a dead button.
        let enabled = running && (*action != Action::ConsoleRefresh || !vnc_enabled);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            enabled,
            false,
        );
        ui.btn(br, action.clone(), enabled);
    }
    let ty = by + 48;
    let field = (x + pad, ty, w - pad * 2 - 220, 38);
    c.fill(field.0, field.1, field.2, field.3, FACE_LIGHT);
    c.border(
        field.0,
        field.1,
        field.2,
        field.3,
        if ui.console_typing {
            ACCENT
        } else {
            PANEL_EDGE
        },
    );
    if ui.console_text.is_empty() && !ui.console_typing {
        c.text(
            field.0 + 10,
            ty + 9,
            "クリックしてテキスト送信（英数字、Enterで送信）",
            MUTED,
            1,
        );
    } else {
        let shown = truncate_tail_px(&ui.console_text, field.2 - 30);
        let tw = c.text(field.0 + 10, ty + 9, &shown, TEXT, 1);
        if ui.console_typing {
            c.fill(field.0 + 12 + tw, ty + 28, 10, 3, ACCENT);
        }
    }
    ui.btn(field, Action::ConsoleTextFocus, running);
    let send_r = (x + w - pad - 200, ty, 200, 38);
    draw_button(
        c,
        send_r,
        if ui.console_typing {
            "送信 (Enter)"
        } else {
            "テキスト送信"
        },
        seen && inside(mouse.0, mouse.1, send_r),
        running,
        true,
    );
    ui.btn(send_r, Action::ConsoleTextFocus, running);
}

/// Guest image rect for fullscreen: whole display, aspect kept.
/// Map a guest-space dirty rect into destination coords.
fn guest_dirty_to_dst(dst: Rect, gw: usize, gh: usize, dirty: Rect) -> Rect {
    let (dx, dy, dw, dh) = dst;
    let x0 = dx + (dirty.0.max(0) as i64 * dw as i64 / gw.max(1) as i64) as i32 - 2;
    let y0 = dy + (dirty.1.max(0) as i64 * dh as i64 / gh.max(1) as i64) as i32 - 2;
    let x1 = dx + ((dirty.0 + dirty.2).max(0) as i64 * dw as i64 / gw.max(1) as i64) as i32 + 2;
    let y1 = dy + ((dirty.1 + dirty.3).max(0) as i64 * dh as i64 / gh.max(1) as i64) as i32 + 2;
    (x0, y0, (x1 - x0).max(1), (y1 - y0).max(1))
}

fn rect_union(a: Rect, b: Rect) -> Rect {
    let x0 = a.0.min(b.0);
    let y0 = a.1.min(b.1);
    let x1 = (a.0 + a.2).max(b.0 + b.2);
    let y1 = (a.1 + a.3).max(b.1 + b.3);
    (x0, y0, x1 - x0, y1 - y0)
}

fn fullscreen_guest_rect(screen: (i32, i32), gw: usize, gh: usize) -> Rect {
    let (sw, sh) = screen;
    if gw == 0 || gh == 0 {
        return (0, 0, sw, sh);
    }
    let scale = (sw as f32 / gw as f32).min(sh as f32 / gh as f32);
    let dw = ((gw as f32 * scale) as i32).clamp(1, sw);
    let dh = ((gh as f32 * scale) as i32).clamp(1, sh);
    ((sw - dw) / 2, (sh - dh) / 2, dw, dh)
}

/// Console fullscreen (v0.13.1, display-main VM use): the guest
/// fills the display -- no taskbar, meters, window chrome or
/// background repaint of any kind while it is up. `full` draws
/// the whole guest image (scene render); otherwise only the
/// accumulated RFB dirty span is scaled in (partial frame).
/// Returns false when there is no live guest to show, so the
/// caller falls back to the normal desktop.
fn render_console_fullscreen(c: &mut Canvas, snap: &Snap, ui: &mut Ui, full: bool) -> bool {
    let Some(id) = ui.selected else { return false };
    let running = snap.status_of(id).map(|s| s.running).unwrap_or(false);
    let live_ok = ui
        .live
        .as_ref()
        .map(|l| l.vm == id && l.w > 0 && !l.px.is_empty())
        .unwrap_or(false);
    if !running || !live_ok {
        ui.console_fullscreen = false;
        ui.console_guest_rect = None;
        return false;
    }
    let (sw, sh) = (c.w as i32, c.h as i32);
    let (gw, gh, fps) = {
        let live = ui.live.as_ref().unwrap();
        (live.w, live.h, live.fps)
    };
    let rect = fullscreen_guest_rect((sw, sh), gw, gh);
    ui.console_guest_rect = Some(rect);
    if full {
        c.fill(0, 0, sw, sh, 0x00_00_00);
        let live_px = &ui.live.as_ref().unwrap().px;
        c.scale_blit(live_px, gw, gh, rect, None);
    } else if let Some(dirty) = ui.console_dirty.take() {
        ui.console_present_rect = Some(guest_dirty_to_dst(rect, gw, gh, dirty));
        let live_px = &ui.live.as_ref().unwrap().px;
        c.scale_blit(live_px, gw, gh, rect, Some(dirty));
    }
    // Hint overlay: shown briefly after entering fullscreen and
    // whenever the grab state is off, never over a grabbed
    // display-main guest during steady use.
    if !ui.console_grabbed || Instant::now() < ui.console_fs_hint_until {
        let label = if ui.console_grabbed {
            format!(
                "全画面 {}x{} / {} fps / デコード{:.1}ms（Ctrl+Altで操作解除、F11/Escで全画面終了）",
                gw, gh, fps, ui.console_decode_ms
            )
        } else {
            format!(
                "全画面 {}x{} / {} fps（クリックで操作開始、F11/Escで全画面終了）",
                gw, gh, fps
            )
        };
        let w = text_width(&label, 1) + 24;
        c.fill(12, sh - 40, w, 28, 0x10_14_18);
        c.border(12, sh - 40, w, 28, ACCENT);
        c.text(24, sh - 34, &label, 0xa9_b8_c4, 1);
    }
    ui.current_owner = Owner::Window(App::Console);
    ui.btn((0, 0, sw, sh), Action::ConsoleGrab, true);
    true
}

/// Partial console frame (v0.13.1): only the guest image
/// changed, so re-render just the console window (its body is
/// repainted, the guest span scaled from the dirty union) and
/// present only its rectangle. Returns the present rect, or
/// None when a full scene render is required (overlays,
/// console not topmost, no live guest).
fn render_console_partial(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    _mouse: (i32, i32),
    _mouse_seen: bool,
) -> Option<Rect> {
    if ui.start_open || ui.confirm.is_some() {
        return None;
    }
    if !ui.message.is_empty() && ui.message_at.elapsed() < Duration::from_secs(8) {
        return None;
    }
    if ui.focused() != Some(App::Console) {
        return None;
    }
    let win = ui.win(App::Console)?.clone();
    if win.minimized {
        return None;
    }
    let id = ui.selected?;
    let status = snap.status_of(id)?;
    if !status.running || !status.def.vnc_enabled {
        return None;
    }
    let live_ok = ui
        .live
        .as_ref()
        .map(|l| l.vm == id && l.w > 0 && !l.px.is_empty())
        .unwrap_or(false);
    if !live_ok {
        return None;
    }
    // Replicate render_console's screen geometry (content rect
    // from render_window, pad 16, note-dependent screen_top).
    let (x, y, w, h) = (win.rect.0 + 1, win.rect.1 + TITLE_H + 1, win.rect.2 - 2, win.rect.3 - TITLE_H - 2);
    let note = !status.def.migrated_to.is_empty() || status.def.spice_enabled;
    let screen_top = if note { 66 } else { 44 };
    let pad = 16;
    let screen = (x + pad, y + screen_top, w - pad * 2, h - screen_top - 108);
    if screen.2 <= 0 || screen.3 <= 0 {
        return None;
    }
    let (gw, gh, fps) = {
        let live = ui.live.as_ref().unwrap();
        (live.w, live.h, live.fps)
    };
    let scale = (screen.2 as f32 / gw as f32).min(screen.3 as f32 / gh as f32);
    let dw = (gw as f32 * scale) as i32;
    let dh = (gh as f32 * scale) as i32;
    let dx = screen.0 + (screen.2 - dw) / 2;
    let dy = screen.1 + (screen.3 - dh) / 2;
    ui.console_guest_rect = Some((dx, dy, dw, dh));
    c.clip = Some((win.rect.0, win.rect.1, win.rect.2, win.rect.3));
    let mut present = (screen.0 - 4, screen.1 - 4, screen.2 + 8, screen.3 + 8);
    if let Some(dirty) = ui.console_dirty.take() {
        present = guest_dirty_to_dst((dx, dy, dw, dh), gw, gh, dirty);
        let live_px = &ui.live.as_ref().unwrap().px;
        c.scale_blit(live_px, gw, gh, (dx, dy, dw, dh), Some(dirty));
    }
    if ui.console_grabbed {
        c.border(dx - 2, dy - 2, dw + 4, dh + 4, ACCENT);
        c.border(dx - 3, dy - 3, dw + 6, dh + 6, ACCENT);
    }
    let label = if ui.console_grabbed {
        format!(
            "操作中 {}x{} / {} fps / デコード{:.1}ms（Ctrl+Altで解除、F11で全画面）",
            gw, gh, fps, ui.console_decode_ms
        )
    } else {
        format!(
            "{}x{} / {} fps / デコード{:.1}ms（画面クリックで操作開始、F11で全画面）",
            gw, gh, fps, ui.console_decode_ms
        )
    };
    c.fill(screen.0 + 4, screen.1 + screen.3 - 28, text_width(&label, 1) + 16, 24, 0x10_14_18);
    c.text(screen.0 + 12, screen.1 + screen.3 - 24, &label, 0xa9_b8_c4, 1);
    c.clip = None;
    // Union with the label strip at the screen bottom.
    let label_rect = (screen.0, screen.1 + screen.3 - 32, screen.2, 32);
    let x0 = present.0.min(label_rect.0);
    let y0 = present.1.min(label_rect.1);
    let x1 = (present.0 + present.2).max(label_rect.0 + label_rect.2);
    let y1 = (present.1 + present.3).max(label_rect.1 + label_rect.3);
    Some((x0, y0, x1 - x0, y1 - y0))
}

// ------------------------------------------------------ drag cache ----
//
// Window drag compositor (v0.13.1): at drag start, capture the
// scene without the dragged window (base) and the window itself
// (sprite). Drag frames are then base memcpy + sprite paste
// (+ stretched sprite for resize), instead of re-rendering
// desktop/meters/every window per mouse move. The full render
// resumes on release, so content stays exact.

struct DragCache {
    app: App,
    resize: bool,
    base: Vec<u32>,
    base_buttons: Vec<Btn>,
    sprite: Vec<u32>,
    sprite_w: usize,
    sprite_h: usize,
    /// Window rect when captured (sprite paste origin offset
    /// includes the 6px shadow).
    start_rect: Rect,
}

fn capture_drag_cache(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    mouse: (i32, i32),
    mouse_seen: bool,
) -> Option<DragCache> {
    let drag = ui.drag.as_ref()?;
    let (app, resize) = (drag.app, drag.resize);
    let win = ui.win(app)?.clone();
    if win.minimized || win.maximized {
        return None;
    }
    let start_rect = drag.start_rect;
    // Sprite: current canvas still shows the window at
    // start_rect (drag_to moved the model, not yet rendered).
    // Capture window + shadow.
    let sprite_rect = (start_rect.0, start_rect.1, start_rect.2 + 6, start_rect.3 + 6);
    let sprite = c.capture(sprite_rect);
    // Base: render the scene with the window hidden but still
    // focused, so other title bars / taskbar match the drag.
    ui.drag_base_app = Some(app);
    render(c, snap, ui, mouse, mouse_seen);
    ui.drag_base_app = None;
    let base = c.px.clone();
    let base_buttons = ui.buttons.clone();
    Some(DragCache {
        app,
        resize,
        base,
        base_buttons,
        sprite,
        sprite_w: sprite_rect.2.max(0) as usize,
        sprite_h: sprite_rect.3.max(0) as usize,
        start_rect,
    })
}

fn render_drag_frame(c: &mut Canvas, ui: &mut Ui, cache: &DragCache) -> bool {
    let Some(win) = ui.win(cache.app).cloned() else {
        return false;
    };
    if c.px.len() != cache.base.len() {
        return false;
    }
    c.px.copy_from_slice(&cache.base);
    c.clip = None;
    if cache.resize {
        // Stretched preview; exact content on release.
        c.scale_blit(
            &cache.sprite,
            cache.sprite_w,
            cache.sprite_h,
            (win.rect.0, win.rect.1, win.rect.2 + 6, win.rect.3 + 6),
            None,
        );
    } else {
        c.blit_sprite(
            &cache.sprite,
            cache.sprite_w,
            cache.sprite_h,
            win.rect.0,
            win.rect.1,
            None,
        );
    }
    // Buttons: base scene buttons + dragged window's chrome
    // buttons shifted by the drag delta (content buttons are
    // inert mid-drag; clicks land after release + full render).
    ui.buttons = cache.base_buttons.clone();
    let (dx, dy) = (
        win.rect.0 - cache.start_rect.0,
        win.rect.1 - cache.start_rect.1,
    );
    ui.current_owner = Owner::Window(cache.app);
    for (i, action) in [
        Action::MinimizeWindow(cache.app),
        Action::MaximizeWindow(cache.app),
        Action::CloseWindow(cache.app),
    ]
    .into_iter()
    .enumerate()
    {
        let r = (
            cache.start_rect.0 + cache.start_rect.2 - (3 - i as i32) * 44 + dx,
            cache.start_rect.1 + 1 + dy,
            43,
            TITLE_H,
        );
        ui.btn(r, action, true);
    }
    true
}

fn render_snapshots(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let Some(id) = ui.selected else {
        c.text(x + pad, y + 20, "VMが選択されていません。", TEXT, 1);
        return;
    };
    let running = snap.is_running(id);
    c.text_bold(
        x + pad,
        y + 12,
        &format!(
            "VM {id} のスナップショット（{}）",
            if running { "稼働中" } else { "停止中" }
        ),
        TEXT,
        1,
    );
    c.text(
        x + pad,
        y + 38,
        "対象はディスク1のみ（複数ディスク・接続イメージでは作成/復元不可）。戻すとVMは停止状態で、RAMは復元されません。",
        MUTED,
        1,
    );
    let header_y = y + 70;
    let rows_y = header_y + 28;
    let row_h = 30;
    let actions_y = y + h - 56;
    let visible = ((actions_y - 10 - rows_y) / row_h).max(1) as usize;
    let inner_w = w - pad * 2;
    c.fill(x + pad, header_y, inner_w, 28, HEADER);
    c.border(x + pad, header_y, inner_w, 28, PANEL_EDGE);
    c.text(x + pad + 12, header_y + 4, "名前", MUTED, 1);
    c.text(x + pad + 320, header_y + 4, "作成日時", MUTED, 1);
    c.text(x + pad + 540, header_y + 4, "VM時刻", MUTED, 1);
    let (list, err) = match &ui.snap_cache {
        Some((vm, list, err, _)) if *vm == id => (list.clone(), err.clone()),
        _ => (Vec::new(), String::new()),
    };
    if !err.is_empty() {
        c.text(
            x + pad + 12,
            rows_y + 12,
            &truncate_px(&err, inner_w - 24),
            RED_LIGHT,
            1,
        );
    } else if list.is_empty() {
        c.text(
            x + pad + 12,
            rows_y + 12,
            "スナップショットはありません。",
            TEXT,
            1,
        );
    }
    ui.snap_scroll = ui.snap_scroll.min(list.len().saturating_sub(visible));
    for (row, s) in list.iter().skip(ui.snap_scroll).take(visible).enumerate() {
        let ry = rows_y + row as i32 * row_h;
        let is_sel = ui.snap_selected.as_deref() == Some(s.name.as_str());
        if is_sel {
            c.fill(x + pad, ry, inner_w, row_h, ACCENT);
        } else if row % 2 == 1 {
            c.fill(x + pad, ry, inner_w, row_h, 0xdf_e6_ec);
        }
        c.fill(x + pad, ry + row_h - 1, inner_w, 1, PANEL_EDGE);
        let fg = if is_sel { WHITE } else { TEXT };
        c.text(x + pad + 12, ry + 5, &truncate_px(&s.name, 290), fg, 1);
        c.text(x + pad + 320, ry + 5, &truncate_px(&s.date, 200), fg, 1);
        c.text(x + pad + 540, ry + 5, &truncate_px(&s.vm_clock, 160), fg, 1);
        ui.btn(
            (x + pad, ry, inner_w, row_h),
            Action::SelectSnapshot(s.name.clone()),
            true,
        );
    }
    let has_sel = ui.snap_selected.is_some();
    let buttons: [(&str, Action, bool); 4] = [
        ("作成", Action::CreateSnapshot, true),
        ("ロールバック", Action::AskSnapshotRollback, has_sel),
        ("削除", Action::AskSnapshotDelete, has_sel),
        ("更新", Action::RefreshSnapshots, true),
    ];
    let bw = (w - pad * 2 - 30) / 4;
    for (i, (label, action, enabled)) in buttons.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), actions_y, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            i == 0,
        );
        ui.btn(br, action.clone(), *enabled);
    }
}

fn section_title(c: &mut Canvas, x: i32, y: i32, w: i32, title: &str) {
    c.fill(x, y, w, 28, HEADER);
    c.fill(x, y, 4, 28, ACCENT);
    c.text_bold(x + 14, y + 4, title, TEXT, 1);
}

// ------------------------------------------- v0.13.0 pools / peers ----

/// Persist a host-settings mutation through the declarative
/// config (clone-mutate-save-swap in vm, then adopt into the
/// settings cache). The closure runs under the config write
/// lock, so duplicate checks inside it are atomic. Secrets are
/// never logged here.
fn update_host_gui<F>(mutate: F) -> Result<(), String>
where
    F: FnOnce(&mut crate::settings::Settings) -> Result<(), String>,
{
    crate::vm::set_config_source("gui");
    let cfg = crate::vm::save_config_mutated(|cfg| mutate(&mut cfg.host))?;
    crate::settings::adopt(cfg.host.clone());
    Ok(())
}

/// Run one long v0.13.0 operation (pool format/add/remount,
/// peer check, replication) on a worker thread. The GUI stays
/// responsive; the result lands in v013_result and the log.
/// Callers must keep secrets out of the returned message.
fn spawn_v013<F>(ui: &mut Ui, label: &str, work: F)
where
    F: FnOnce() -> String + Send + 'static,
{
    if ui.v013_busy {
        ui.set_message("別のプール/ピア操作が実行中です（完了を待ってください）");
        return;
    }
    ui.v013_busy = true;
    ui.v013_result = format!("実行中: {label}…（完了するとここに結果が出ます）");
    ui.set_message(format!("{label}を実行しています…"));
    let tx = ui.v013_tx.clone();
    std::thread::spawn(move || {
        crate::vm::set_config_source("gui");
        let msg = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            Ok(msg) => msg,
            Err(_) => "内部エラーが発生しました（ログを確認してください）".to_string(),
        };
        crate::state::log_line(format!("[gui] {msg}"));
        let _ = tx.send(V013Msg::Done(msg));
    });
}

/// Refresh pool statuses + candidate disks on a worker
/// (pool_status can block on `btrfs device stats`).
fn refresh_pool_cache(ui: &mut Ui, force: bool) {
    if ui.pool_loading {
        return;
    }
    let stale = ui
        .pool_cache
        .as_ref()
        .map(|c| c.at.elapsed() >= Duration::from_secs(30))
        .unwrap_or(true);
    if !force && !stale {
        return;
    }
    ui.pool_loading = true;
    let tx = ui.v013_tx.clone();
    std::thread::spawn(move || {
        let collected = std::panic::catch_unwind(|| {
            let data_dir = crate::vm::data_dir();
            let mut statuses = vec![crate::pool::pool_status(&data_dir, None)];
            for def in crate::settings::get().pools {
                statuses.push(crate::pool::pool_status(&data_dir, Some(&def)));
            }
            (statuses, crate::pool::candidate_disks())
        });
        let (statuses, candidates) = collected.unwrap_or_default();
        let _ = tx.send(V013Msg::Pools(statuses, candidates));
    });
}

fn form_value<'a>(ui: &'a Ui, field: FormField) -> &'a str {
    match field {
        FormField::PoolId => &ui.pool_form_id,
        FormField::PoolName => &ui.pool_form_name,
        FormField::PoolConfirm => &ui.pool_form_confirm,
        FormField::PeerId => &ui.peer_form_id,
        FormField::PeerName => &ui.peer_form_name,
        FormField::PeerAddress => &ui.peer_form_address,
        FormField::PeerToken => &ui.peer_form_token,
    }
}

fn form_value_mut(ui: &mut Ui, field: FormField) -> &mut String {
    match field {
        FormField::PoolId => &mut ui.pool_form_id,
        FormField::PoolName => &mut ui.pool_form_name,
        FormField::PoolConfirm => &mut ui.pool_form_confirm,
        FormField::PeerId => &mut ui.peer_form_id,
        FormField::PeerName => &mut ui.peer_form_name,
        FormField::PeerAddress => &mut ui.peer_form_address,
        FormField::PeerToken => &mut ui.peer_form_token,
    }
}

/// Keyboard handling while a pool/peer form field has focus.
/// Typing mutates the Ui form value directly; Enter/Esc release
/// focus, Tab moves to the next field of the same form.
fn form_key(ui: &mut Ui, code: u16) {
    let Some(field) = ui.form_edit else { return };
    match code {
        KEY_ESC | KEY_ENTER => ui.form_edit = None,
        KEY_TAB => ui.form_edit = Some(field.next()),
        KEY_BACKSPACE | KEY_DELETE => {
            form_value_mut(ui, field).pop();
        }
        _ => {
            if let Some(ch) = key_char(code, ui.shift, ui.caps) {
                let value = form_value_mut(ui, field);
                if value.chars().count() < field.max_chars() {
                    value.push(ch);
                }
            }
        }
    }
}

/// One labelled text field (label above the box). `r` is the
/// whole field rect including the label line.
fn draw_form_field(
    c: &mut Canvas,
    ui: &mut Ui,
    r: Rect,
    label: &str,
    field: FormField,
    placeholder: &str,
    mouse: (i32, i32),
    seen: bool,
) {
    c.text(r.0, r.1, label, MUTED, 1);
    let box_r = (r.0, r.1 + 20, r.2, (r.3 - 20).max(26));
    let focused = ui.form_edit == Some(field);
    c.fill(box_r.0, box_r.1, box_r.2, box_r.3, FACE_LIGHT);
    c.border(
        box_r.0,
        box_r.1,
        box_r.2,
        box_r.3,
        if focused { ACCENT } else { PANEL_EDGE },
    );
    let value = form_value(ui, field).to_string();
    let ty = box_r.1 + (box_r.3 - 20) / 2;
    if value.is_empty() {
        c.text(
            box_r.0 + 8,
            ty,
            &truncate_px(placeholder, box_r.2 - 16),
            MUTED,
            1,
        );
    } else {
        let shown = if field.masked() {
            // Never render the peer token, even while typing.
            "*".repeat(value.chars().count().min(40))
        } else {
            truncate_tail_px(&value, box_r.2 - 24)
        };
        let tw = c.text(box_r.0 + 8, ty, &shown, TEXT, 1);
        if focused {
            c.fill(box_r.0 + 10 + tw, ty + 18, 10, 3, ACCENT);
        }
    }
    let _ = seen;
    let _ = mouse;
    ui.btn(box_r, Action::FormFocus(field), true);
}

fn v013_result_lines(c: &mut Canvas, ui: &Ui, x: i32, y: i32, w: i32, max_lines: usize) {
    if ui.v013_result.is_empty() {
        return;
    }
    let color = if ui.v013_busy { ACCENT } else { TEXT };
    for (i, line) in wrap_px(&ui.v013_result, w, max_lines).iter().enumerate() {
        c.text(x, y + i as i32 * 22, line, color, 1);
    }
}

fn pool_kind_label(kind: &str) -> &'static str {
    if kind == "mirror" {
        "mirror（raid1ミラー）"
    } else {
        "single（冗長なし）"
    }
}

fn scroll_buttons(
    c: &mut Canvas,
    ui: &mut Ui,
    x: i32,
    y: i32,
    kind: u8,
    mouse: (i32, i32),
    seen: bool,
) {
    for (i, (glyph, delta)) in [("上", -1), ("下", 1)].into_iter().enumerate() {
        let br = (x + i as i32 * 40, y, 36, 26);
        draw_button(
            c,
            br,
            glyph,
            seen && inside(mouse.0, mouse.1, br),
            true,
            false,
        );
        ui.btn(br, Action::ListScroll(kind, delta), true);
    }
}

/// Storage pools tab: pool list (default + btrfs pools),
/// candidate disks, create (single/mirror) and add-device
/// forms. Destructive work needs the typed `FORMAT <id>`
/// confirmation plus the modal; pool.rs re-checks every disk
/// (boot/mounted/swap/holders/labels) before formatting.
fn render_storage_pools(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    refresh_pool_cache(ui, false);
    let mut cy = y + 4;
    section_title(
        c,
        x + pad,
        cy,
        inner_w,
        "ストレージプール一覧（既定＋追加プール）",
    );
    let statuses: Vec<crate::pool::PoolStatus> = ui
        .pool_cache
        .as_ref()
        .map(|cache| cache.statuses.clone())
        .unwrap_or_default();
    if statuses.len() > 3 {
        scroll_buttons(c, ui, x + w - pad - 80, cy + 1, 0, mouse, seen);
    }
    cy += 34;
    let row_h = 40;
    let visible = 3usize;
    if statuses.is_empty() {
        c.text(
            x + pad + 12,
            cy + 6,
            if ui.pool_loading {
                "プール状態を取得しています…"
            } else {
                "プール状態を取得できませんでした（「更新」で再取得）"
            },
            MUTED,
            1,
        );
        cy += row_h;
    } else {
        ui.pool_scroll = ui.pool_scroll.min(statuses.len().saturating_sub(visible));
        for status in statuses.iter().skip(ui.pool_scroll).take(visible) {
            let is_sel = ui.pool_selected.as_deref() == Some(status.id.as_str());
            if is_sel {
                c.fill(x + pad, cy, inner_w, row_h, ACCENT);
            }
            c.fill(x + pad, cy + row_h - 1, inner_w, 1, PANEL_EDGE);
            let fg = if is_sel { WHITE } else { TEXT };
            let fg_muted = if is_sel { WHITE } else { MUTED };
            let capacity = if status.mounted {
                format!(
                    "容量 {} / 空き {}",
                    crate::pool::fmt_size(status.total_bytes),
                    crate::pool::fmt_size(status.free_bytes)
                )
            } else {
                "未マウント".to_string()
            };
            c.text_bold(
                x + pad + 12,
                cy + 2,
                &truncate_px(
                    &format!(
                        "{}（{}）{} {}",
                        status.name,
                        status.id,
                        pool_kind_label(&status.kind),
                        capacity
                    ),
                    inner_w - 24,
                ),
                fg,
                1,
            );
            let members = if status.members.is_empty() {
                "メンバー: -".to_string()
            } else {
                format!(
                    "メンバー: {}",
                    status
                        .members
                        .iter()
                        .map(|m| format!("/dev/{m}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            c.text(
                x + pad + 12,
                cy + 20,
                &truncate_px(&format!("{} / {}", members, status.health), inner_w - 24),
                fg_muted,
                1,
            );
            ui.btn(
                (x + pad, cy, inner_w, row_h),
                Action::PoolSelect(status.id.clone()),
                true,
            );
            cy += row_h;
        }
        if statuses.len() > visible {
            c.text_right(
                x + w - pad - 88,
                cy - visible as i32 * row_h - 26,
                &format!(
                    "{}-{} / {} 件",
                    ui.pool_scroll + 1,
                    (ui.pool_scroll + visible).min(statuses.len()),
                    statuses.len()
                ),
                MUTED,
                1,
            );
        }
    }
    // List actions.
    cy += 8;
    let selected_pool = ui.pool_selected.clone();
    let selected_is_extra = selected_pool
        .as_deref()
        .map(|id| id != crate::pool::DEFAULT_POOL_ID)
        .unwrap_or(false);
    let pool_vm_count = selected_pool
        .as_deref()
        .map(|id| snap.statuses.iter().filter(|s| s.def.pool == id).count())
        .unwrap_or(0);
    let buttons: [(&str, Action, bool); 2] = [
        ("状態を更新", Action::PoolRefresh, !ui.pool_loading),
        (
            "選択プールを再マウント",
            Action::PoolRemount,
            selected_is_extra && !ui.v013_busy,
        ),
    ];
    let bw = (inner_w * 46 / 100 - 10) / 2;
    for (i, (label, action, enabled)) in buttons.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), cy, bw, 38);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            false,
        );
        ui.btn(br, action.clone(), *enabled);
    }
    c.text(
        x + pad + inner_w * 46 / 100 + 8,
        cy + 8,
        &truncate_px(
            &match &selected_pool {
                Some(id) => format!("選択中: {id}（配置VM {pool_vm_count} 台。配置変更はVM設定）"),
                None => "プールを選択してください".to_string(),
            },
            inner_w * 54 / 100 - 16,
        ),
        MUTED,
        1,
    );
    cy += 48;
    // Create / add mode tabs.
    for (i, label) in ["プール作成", "ディスク追加（容量追加/mirror化）"]
        .iter()
        .enumerate()
    {
        let br = (x + pad + i as i32 * (inner_w / 2), cy, inner_w / 2 - 6, 34);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            ui.pool_mode == i,
        );
        ui.btn(br, Action::PoolMode(i), true);
    }
    cy += 44;
    let form_top = cy;
    let result_y = y + h - 48;
    // Candidate disks (left column).
    let cand_w = inner_w * 50 / 100;
    c.text_bold(
        x + pad,
        form_top,
        if ui.pool_mode == 0 {
            "候補ディスク（クリックで選択/解除）"
        } else {
            "追加するディスク（1台選択）"
        },
        TEXT,
        1,
    );
    let candidates: Vec<crate::pool::PoolDiskInfo> = ui
        .pool_cache
        .as_ref()
        .map(|cache| cache.candidates.clone())
        .unwrap_or_default();
    if candidates.len() > 4 {
        scroll_buttons(c, ui, x + pad + cand_w - 80, form_top - 2, 1, mouse, seen);
    }
    let mut dy = form_top + 26;
    let cand_visible = (((result_y - dy) / 42).max(1) as usize).min(5);
    if candidates.is_empty() {
        c.text(
            x + pad + 12,
            dy + 4,
            if ui.pool_loading {
                "ディスクを調べています…"
            } else {
                "ディスクが見つかりません"
            },
            MUTED,
            1,
        );
    }
    ui.cand_scroll = ui
        .cand_scroll
        .min(candidates.len().saturating_sub(cand_visible));
    for disk in candidates.iter().skip(ui.cand_scroll).take(cand_visible) {
        let checked = ui.pool_form_members.contains(&disk.name);
        let eligible = disk.eligible();
        if checked {
            c.fill(x + pad, dy, cand_w, 40, 0xd9_e8_d0);
        }
        c.fill(x + pad, dy + 39, cand_w, 1, PANEL_EDGE);
        c.text(
            x + pad + 8,
            dy + 1,
            &truncate_px(
                &format!(
                    "{} /dev/{} {} {}{}",
                    if checked { "[x]" } else { "[ ]" },
                    disk.name,
                    disk.size_label(),
                    disk.model,
                    if disk.is_boot { "（起動）" } else { "" }
                ),
                cand_w - 16,
            ),
            if eligible { TEXT } else { MUTED },
            1,
        );
        c.text(
            x + pad + 8,
            dy + 19,
            &truncate_px(
                &match &disk.blocked {
                    Some(reason) => format!("使用不可: {reason}"),
                    None => {
                        if disk.serial.is_empty() {
                            "選択可（初期化で全データ消去）".to_string()
                        } else {
                            format!("選択可（初期化で全消去）S/N {}", disk.serial)
                        }
                    }
                },
                cand_w - 16,
            ),
            if eligible { MUTED } else { RED_LIGHT },
            1,
        );
        ui.btn(
            (x + pad, dy, cand_w, 40),
            Action::PoolToggleDisk(disk.name.clone()),
            eligible && !ui.v013_busy,
        );
        dy += 42;
    }
    // Form (right column).
    let fx = x + pad + cand_w + 16;
    let fw = inner_w - cand_w - 16;
    let mut fy = form_top;
    if ui.pool_mode == 0 {
        draw_form_field(
            c,
            ui,
            (fx, fy, fw, 52),
            "プールID（小文字英数と-、24文字以内）",
            FormField::PoolId,
            "例 fast / mirror1",
            mouse,
            seen,
        );
        fy += 52;
        draw_form_field(
            c,
            ui,
            (fx, fy, fw, 52),
            "プール名（空欄でIDと同じ）",
            FormField::PoolName,
            "例 高速プール",
            mouse,
            seen,
        );
        fy += 52;
        let kind_label = format!(
            "種別: {}（クリックで切替）",
            pool_kind_label(&ui.pool_form_kind)
        );
        let br = (fx, fy, fw, 38);
        draw_button(
            c,
            br,
            &kind_label,
            seen && inside(mouse.0, mouse.1, br),
            !ui.v013_busy,
            false,
        );
        ui.btn(br, Action::PoolKindCycle, !ui.v013_busy);
        fy += 42;
    } else {
        let target = selected_pool
            .as_deref()
            .and_then(|id| {
                crate::settings::get()
                    .pools
                    .into_iter()
                    .find(|p| p.id == id)
            })
            .map(|p| {
                format!(
                    "{}（{} / {}）メンバー {}",
                    p.name,
                    p.id,
                    pool_kind_label(&p.kind),
                    p.members.join(", ")
                )
            })
            .unwrap_or_else(|| "（上の一覧で追加先プールを選択）".to_string());
        c.text_bold(fx, fy, "追加先プール", TEXT, 1);
        for (i, line) in wrap_px(&target, fw, 2).iter().enumerate() {
            c.text(fx, fy + 24 + i as i32 * 22, line, MUTED, 1);
        }
        fy += 76;
        c.text(
            fx,
            fy,
            &truncate_px("mirrorはraid1へbalance変換、singleは容量追加のみです。", fw),
            MUTED,
            1,
        );
        fy += 30;
    }
    let confirm_hint = if ui.pool_mode == 0 {
        if ui.pool_form_id.trim().is_empty() {
            "FORMAT <プールID>".to_string()
        } else {
            format!("FORMAT {}", ui.pool_form_id.trim())
        }
    } else {
        match &selected_pool {
            Some(id) => format!("FORMAT {id}"),
            None => "FORMAT <プールID>".to_string(),
        }
    };
    draw_form_field(
        c,
        ui,
        (fx, fy, fw, 52),
        "確認文字列（対象ディスクは全消去）",
        FormField::PoolConfirm,
        &confirm_hint,
        mouse,
        seen,
    );
    fy += 56;
    let exec_label = if ui.pool_mode == 0 {
        format!(
            "プールを作成（選択 {} 台を初期化）",
            ui.pool_form_members.len()
        )
    } else {
        "ディスクを追加（初期化）".to_string()
    };
    let br = (fx, fy, fw, 42);
    draw_button(
        c,
        br,
        &exec_label,
        seen && inside(mouse.0, mouse.1, br),
        !ui.v013_busy,
        true,
    );
    ui.btn(
        br,
        if ui.pool_mode == 0 {
            Action::AskPoolCreate
        } else {
            Action::AskPoolAdd
        },
        !ui.v013_busy,
    );
    v013_result_lines(c, ui, x + pad, result_y, inner_w, 2);
}

fn render_storage(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    for (i, label) in ["概要", "プール"].iter().enumerate() {
        let br = (x + pad + i as i32 * 150, y + 10, 140, 36);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            ui.storage_tab == i,
        );
        ui.btn(br, Action::StorageTab(i), true);
    }
    if ui.storage_tab == 1 {
        render_storage_pools(c, snap, ui, (x, y + 54, w, h - 54), mouse, seen);
        return;
    }
    let mut cy = y + 58;
    section_title(c, x + pad, cy, inner_w, "データ領域");
    cy += 38;
    let used = snap
        .host
        .data_total_bytes
        .saturating_sub(snap.host.data_free_bytes);
    let frac = if snap.host.data_total_bytes > 0 {
        used as f32 / snap.host.data_total_bytes as f32
    } else {
        0.0
    };
    c.text(
        x + pad,
        cy,
        &format!(
            "使用 {} / {}（空き {}）",
            crate::vm::fmt_bytes(used),
            crate::vm::fmt_bytes(snap.host.data_total_bytes),
            crate::vm::fmt_bytes(snap.host.data_free_bytes)
        ),
        TEXT,
        1,
    );
    c.bar(x + pad, cy + 26, inner_w, frac);
    cy += 52;
    // Per-VM disk usage.
    section_title(c, x + pad, cy, inner_w, "VMディスク");
    cy += 36;
    if snap.statuses.is_empty() {
        c.text(x + pad + 12, cy, "VMがありません。", MUTED, 1);
        cy += 24;
    }
    for s in snap.statuses.iter().take(6) {
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(&format!("VM {} {}", s.def.id, s.def.name), inner_w - 320),
            TEXT,
            1,
        );
        c.text_right(
            x + w - pad - 12,
            cy,
            &format!(
                "実使用 {} / 割当 {} GiB",
                crate::vm::fmt_bytes(s.disk_actual_bytes),
                s.def.disks.iter().map(|d| d.size_gib).sum::<u32>()
            ),
            MUTED,
            1,
        );
        cy += 24;
    }
    cy += 8;
    // Templates + ISO + floppy libraries.
    let cfg = crate::vm::config_snapshot();
    let media = crate::vm::list_media_all();
    let floppies = crate::vm::list_floppy();
    section_title(
        c,
        x + pad,
        cy,
        inner_w,
        "テンプレート / イメージ / フロッピー",
    );
    cy += 36;
    let mut lines: Vec<String> = Vec::new();
    for t in &cfg.templates {
        lines.push(format!(
            "テンプレート {}（{}、{} GiB）",
            t.name, t.slug, t.virtual_gib
        ));
    }
    for m in &media {
        lines.push(format!(
            "{} {}（{}）",
            if m.kind == "iso" {
                "ISO"
            } else {
                "イメージ"
            },
            m.name,
            crate::vm::fmt_bytes(m.size_bytes)
        ));
    }
    for f in &floppies {
        lines.push(format!(
            "フロッピー {}（{}）",
            f.name,
            crate::vm::floppy_size_label(f.size_bytes)
        ));
    }
    if lines.is_empty() {
        c.text(
            x + pad + 12,
            cy,
            "まだありません。アップロードはWeb GUIからどうぞ。",
            MUTED,
            1,
        );
        cy += 24;
    }
    for line in lines.iter().take(8) {
        if cy > y + h - 120 {
            break;
        }
        c.text(x + pad + 12, cy, &truncate_px(line, inner_w - 24), TEXT, 1);
        cy += 24;
    }
    // Blank floppy creation + attach to selected VM.
    let by = y + h - 104;
    c.text(
        x + pad,
        by,
        "空フロッピー作成（FAT12フォーマット済み）と、選択VMへの装着:",
        MUTED,
        1,
    );
    let buttons: [(String, Action, bool); 5] = [
        ("720K作成".into(), Action::CreateFloppy(720), true),
        ("1.2M作成".into(), Action::CreateFloppy(1200), true),
        ("1.44M作成".into(), Action::CreateFloppy(1440), true),
        ("2.88M作成".into(), Action::CreateFloppy(2880), true),
        (
            "選択VMのA:へ最新を装着".into(),
            Action::AttachLatestFloppy,
            ui.selected.is_some() && !floppies.is_empty(),
        ),
    ];
    let bw = (w - pad * 2 - 40) / 5;
    for (i, (label, action, enabled)) in buttons.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), by + 28, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            false,
        );
        ui.btn(br, action.clone(), *enabled);
    }
}

fn fmt_unix_jst_gui(unix: i64) -> String {
    if unix <= 0 {
        return "-".into();
    }
    crate::state::fmt_jst(unix)
}

fn migration_phase_label(phase: &str) -> &'static str {
    match phase {
        "checking" => "確認中",
        "preparing" => "相手側を準備中",
        "migrating" => "転送中",
        "finishing" => "完了処理中",
        "done" => "完了",
        "failed" => "失敗",
        "cancelled" => "中止",
        _ => "不明",
    }
}

/// Peers / live migration / replication tab (Backup/運用).
/// Sub-tab 0 registers peers and checks connections; sub-tab 1
/// migrates or replicates the selected VM to the selected peer
/// and manages periodic replication. The peer token is masked
/// on screen and never logged.
fn render_ops_peers(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    let mut cy = y + 58;
    for (i, label) in ["ピア登録/接続確認", "移行/レプリケーション"]
        .iter()
        .enumerate()
    {
        let br = (x + pad + i as i32 * (inner_w / 2), cy, inner_w / 2 - 6, 34);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            ui.peer_subtab == i,
        );
        ui.btn(br, Action::PeerSubTab(i), true);
    }
    cy += 46;
    let settings = crate::settings::get();
    let result_y = y + h - 52;
    if ui.peer_subtab == 0 {
        section_title(c, x + pad, cy, inner_w, "ピアホスト一覧");
        if settings.peers.len() > 3 {
            scroll_buttons(c, ui, x + w - pad - 80, cy + 1, 2, mouse, seen);
        }
        cy += 36;
        if settings.peers.is_empty() {
            c.text(
                x + pad + 12,
                cy + 4,
                "ピアが未登録です。下のフォームから登録してください（相手の読み書きAPIトークンが必要）。",
                MUTED,
                1,
            );
            cy += 36;
        }
        ui.peer_scroll = ui.peer_scroll.min(settings.peers.len().saturating_sub(3));
        for peer in settings.peers.iter().skip(ui.peer_scroll).take(3) {
            let is_sel = ui.peer_selected.as_deref() == Some(peer.id.as_str());
            if is_sel {
                c.fill(x + pad, cy, inner_w, 40, ACCENT);
            }
            c.fill(x + pad, cy + 39, inner_w, 1, PANEL_EDGE);
            let fg = if is_sel { WHITE } else { TEXT };
            let fg_muted = if is_sel { WHITE } else { MUTED };
            c.text_bold(
                x + pad + 12,
                cy + 2,
                &truncate_px(
                    &format!("{}（{}）{}", peer.name, peer.id, peer.address),
                    inner_w - 24,
                ),
                fg,
                1,
            );
            let fingerprint = crate::migrate::peer_cert_fingerprint(&peer.id)
                .map(|fp| format!("証明書 {}", truncate_px(&fp, 360)))
                .unwrap_or_else(|| "証明書 未記録（初回接続で記録）".to_string());
            c.text(
                x + pad + 12,
                cy + 20,
                &truncate_px(
                    &format!(
                        "トークン{} / {}",
                        if peer.token.is_empty() {
                            "未設定（フォームで再入力）"
                        } else {
                            "設定済み"
                        },
                        fingerprint
                    ),
                    inner_w - 24,
                ),
                fg_muted,
                1,
            );
            ui.btn(
                (x + pad, cy, inner_w, 40),
                Action::PeerSelect(peer.id.clone()),
                true,
            );
            cy += 40;
        }
        cy += 8;
        let has_peer = ui.peer_selected.is_some();
        let buttons: [(&str, Action, bool); 2] = [
            ("接続確認", Action::PeerCheck, has_peer && !ui.v013_busy),
            ("選択ピアを削除", Action::AskDeletePeer, has_peer),
        ];
        let bw = (inner_w - 10) / 2;
        for (i, (label, action, enabled)) in buttons.iter().enumerate() {
            let br = (x + pad + i as i32 * (bw + 10), cy, bw, 40);
            draw_button(
                c,
                br,
                label,
                seen && inside(mouse.0, mouse.1, br),
                *enabled,
                i == 0,
            );
            ui.btn(br, action.clone(), *enabled);
        }
        cy += 48;
        section_title(
            c,
            x + pad,
            cy,
            inner_w,
            "ピア登録/更新（同じIDは更新。トークンは表示・記録しません）",
        );
        cy += 34;
        let col_w = (inner_w - 16) / 2;
        draw_form_field(
            c,
            ui,
            (x + pad, cy, col_w, 52),
            "ピアID（小文字英数・-・_）",
            FormField::PeerId,
            "例 host2",
            mouse,
            seen,
        );
        draw_form_field(
            c,
            ui,
            (x + pad + col_w + 16, cy, col_w, 52),
            "ピア名",
            FormField::PeerName,
            "例 R320-2",
            mouse,
            seen,
        );
        cy += 54;
        draw_form_field(
            c,
            ui,
            (x + pad, cy, col_w, 52),
            "アドレス（IP/ホスト名[:ポート]、HTTPS）",
            FormField::PeerAddress,
            "例 192.168.1.20:8443",
            mouse,
            seen,
        );
        draw_form_field(
            c,
            ui,
            (x + pad + col_w + 16, cy, col_w, 52),
            "相手の読み書きAPIトークン",
            FormField::PeerToken,
            "yado_…（相手のAPIトークン画面で発行）",
            mouse,
            seen,
        );
        cy += 58;
        let br = (x + pad, cy, inner_w, 42);
        draw_button(
            c,
            br,
            "ピアを登録/更新",
            seen && inside(mouse.0, mouse.1, br),
            !ui.v013_busy,
            true,
        );
        ui.btn(br, Action::PeerRegister, !ui.v013_busy);
    } else {
        // Target VM / peer selectors.
        section_title(c, x + pad, cy, inner_w, "対象VM / ピア");
        cy += 38;
        let vm_label = ui
            .selected
            .and_then(|id| snap.status_of(id))
            .map(|s| {
                format!(
                    "VM {} {}{}",
                    s.def.id,
                    s.def.name,
                    if !s.def.migrated_to.is_empty() {
                        format!("（{} へ移行済み）", s.def.migrated_to)
                    } else if s.running {
                        "（稼働中）".to_string()
                    } else {
                        "（停止中）".to_string()
                    }
                )
            })
            .unwrap_or_else(|| "VM未選択".to_string());
        let peer_label = ui
            .peer_selected
            .as_deref()
            .and_then(|id| settings.peers.iter().find(|p| p.id == id))
            .map(|p| format!("{}（{}）{}", p.name, p.id, p.address))
            .unwrap_or_else(|| "ピア未選択（左のタブで登録/選択）".to_string());
        for (i, (label, action)) in [
            (
                format!("対象VM: {vm_label}（クリックで次へ）"),
                Action::PeerVmCycle(1),
            ),
            (
                format!("対象ピア: {peer_label}（クリックで次へ）"),
                Action::PeerCycle(1),
            ),
        ]
        .iter()
        .enumerate()
        {
            let br = (x + pad, cy + i as i32 * 44, inner_w, 38);
            draw_button(
                c,
                br,
                label,
                seen && inside(mouse.0, mouse.1, br),
                true,
                false,
            );
            ui.btn(br, action.clone(), true);
        }
        cy += 96;
        // Migration job status (cheap mutex read per frame).
        section_title(c, x + pad, cy, inner_w, "ライブマイグレーション");
        cy += 36;
        let job = crate::migrate::job_status();
        match &job {
            None => {
                c.text(
                    x + pad + 12,
                    cy + 2,
                    "移行ジョブはありません。稼働中VMをディスク込みで相手へ移します（失敗時は元VMが継続）。",
                    MUTED,
                    1,
                );
                cy += 30;
            }
            Some(job) => {
                c.text_bold(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "VM {} → {}: {} {}%",
                            job.vm_id,
                            job.peer_id,
                            migration_phase_label(&job.phase),
                            job.percent
                        ),
                        inner_w - 24,
                    ),
                    TEXT,
                    1,
                );
                c.bar(
                    x + pad + 12,
                    cy + 24,
                    inner_w - 24,
                    job.percent as f32 / 100.0,
                );
                cy += 38;
                for line in wrap_px(&job.message, inner_w - 24, 2) {
                    c.text(x + pad + 12, cy, &line, MUTED, 1);
                    cy += 22;
                }
                if cy < y + 330 {
                    cy = y + 330;
                }
            }
        }
        let job_active = job.as_ref().map(|j| j.is_active()).unwrap_or(false);
        let has_target = ui.selected.is_some() && ui.peer_selected.is_some();
        let buttons: [(&str, Action, bool); 3] = [
            (
                "ライブマイグレーション開始",
                Action::AskStartMigration,
                has_target && !job_active,
            ),
            ("移行をキャンセル", Action::MigrationCancel, job_active),
            (
                "レプリケーション今すぐ実行",
                Action::ReplicaNow,
                has_target && !ui.v013_busy && !crate::migrate::replica_running(),
            ),
        ];
        let bw = (inner_w - 20) / 3;
        for (i, (label, action, enabled)) in buttons.iter().enumerate() {
            let br = (x + pad + i as i32 * (bw + 10), cy, bw, 42);
            draw_button(
                c,
                br,
                label,
                seen && inside(mouse.0, mouse.1, br),
                *enabled,
                i == 0,
            );
            ui.btn(br, action.clone(), *enabled);
        }
        cy += 54;
        // Periodic replication.
        section_title(
            c,
            x + pad,
            cy,
            inner_w,
            "定期レプリケーション（相手では停止状態の複製）",
        );
        if settings.replicas.len() > 3 {
            scroll_buttons(c, ui, x + w - pad - 80, cy + 1, 3, mouse, seen);
        }
        cy += 36;
        let buttons: [(String, Action, bool); 3] = [
            (
                format!(
                    "間隔: {}時間ごと（クリックで切替）",
                    ui.replica_interval_hours
                ),
                Action::ReplicaIntervalCycle,
                true,
            ),
            (
                "対象VM/ピアで追加/更新".into(),
                Action::ReplicaAdd,
                has_target,
            ),
            (
                "選択した定期複製を削除".into(),
                Action::ReplicaDelete,
                ui.replica_selected.is_some(),
            ),
        ];
        for (i, (label, action, enabled)) in buttons.iter().enumerate() {
            let br = (x + pad + i as i32 * (bw + 10), cy, bw, 40);
            draw_button(
                c,
                br,
                label,
                seen && inside(mouse.0, mouse.1, br),
                *enabled,
                false,
            );
            ui.btn(br, action.clone(), *enabled);
        }
        cy += 50;
        if settings.replicas.is_empty() {
            c.text(x + pad + 12, cy + 2, "定期複製はありません。", MUTED, 1);
        }
        ui.replica_scroll = ui
            .replica_scroll
            .min(settings.replicas.len().saturating_sub(3));
        for replica in settings.replicas.iter().skip(ui.replica_scroll).take(3) {
            if cy > result_y - 34 {
                break;
            }
            let is_sel =
                ui.replica_selected.as_ref() == Some(&(replica.vm_id, replica.peer_id.clone()));
            if is_sel {
                c.fill(x + pad, cy, inner_w, 32, ACCENT);
            }
            c.fill(x + pad, cy + 31, inner_w, 1, PANEL_EDGE);
            let fg = if is_sel { WHITE } else { TEXT };
            let state = if !replica.last_error.is_empty() {
                format!("エラー: {}", replica.last_error)
            } else if replica.last_ok > 0 {
                format!("最終成功 {}", fmt_unix_jst_gui(replica.last_ok))
            } else {
                "未実行".to_string()
            };
            c.text(
                x + pad + 12,
                cy + 5,
                &truncate_px(
                    &format!(
                        "VM {} → {} / {}時間ごと / {}",
                        replica.vm_id, replica.peer_id, replica.interval_hours, state
                    ),
                    inner_w - 24,
                ),
                fg,
                1,
            );
            ui.btn(
                (x + pad, cy, inner_w, 32),
                Action::ReplicaSelect(replica.vm_id, replica.peer_id.clone()),
                true,
            );
            cy += 32;
        }
        if crate::migrate::replica_running() {
            c.text(
                x + pad + 12,
                cy + 4,
                "レプリケーション実行中です…",
                ACCENT,
                1,
            );
        }
    }
    v013_result_lines(c, ui, x + pad, result_y, inner_w, 2);
}

fn render_backup(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    // Tabs.
    let tabs = [
        "バック",
        "設定履歴",
        "トークン",
        "ヘルス",
        "アカウント",
        "初期設定",
        "外部・通知",
        "履歴グラフ",
        "ピア/移行",
    ];
    let tw = (inner_w - 32) / 9;
    for (i, label) in tabs.iter().enumerate() {
        let br = (x + pad + i as i32 * (tw + 4), y + 10, tw, 36);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            ui.ops_tab == i,
        );
        ui.btn(br, Action::OpsTab(i), true);
    }
    let mut cy = y + 58;
    let actions_y = y + h - 104;
    if ui.ops_tab >= 5 {
        refresh_ops2_cache(ui);
    }
    match ui.ops_tab {
        8 => render_ops_peers(c, snap, ui, r, mouse, seen),
        5 => render_ops_setup(c, snap, ui, r, mouse, seen),
        6 => render_ops_ext_notify(c, snap, ui, r, mouse, seen),
        7 => render_ops_history(c, snap, ui, r, mouse, seen),
        1 => {
            c.text(
                x + pad,
                cy,
                "設定保存のたびに変更前を最大50件保存。復元自体も履歴に残ります。",
                MUTED,
                1,
            );
            cy += 30;
            let entries = crate::ops::list_history(&crate::vm::data_dir());
            if entries.is_empty() {
                c.text(x + pad + 12, cy, "履歴はまだありません。", TEXT, 1);
            }
            for e in entries.iter().take(12) {
                if cy > actions_y - 34 {
                    break;
                }
                let is_sel = ui.history_selected.as_deref() == Some(e.name.as_str());
                if is_sel {
                    c.fill(x + pad, cy - 3, inner_w, 30, ACCENT);
                }
                let fg = if is_sel { WHITE } else { TEXT };
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "{}  変更元:{}  +{} / -{} 行  {}",
                            fmt_unix_jst_gui(e.unix),
                            e.source,
                            e.added,
                            e.removed,
                            crate::vm::fmt_bytes(e.bytes)
                        ),
                        inner_w - 24,
                    ),
                    fg,
                    1,
                );
                ui.btn(
                    (x + pad, cy - 3, inner_w, 30),
                    Action::SelectHistory(e.name.clone()),
                    true,
                );
                cy += 30;
            }
            let buttons: [(&str, Action, bool); 2] = [
                (
                    "選択した時点へ戻す",
                    Action::AskRestoreHistory,
                    ui.history_selected.is_some(),
                ),
                ("Web GUIで差分を見る", Action::OpenApp(App::Host), true),
            ];
            let bw = (inner_w - 10) / 2;
            for (i, (label, action, enabled)) in buttons.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw + 10), actions_y + 48, bw, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    i == 0,
                );
                ui.btn(br, action.clone(), *enabled);
            }
        }
        2 => {
            c.text(
                x + pad,
                cy,
                "Bearerトークン（ハッシュ保存・作成時に1回だけ表示）。/api/status・/metrics用。",
                MUTED,
                1,
            );
            cy += 30;
            if !ui.ops_secret.is_empty() {
                c.fill(x + pad, cy - 4, inner_w, 34, HEADER);
                c.border(x + pad, cy - 4, inner_w, 34, ACCENT);
                c.text(
                    x + pad + 12,
                    cy + 3,
                    &truncate_px(&format!("新規トークン: {}", ui.ops_secret), inner_w - 24),
                    TEXT,
                    1,
                );
                cy += 42;
            }
            let tokens = crate::ops::list_tokens();
            if tokens.is_empty() {
                c.text(x + pad + 12, cy, "トークンはありません。", TEXT, 1);
                cy += 30;
            }
            for t in tokens.iter().take(10) {
                if cy > actions_y - 34 {
                    break;
                }
                let is_sel = ui.token_selected.as_deref() == Some(t.id.as_str());
                if is_sel {
                    c.fill(x + pad, cy - 3, inner_w, 30, ACCENT);
                }
                let fg = if is_sel { WHITE } else { TEXT };
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "{}（{}）  作成 {}  最終使用 {}",
                            t.name,
                            if t.scope == "rw" {
                                "読み書き"
                            } else {
                                "読み取り専用"
                            },
                            fmt_unix_jst_gui(t.created),
                            fmt_unix_jst_gui(t.last_used)
                        ),
                        inner_w - 24,
                    ),
                    fg,
                    1,
                );
                ui.btn(
                    (x + pad, cy - 3, inner_w, 30),
                    Action::SelectToken(t.id.clone()),
                    true,
                );
                cy += 30;
            }
            let buttons: [(&str, Action, bool); 3] = [
                ("読み取りトークン作成", Action::TokenCreateRead, true),
                ("読み書きトークン作成", Action::TokenCreateRw, true),
                (
                    "選択を失効",
                    Action::AskRevokeToken,
                    ui.token_selected.is_some(),
                ),
            ];
            let bw = (inner_w - 20) / 3;
            for (i, (label, action, enabled)) in buttons.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw + 10), actions_y + 48, bw, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    i == 0,
                );
                ui.btn(br, action.clone(), *enabled);
            }
        }
        3 => {
            let health = crate::ops::host_health();
            let settings = crate::settings::get();
            c.text(
                x + pad,
                cy,
                &format!(
                    "しきい値: 容量{}% / 温度{}℃（変更はWeb GUIホスト設定）",
                    settings.alert_disk_pct, settings.alert_temp_c
                ),
                MUTED,
                1,
            );
            cy += 30;
            if health.alerts.is_empty() {
                c.text(x + pad + 12, cy, "アラートはありません。", TEXT, 1);
                cy += 28;
            }
            for a in &health.alerts {
                if cy > actions_y - 60 {
                    break;
                }
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(&format!("[{}] {}", a.level, a.message), inner_w - 24),
                    RED_LIGHT,
                    1,
                );
                cy += 28;
            }
            if health.temps.is_empty() {
                c.text(
                    x + pad + 12,
                    cy,
                    "温度センサー: なし（仮想環境では通常ありません）",
                    MUTED,
                    1,
                );
                cy += 28;
            } else {
                for (label, temp) in health.temps.iter().take(6) {
                    c.text(
                        x + pad + 12,
                        cy,
                        &truncate_px(&format!("温度 {label}: {temp:.1}℃"), inner_w - 24),
                        TEXT,
                        1,
                    );
                    cy += 28;
                }
            }
            if !health.smart_note.is_empty() {
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(&format!("SMART: {}", health.smart_note), inner_w - 24),
                    MUTED,
                    1,
                );
                cy += 28;
            }
            for d in health.smart.iter().take(8) {
                if cy > y + h - 40 {
                    break;
                }
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "/dev/{} {} SMART:{} 温度:{} 通電:{} 代替セクタ:{}",
                            d.device,
                            d.model,
                            d.health,
                            d.temp_c
                                .map(|t| format!("{t}℃"))
                                .unwrap_or_else(|| "-".into()),
                            d.power_on_hours
                                .map(|v| format!("{v}h"))
                                .unwrap_or_else(|| "-".into()),
                            d.reallocated
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".into())
                        ),
                        inner_w - 24,
                    ),
                    TEXT,
                    1,
                );
                cy += 28;
            }
        }
        4 => {
            c.text(
                x + pad,
                cy,
                "Web GUIアカウント（管理者/操作者/閲覧のみ）。詳細な追加・変更はWeb GUIでも可能。",
                MUTED,
                1,
            );
            cy += 30;
            if !ui.ops_secret.is_empty() {
                c.fill(x + pad, cy - 4, inner_w, 34, HEADER);
                c.border(x + pad, cy - 4, inner_w, 34, ACCENT);
                c.text(
                    x + pad + 12,
                    cy + 3,
                    &truncate_px(&ui.ops_secret, inner_w - 24),
                    TEXT,
                    1,
                );
                cy += 42;
            }
            let accounts = crate::accounts::list();
            if accounts.is_empty() {
                c.text(
                    x + pad + 12,
                    cy,
                    "アカウントがありません（PINログイン中）。管理者を作成してください。",
                    TEXT,
                    1,
                );
                cy += 30;
            }
            for a in accounts.iter().take(10) {
                if cy > actions_y - 34 {
                    break;
                }
                let is_sel = ui.account_selected.as_deref() == Some(a.name.as_str());
                if is_sel {
                    c.fill(x + pad, cy - 3, inner_w, 30, ACCENT);
                }
                let fg = if is_sel { WHITE } else { TEXT };
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "{}（{}） {} / VNC:{}",
                            a.name,
                            a.role.label(),
                            if a.enabled { "有効" } else { "無効" },
                            if a.vnc_password.is_empty() {
                                "未設定"
                            } else {
                                "設定済み"
                            }
                        ),
                        inner_w - 24,
                    ),
                    fg,
                    1,
                );
                ui.btn(
                    (x + pad, cy - 3, inner_w, 30),
                    Action::SelectAccount(a.name.clone()),
                    true,
                );
                cy += 30;
            }
            let sel = ui.account_selected.is_some();
            let buttons: [(&str, Action, bool); 4] = [
                ("管理者を追加", Action::AccountCreateAdmin, true),
                ("有効/無効", Action::AccountToggle, sel),
                ("ロール切替", Action::AccountCycleRole, sel),
                ("選択を削除", Action::AskDeleteAccount, sel),
            ];
            let bw = (inner_w - 30) / 4;
            for (i, (label, action, enabled)) in buttons.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw + 10), actions_y, bw, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    i == 0,
                );
                ui.btn(br, action.clone(), *enabled);
            }
            let buttons2: [(&str, Action, bool); 3] = [
                ("パスワード再生成", Action::AccountRegenPassword, sel),
                ("VNCパスワード再生成", Action::AccountRegenVnc, sel),
                ("全アカウントリセット", Action::AskResetAccounts, true),
            ];
            let bw2 = (inner_w - 20) / 3;
            for (i, (label, action, enabled)) in buttons2.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw2 + 10), actions_y + 48, bw2, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    false,
                );
                ui.btn(br, action.clone(), *enabled);
            }
            c.text(
                x + pad,
                actions_y - 28,
                "リセットはロックアウト復旧用（PINログインに戻ります）。",
                MUTED,
                1,
            );
        }
        _ => {
            let settings = crate::settings::get();
            let backups = crate::backup::list_backups();
            c.text(
                x + pad,
                cy,
                &truncate_px(
                    &format!(
                        "合計 {}（{}件）/ データ空き {} / 保持: VMごと最新{}件 / 自動: {}",
                        crate::vm::fmt_bytes(crate::backup::backups_total_bytes()),
                        backups.len(),
                        crate::vm::fmt_bytes(snap.host.data_free_bytes),
                        settings.backup_keep,
                        if settings.backup_schedule.is_empty() {
                            "無効".to_string()
                        } else {
                            format!("毎日{} JST", settings.backup_schedule)
                        }
                    ),
                    inner_w,
                ),
                MUTED,
                1,
            );
            cy += 26;
            // Selected VM watchdog / WoL state.
            if let Some(s) = ui
                .selected
                .and_then(|id| snap.statuses.iter().find(|s| s.def.id == id))
            {
                let wd = crate::vm::watchdog_state(s.def.id);
                c.text(
                    x + pad,
                    cy,
                    &truncate_px(
                        &format!(
                            "VM {} {}: ウォッチドッグ{}（累計再起動{}回{}）/ WoL{} / CD1:{} CD2:{}",
                            s.def.id,
                            s.def.name,
                            if s.def.watchdog { "有効" } else { "無効" },
                            wd.total_restarts,
                            if wd.given_up {
                                "・諦め済み"
                            } else if wd.next_retry_unix > 0 {
                                "・再起動待ち"
                            } else {
                                ""
                            },
                            if s.def.wol { "有効" } else { "無効" },
                            crate::vm::cd_media(s.def.id)
                                .first()
                                .filter(|v| !v.is_empty())
                                .cloned()
                                .unwrap_or_else(|| "（空）".into()),
                            crate::vm::cd_media(s.def.id)
                                .get(1)
                                .filter(|v| !v.is_empty())
                                .cloned()
                                .unwrap_or_else(|| "（空）".into()),
                        ),
                        inner_w,
                    ),
                    TEXT,
                    1,
                );
            } else {
                c.text(
                    x + pad,
                    cy,
                    "VM未選択（VM一覧で選択すると対象になります）",
                    MUTED,
                    1,
                );
            }
            cy += 30;
            if backups.is_empty() {
                c.text(x + pad + 12, cy, "バックアップはありません。", TEXT, 1);
                cy += 30;
            }
            for b in backups.iter().take(10) {
                if cy > actions_y - 34 {
                    break;
                }
                let is_sel = ui.backup_selected.as_deref() == Some(b.name.as_str());
                if is_sel {
                    c.fill(x + pad, cy - 3, inner_w, 30, ACCENT);
                }
                let fg = if is_sel { WHITE } else { TEXT };
                c.text(
                    x + pad + 12,
                    cy,
                    &truncate_px(
                        &format!(
                            "{}  {}  {}  {}",
                            b.name,
                            if b.kind == "config" {
                                "設定のみ".to_string()
                            } else {
                                format!("VM {} {}", b.vm_id, b.vm_name)
                            },
                            crate::vm::fmt_bytes(b.bytes),
                            match b.consistency.as_str() {
                                "stopped" => "停止中（完全）",
                                "live-crash-consistent" => "稼働中（クラッシュ整合）",
                                _ => "-",
                            }
                        ),
                        inner_w - 24,
                    ),
                    fg,
                    1,
                );
                ui.btn(
                    (x + pad, cy - 3, inner_w, 30),
                    Action::SelectBackup(b.name.clone()),
                    true,
                );
                cy += 30;
            }
            let has_sel = ui.backup_selected.is_some();
            let has_vm = ui.selected.is_some();
            let row1: [(&str, Action, bool); 4] = [
                ("選択VMをバックアップ", Action::BackupSelectedVm, has_vm),
                ("全VM＋設定", Action::BackupAll, true),
                ("設定のみ", Action::BackupConfigOnly, true),
                ("virtioドライバ取得", Action::VirtioDownload, true),
            ];
            let row2: [(&str, Action, bool); 4] = [
                ("復元（上書き）", Action::AskRestoreBackup(false), has_sel),
                ("新IDへ復元", Action::AskRestoreBackup(true), has_sel),
                ("削除", Action::AskDeleteBackup, has_sel),
                ("ヘルス確認", Action::OpsTab(3), true),
            ];
            let bw = (inner_w - 30) / 4;
            for (i, (label, action, enabled)) in row1.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw + 10), actions_y, bw, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    i == 0,
                );
                ui.btn(br, action.clone(), *enabled);
            }
            for (i, (label, action, enabled)) in row2.iter().enumerate() {
                let br = (x + pad + i as i32 * (bw + 10), actions_y + 48, bw, 40);
                draw_button(
                    c,
                    br,
                    label,
                    seen && inside(mouse.0, mouse.1, br),
                    *enabled,
                    false,
                );
                ui.btn(br, action.clone(), *enabled);
            }
            // CD swap + disk grow for the selected VM (third row,
            // above the backup buttons when space allows).
            let row0_y = actions_y - 48;
            if row0_y > cy + 6 {
                let row0: [(&str, Action, bool); 3] = [
                    ("選択VM CD1を次へ交換", Action::CdCycle(0), has_vm),
                    ("選択VM CD2を次へ交換", Action::CdCycle(1), has_vm),
                    (
                        "選択VM ディスク1を+1GiB拡張",
                        Action::DiskGrowSelected,
                        has_vm,
                    ),
                ];
                let bw3 = (inner_w - 20) / 3;
                for (i, (label, action, enabled)) in row0.iter().enumerate() {
                    let br = (x + pad + i as i32 * (bw3 + 10), row0_y, bw3, 40);
                    draw_button(
                        c,
                        br,
                        label,
                        seen && inside(mouse.0, mouse.1, br),
                        *enabled,
                        false,
                    );
                    ui.btn(br, action.clone(), *enabled);
                }
            }
        }
    }
}

// ------------------------------------------- v0.12.0 operations tabs ----

fn ops2_buttons(
    c: &mut Canvas,
    ui: &mut Ui,
    x: i32,
    inner_w: i32,
    by: i32,
    mouse: (i32, i32),
    seen: bool,
    buttons: &[(&str, Action, bool)],
) {
    let n = buttons.len() as i32;
    let bw = (inner_w - (n - 1) * 10) / n;
    for (i, (label, action, enabled)) in buttons.iter().enumerate() {
        let br = (x + i as i32 * (bw + 10), by, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            *enabled,
            i == 0,
        );
        ui.btn(br, action.clone(), *enabled);
    }
}

fn ops2_result(c: &mut Canvas, ui: &Ui, x: i32, y: i32, w: i32, max_lines: usize) {
    if ui.ops2_busy {
        c.text(
            x,
            y,
            "処理中です…（完了するとここに結果が出ます）",
            ACCENT,
            1,
        );
        return;
    }
    if ui.ops2_result.is_empty() {
        return;
    }
    for (i, line) in wrap_px(&ui.ops2_result, w, max_lines).iter().enumerate() {
        c.text(x, y + i as i32 * 22, line, TEXT, 1);
    }
}

/// Setup progress + missing items, KVM guide, diagnostic bundle,
/// live-mode migration guidance (feature 1).
fn render_ops_setup(
    c: &mut Canvas,
    _snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    let buttons_y = y + h - 56;
    let limit = buttons_y - 50; // reserve result lines
    let Some(cache) = &ui.ops2_cache else {
        c.text(x + pad, y + 70, "読み込み中…", MUTED, 1);
        return;
    };
    let setup = cache.setup.clone();
    let live_mode = cache.live_mode;
    let guide = cache.kvm_guide.clone();
    let mut cy = y + 58;
    c.text_bold(
        x + pad,
        cy,
        &format!(
            "セットアップ進捗 {}%（必須 {}/{}）{}",
            setup.percent,
            setup.required_done,
            setup.required_total,
            if setup.complete {
                "・必須項目は完了"
            } else {
                ""
            }
        ),
        TEXT,
        1,
    );
    let bar_x = x + pad + (inner_w * 55 / 100).min(430);
    c.bar(
        bar_x,
        cy + 5,
        (x + pad + inner_w - bar_x).max(40),
        setup.percent as f32 / 100.0,
    );
    cy += 28;
    for step in &setup.steps {
        if cy > limit - 24 {
            break;
        }
        c.text(
            x + pad + 4,
            cy,
            if step.done { "○" } else { "X" },
            if step.done { GREEN } else { RED },
            1,
        );
        let label = format!(
            "{}（{}）",
            step.label,
            if step.required { "必須" } else { "任意" }
        );
        c.text(
            x + pad + 28,
            cy,
            &truncate_px(&label, 330),
            if step.done { MUTED } else { TEXT },
            1,
        );
        c.text(
            x + pad + 370,
            cy,
            &truncate_px(&step.detail, inner_w - 370),
            MUTED,
            1,
        );
        cy += 23;
    }
    // Missing required items: what to do next, in plain words.
    let missing: Vec<&crate::ops2::SetupStep> = setup
        .steps
        .iter()
        .filter(|s| s.required && !s.done)
        .collect();
    if !missing.is_empty() && cy < limit - 24 {
        cy += 4;
        c.text_bold(x + pad, cy, "不足項目の対処", TEXT, 1);
        cy += 24;
        for step in missing.iter().take(3) {
            if cy > limit - 24 {
                break;
            }
            c.text(
                x + pad + 12,
                cy,
                &truncate_px(&format!("{}: {}", step.label, step.hint), inner_w - 12),
                RED_LIGHT,
                1,
            );
            cy += 23;
        }
    }
    if cy < limit - 48 {
        cy += 4;
        c.text_bold(x + pad, cy, "KVMガイド", TEXT, 1);
        cy += 24;
        let mut shown = 0;
        for line in &guide {
            for wrapped in wrap_px(line, inner_w - 12, 2) {
                if cy > limit - 24 || shown >= 4 {
                    break;
                }
                c.text(x + pad + 12, cy, &wrapped, MUTED, 1);
                cy += 22;
                shown += 1;
            }
            if shown >= 4 {
                break;
            }
        }
    }
    if cy < limit - 24 {
        cy += 4;
        let migrate_text = if live_mode {
            "ライブ引っ越し: 現在ライブモード（RAMのみ・再起動で消えます）。インストーラーで「現在のデータを移行する」を有効にして内蔵ディスクへ入れると、設定・VM・証明書がそのまま引き継がれます。稼働中VMは先に停止してください。"
        } else {
            "ライブ引っ越し: 内蔵ディスクから起動中です。別のディスクへ移す場合は、バックアップを取得してからインストーラーで移行インストールしてください（対象ディスクは全消去されます）。"
        };
        for wrapped in wrap_px(migrate_text, inner_w, 2) {
            if cy > limit - 20 {
                break;
            }
            c.text(x + pad, cy, &wrapped, TEXT, 1);
            cy += 22;
        }
    }
    ops2_result(c, ui, x + pad, buttons_y - 46, inner_w, 2);
    let ack = crate::settings::get().setup_ack_kvm_tcg;
    ops2_buttons(
        c,
        ui,
        x + pad,
        inner_w,
        buttons_y,
        mouse,
        seen,
        &[
            ("診断バンドル保存", Action::DiagBundleSave, !ui.ops2_busy),
            (
                if ack {
                    "TCG運用確認を取り消す"
                } else {
                    "TCG運用を確認済みにする"
                },
                Action::SetupAckTcg,
                true,
            ),
            (
                "インストーラーへ（移行）",
                Action::OpenInstallerMigrate,
                true,
            ),
            ("再読み込み", Action::Ops2Refresh, true),
        ],
    );
}

/// External backup (candidate devices + run) and notification
/// test send (feature 2). Detailed config lives in the Web GUI
/// host settings; this tab shows it and runs it.
fn render_ops_ext_notify(
    c: &mut Canvas,
    _snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    let buttons_y = y + h - 56;
    let limit = buttons_y - 72;
    let settings = crate::settings::get();
    let mut cy = y + 58;
    section_title(c, x + pad, cy, inner_w, "通知（Webhook / メール）");
    cy += 38;
    c.text(
        x + pad + 12,
        cy,
        &truncate_px(&settings.notify.summary(), inner_w - 12),
        TEXT,
        1,
    );
    cy += 24;
    c.text(
        x + pad + 12,
        cy,
        if settings.notify.has_webhook() || settings.notify.has_smtp() {
            "テスト送信で届くか確認できます。宛先の変更はWeb GUIホスト設定から。"
        } else {
            "未設定です。Web GUIホスト設定でWebhook URLかSMTPを設定してください。"
        },
        MUTED,
        1,
    );
    cy += 32;
    section_title(
        c,
        x + pad,
        cy,
        inner_w,
        "外部バックアップ（USBディスク等へコピー）",
    );
    cy += 38;
    let ext = &settings.ext_backup;
    c.text(
        x + pad + 12,
        cy,
        &truncate_px(
            &format!(
                "設定: {} / 方式 {} / {} / フォルダ {} / 保持{}世代 / バックアップ後に自動{}",
                if ext.enabled { "有効" } else { "無効" },
                ext.mode,
                if ext.mode == "dir" {
                    if ext.dir.is_empty() {
                        "先未設定".to_string()
                    } else {
                        ext.dir.clone()
                    }
                } else if ext.device.is_empty() {
                    "デバイス未選択".to_string()
                } else {
                    format!("/dev/{}", ext.device)
                },
                ext.subdir,
                ext.keep,
                if ext.after_backup {
                    "コピー"
                } else {
                    "しない"
                }
            ),
            inner_w - 12,
        ),
        TEXT,
        1,
    );
    cy += 26;
    c.text_bold(x + pad, cy, "候補デバイス（クリックで選択）", TEXT, 1);
    cy += 26;
    let candidates = ui
        .ops2_cache
        .as_ref()
        .map(|cache| cache.ext_candidates.clone())
        .unwrap_or_default();
    if candidates.is_empty() {
        c.text(
            x + pad + 12,
            cy,
            "候補がありません。USBディスク（ext4/exFAT/NTFS/FAT32）を挿して再読み込みしてください。",
            MUTED,
            1,
        );
        cy += 26;
    }
    for cand in candidates.iter().take(6) {
        if cy > limit - 30 {
            break;
        }
        let is_sel = ui.ext_selected.as_deref() == Some(cand.device.as_str());
        if is_sel {
            c.fill(x + pad, cy - 3, inner_w, 30, ACCENT);
        }
        let fg = if is_sel { WHITE } else { TEXT };
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!(
                    "/dev/{}  {}  {}  {}{}{}{}",
                    cand.device,
                    if cand.label.is_empty() {
                        "（ラベルなし）"
                    } else {
                        &cand.label
                    },
                    cand.fstype,
                    crate::vm::fmt_bytes(cand.size_bytes),
                    if cand.usb { " USB" } else { "" },
                    if cand.removable {
                        " リムーバブル"
                    } else {
                        ""
                    },
                    if cand.mounted_at.is_empty() {
                        String::new()
                    } else {
                        format!(" マウント中:{}", cand.mounted_at)
                    }
                ),
                inner_w - 24,
            ),
            fg,
            1,
        );
        ui.btn(
            (x + pad, cy - 3, inner_w, 30),
            Action::ExtBackupSelect(cand.device.clone()),
            true,
        );
        cy += 30;
    }
    if cy < limit - 20 {
        c.text(
            x + pad,
            cy + 2,
            "コピー後にSHA-256で検証し、世代整理してからアンマウントします（FAT32は4GiB超不可）。",
            MUTED,
            1,
        );
    }
    ops2_result(c, ui, x + pad, buttons_y - 68, inner_w, 3);
    let can_test = settings.notify.has_webhook() || settings.notify.has_smtp();
    ops2_buttons(
        c,
        ui,
        x + pad,
        inner_w,
        buttons_y,
        mouse,
        seen,
        &[
            (
                "通知テスト送信",
                Action::NotifyTestSend,
                can_test && !ui.ops2_busy,
            ),
            (
                "選択デバイスへ実行",
                Action::ExtBackupRun,
                ui.ext_selected.is_some() && !ui.ops2_busy,
            ),
            (
                "設定済み先へ実行",
                Action::ExtBackupRunConfigured,
                settings.ext_backup.enabled && !ui.ops2_busy,
            ),
            ("再読み込み", Action::Ops2Refresh, true),
        ],
    );
}

/// History graphs: host CPU / RAM / data usage lines plus the
/// latest per-VM samples (feature 3).
fn render_ops_history(
    c: &mut Canvas,
    _snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    let buttons_y = y + h - 56;
    let settings = crate::settings::get();
    let history = ui
        .ops2_cache
        .as_ref()
        .map(|cache| cache.history.clone())
        .unwrap_or_default();
    let mut cy = y + 58;
    c.text(
        x + pad,
        cy,
        &truncate_px(
            &format!(
                "記録{} / {}秒間隔 / {}日保持 / サンプル{}件",
                if settings.history.enabled {
                    "有効"
                } else {
                    "無効（Web GUIホスト設定で有効化）"
                },
                settings.history.interval_secs,
                settings.history.keep_days,
                history.len()
            ),
            inner_w,
        ),
        MUTED,
        1,
    );
    cy += 28;
    let now = crate::state::unix_now();
    let span: i64 = match ui.hist_range {
        0 => 24 * 3600,
        1 => 7 * 24 * 3600,
        _ => i64::MAX / 2,
    };
    let samples: Vec<&crate::ops2::HistorySample> =
        history.iter().filter(|s| now - s.unix <= span).collect();
    // Legend + latest values.
    let latest = samples.last().copied();
    let legend: [(&str, u32, String); 3] = [
        (
            "CPU",
            ACCENT,
            latest
                .and_then(|s| s.cpu_pct)
                .map(|v| format!("{v:.0}%"))
                .unwrap_or_else(|| "-".into()),
        ),
        (
            "RAM",
            GREEN,
            latest
                .map(|s| format!("{:.0}%", s.mem_used_pct))
                .unwrap_or_else(|| "-".into()),
        ),
        (
            "データ",
            RED_LIGHT,
            latest
                .map(|s| format!("{:.0}%", s.data_used_pct))
                .unwrap_or_else(|| "-".into()),
        ),
    ];
    let mut lx = x + pad;
    for (label, color, value) in &legend {
        c.fill(lx, cy + 4, 18, 8, *color);
        let text = format!("{label} {value}");
        c.text(lx + 24, cy, &text, TEXT, 1);
        lx += 24 + text_width(&text, 1) + 28;
    }
    if let Some(s) = latest {
        c.text_right(
            x + pad + inner_w,
            cy,
            &format!(
                "負荷{:.2} 温度{} 稼働VM{}/{}",
                s.load1,
                s.temp_max_c
                    .map(|t| format!("{t:.0}℃"))
                    .unwrap_or_else(|| "-".into()),
                s.vms_running,
                s.vms_total
            ),
            MUTED,
            1,
        );
    }
    cy += 28;
    let graph_h = (buttons_y - 96 - cy).max(80);
    let (gx, gy, gw, gh) = (x + pad + 44, cy, inner_w - 44, graph_h);
    c.fill(gx, gy, gw, gh, FACE_LIGHT);
    c.border(gx, gy, gw, gh, PANEL_EDGE);
    for pct in [0, 25, 50, 75, 100] {
        let ly = gy + gh - 1 - (gh - 1) * pct / 100;
        if pct > 0 && pct < 100 {
            c.fill(gx + 1, ly, gw - 2, 1, HEADER);
        }
        c.text_right(gx - 6, ly - 9, &format!("{pct}%"), MUTED, 1);
    }
    if samples.len() < 2 {
        c.text(
            gx + 16,
            gy + gh / 2 - 10,
            "履歴がまだありません（記録がたまると折れ線が出ます）",
            MUTED,
            1,
        );
    } else {
        // Bucket-average to at most ~240 points so drawing stays
        // cheap regardless of retention.
        let buckets = 240usize.min(samples.len());
        let per = samples.len() as f64 / buckets as f64;
        let series: [fn(&crate::ops2::HistorySample) -> Option<f64>; 3] = [
            |s| s.cpu_pct,
            |s| Some(s.mem_used_pct),
            |s| Some(s.data_used_pct),
        ];
        let colors = [ACCENT, GREEN, RED_LIGHT];
        for (si, get) in series.iter().enumerate() {
            let mut prev: Option<(i32, i32)> = None;
            for b in 0..buckets {
                let start = (b as f64 * per) as usize;
                let end = (((b + 1) as f64 * per) as usize)
                    .max(start + 1)
                    .min(samples.len());
                let values: Vec<f64> = samples[start..end].iter().filter_map(|s| get(s)).collect();
                if values.is_empty() {
                    prev = None;
                    continue;
                }
                let avg = values.iter().sum::<f64>() / values.len() as f64;
                let px = gx + 2 + (gw - 4) * b as i32 / (buckets.max(2) - 1) as i32;
                let py = gy + gh - 2 - ((gh - 4) as f64 * (avg.clamp(0.0, 100.0) / 100.0)) as i32;
                if let Some((ox, oy)) = prev {
                    c.line(ox, oy, px, py, 2, colors[si]);
                }
                prev = Some((px, py));
            }
        }
        c.text(
            gx,
            gy + gh + 6,
            &fmt_unix_jst_gui(samples.first().unwrap().unix),
            MUTED,
            1,
        );
        c.text_right(
            gx + gw,
            gy + gh + 6,
            &fmt_unix_jst_gui(samples.last().unwrap().unix),
            MUTED,
            1,
        );
    }
    // Latest per-VM samples under the graph.
    let mut vy = gy + gh + 32;
    if let Some(s) = latest {
        if s.vms.is_empty() {
            if vy < buttons_y - 24 {
                c.text(x + pad, vy, "稼働中VMのサンプルはありません。", MUTED, 1);
            }
        } else {
            for (i, vm) in s.vms.iter().take(6).enumerate() {
                let vx = x + pad + (i as i32 % 2) * (inner_w / 2);
                let row_y = vy + (i as i32 / 2) * 23;
                if row_y > buttons_y - 24 {
                    break;
                }
                c.text(
                    vx,
                    row_y,
                    &truncate_px(
                        &format!(
                            "VM{} CPU {} RSS {} MiB",
                            vm.id,
                            vm.cpu_pct
                                .map(|v| format!("{v:.0}%"))
                                .unwrap_or_else(|| "-".into()),
                            vm.rss_mib
                        ),
                        inner_w / 2 - 12,
                    ),
                    TEXT,
                    1,
                );
            }
            vy += 23 * ((s.vms.len().min(6) as i32 + 1) / 2);
        }
    }
    let _ = vy;
    ops2_buttons(
        c,
        ui,
        x + pad,
        inner_w,
        buttons_y,
        mouse,
        seen,
        &[
            ("24時間", Action::HistoryRange(0), ui.hist_range != 0),
            ("7日", Action::HistoryRange(1), ui.hist_range != 1),
            ("全期間", Action::HistoryRange(2), ui.hist_range != 2),
            ("再読み込み", Action::Ops2Refresh, true),
        ],
    );
}

fn render_network(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    let shared = crate::state::shared();
    let iface = shared
        .iface
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    let mac = shared
        .mac
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| "-".into());
    let mut cy = y + 14;
    section_title(c, x + pad, cy, inner_w, "ホストネットワーク");
    cy += 40;
    for (label, value) in [
        ("ホスト名", crate::settings::get().hostname),
        ("インターフェース", iface),
        ("MACアドレス", mac),
        ("IPアドレス", snap.ip.clone()),
        (
            "Web GUI",
            format!("https://{}:{}/", snap.ip, crate::settings::get().https_port),
        ),
    ] {
        kv(c, x + pad, cy, label, &value, inner_w - 150);
        cy += 26;
    }
    {
        let gw = crate::sys::default_gateway()
            .map(|(g, d)| format!("{} ({d})", crate::sys::fmt_ip(g)))
            .unwrap_or_else(|| "なし".into());
        kv(c, x + pad, cy, "ゲートウェイ", &gw, inner_w - 150);
        cy += 26;
        let dns = crate::sys::dns_servers();
        kv(
            c,
            x + pad,
            cy,
            "DNS",
            &if dns.is_empty() {
                "なし".into()
            } else {
                dns.join(", ")
            },
            inner_w - 150,
        );
        cy += 26;
    }
    // list_ifaces walks sysfs; cache 2s instead of per frame
    // (dragging this window used to re-walk it at 30fps).
    if ui.ifaces_cache.1.elapsed() >= Duration::from_secs(2) {
        ui.ifaces_cache = (crate::hostdev::list_ifaces(), Instant::now());
    }
    let ifaces_now = ui.ifaces_cache.0.clone();
    let active_now = crate::hostdev::select_active_iface(&ifaces_now);
    let roles_now = crate::hostdev::effective_roles();
    for i in ifaces_now.iter().take(4) {
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!(
                    "{} {}{} {} リンク:{} {}{}",
                    i.name,
                    if i.is_bridge {
                        "ブリッジ"
                    } else if i.usb {
                        "USB NIC"
                    } else {
                        "NIC"
                    },
                    if i.driver.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", i.driver)
                    },
                    i.addr,
                    if i.carrier { "有" } else { "無" },
                    i.speed_label(),
                    format!(
                        "{}{}{}",
                        if i.master.is_empty() {
                            String::new()
                        } else {
                            format!(" →{}", i.master)
                        },
                        if active_now.as_deref() == Some(&i.name) {
                            " ←アクティブ"
                        } else {
                            ""
                        },
                        if !i.carrier && !i.addr.is_empty() && !i.is_bridge && i.master.is_empty() {
                            " ⚠古いIP"
                        } else {
                            ""
                        }
                    )
                ),
                inner_w - 230,
            ),
            TEXT,
            1,
        );
        if !i.is_bridge {
            let role = crate::hostdev::role_for_mac(&i.mac, &roles_now);
            let rb = (x + w - pad - 200, cy - 6, 200, 34);
            draw_button(
                c,
                rb,
                &format!("役割: {}", crate::settings::role_label(role)),
                seen && inside(mouse.0, mouse.1, rb),
                true,
                role == "mgmt",
            );
            ui.btn(rb, Action::NicRoleCycle(i.mac.clone()), true);
        }
        cy += 38;
    }
    for d in crate::hostdev::unsupported_nics().iter().take(3) {
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!(
                    "ドライバなし（未対応NIC）: {} {}:{}",
                    d.addr, d.vendor, d.device
                ),
                inner_w - 24,
            ),
            0xb0_2a_2a,
            1,
        );
        cy += 24;
    }
    let br = (x + pad, cy + 6, 260, 40);
    draw_button(
        c,
        br,
        "DHCP再取得",
        seen && inside(mouse.0, mouse.1, br),
        true,
        false,
    );
    ui.btn(br, Action::DhcpRenew, true);
    let bd2 = (x + pad + 272, cy + 6, 260, 40);
    draw_button(
        c,
        bd2,
        "ネットワーク診断",
        seen && inside(mouse.0, mouse.1, bd2),
        true,
        false,
    );
    ui.btn(bd2, Action::NetDiag, true);
    cy += 62;
    for line in ui.net_diag.iter().take(10) {
        c.text(x + pad + 12, cy, &truncate_px(line, inner_w - 24), TEXT, 1);
        cy += 22;
    }
    if !ui.net_diag.is_empty() {
        cy += 6;
    }
    section_title(c, x + pad, cy, inner_w, "ブリッジ（vmbr0方式）");
    cy += 36;
    if let Some((desc, remain)) = crate::hostdev::pending_description() {
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!("適用中: {desc}（あと{remain}秒で自動復旧）"),
                inner_w - 24,
            ),
            0xb0_2a_2a,
            1,
        );
        cy += 26;
        let b1 = (x + pad, cy, 220, 38);
        draw_button(
            c,
            b1,
            "確定する",
            seen && inside(mouse.0, mouse.1, b1),
            true,
            false,
        );
        ui.btn(b1, Action::BridgeConfirm, true);
        let b2 = (x + pad + 232, cy, 220, 38);
        draw_button(
            c,
            b2,
            "今すぐ戻す",
            seen && inside(mouse.0, mouse.1, b2),
            true,
            false,
        );
        ui.btn(b2, Action::BridgeRevert, true);
        cy += 52;
    }
    let bridges = crate::settings::get().bridges;
    if bridges.is_empty() {
        c.text(x + pad + 12, cy, "ブリッジはありません。", MUTED, 1);
        cy += 24;
    }
    for b in bridges.iter().take(4) {
        let leases = crate::hostdev::leases_for(&b.name)
            .iter()
            .map(|l| l.ip.clone())
            .collect::<Vec<_>>()
            .join(",");
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!(
                    "{} アップリンク:{} IP:{}{}",
                    b.name,
                    if b.uplink.is_empty() {
                        "なし"
                    } else {
                        &b.uplink
                    },
                    match b.ip_mode.as_str() {
                        "dhcp" => "DHCP".to_string(),
                        "static" => b.ip.clone(),
                        _ => "なし".into(),
                    },
                    format!(
                        " DHCP配布:{}{}",
                        if b.dhcp_server { "ON" } else { "OFF" },
                        if leases.is_empty() {
                            String::new()
                        } else {
                            format!(" リース:{leases}")
                        }
                    )
                ),
                inner_w - 180,
            ),
            TEXT,
            1,
        );
        let bd = (x + w - pad - 150, cy - 6, 150, 34);
        draw_button(
            c,
            bd,
            "削除",
            seen && inside(mouse.0, mouse.1, bd),
            true,
            false,
        );
        ui.btn(bd, Action::BridgeDelete(b.name.clone()), true);
        cy += 38;
    }
    let b1 = (x + pad, cy, 300, 40);
    draw_button(
        c,
        b1,
        "vmbr0を作成（NIC接続・DHCP）",
        seen && inside(mouse.0, mouse.1, b1),
        true,
        false,
    );
    ui.btn(b1, Action::BridgeCreateUplink, true);
    let b2 = (x + pad + 312, cy, 330, 40);
    draw_button(
        c,
        b2,
        "vmbr1を作成（内部・DHCP配布）",
        seen && inside(mouse.0, mouse.1, b2),
        true,
        false,
    );
    ui.btn(b2, Action::BridgeCreateInternal, true);
    cy += 58;
    c.text(
        x + pad + 12,
        cy,
        &truncate_px(
            &format!("PCI/IOMMU: {}", crate::hostdev::virt_info().summary()),
            inner_w - 24,
        ),
        TEXT,
        1,
    );
    cy += 30;
    section_title(c, x + pad, cy, inner_w, "VMネットワーク");
    cy += 36;
    if snap.statuses.is_empty() {
        c.text(x + pad + 12, cy, "VMがありません。", MUTED, 1);
        cy += 24;
    }
    for s in snap.statuses.iter().take(8) {
        if cy > y + h - 130 {
            break;
        }
        let nics = s
            .def
            .nics
            .iter()
            .enumerate()
            .map(|(i, n)| {
                let fwds = crate::vm::render_forwards(&n.forwards);
                format!(
                    "NIC{} {} {} {}{}",
                    i + 1,
                    n.model,
                    s.def.mac_for(i),
                    if n.mode == "bridge" {
                        format!("ブリッジ:{}", n.bridge)
                    } else {
                        "NAT".into()
                    },
                    if fwds.is_empty() {
                        String::new()
                    } else {
                        format!(" 転送:{fwds}")
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(" / ");
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!("VM {} {}: {}", s.def.id, s.def.name, nics),
                inner_w - 24,
            ),
            TEXT,
            1,
        );
        cy += 24;
    }
    cy += 8;
    section_title(c, x + pad, cy, inner_w, "ホストデバイス");
    cy += 36;
    let serial = if snap.host.serial_devices.is_empty() {
        "シリアル: なし".to_string()
    } else {
        format!(
            "シリアル: {}",
            snap.host
                .serial_devices
                .iter()
                .map(|d| format!("{}（{}）", d.path, d.label))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    c.text(
        x + pad + 12,
        cy,
        &truncate_px(&serial, inner_w - 24),
        TEXT,
        1,
    );
    cy += 24;
    for dev in snap.host.usb_devices.iter().take(6) {
        if cy > y + h - 40 {
            break;
        }
        c.text(
            x + pad + 12,
            cy,
            &truncate_px(
                &format!(
                    "USB {}:{} bus{} addr{} {}",
                    dev.vendor, dev.product, dev.bus, dev.addr, dev.label
                ),
                inner_w - 24,
            ),
            TEXT,
            1,
        );
        cy += 24;
    }
    if snap.host.usb_devices.is_empty() {
        c.text(x + pad + 12, cy, "USBデバイス: なし", TEXT, 1);
    }
}

fn render_log(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_w = w - pad * 2;
    c.fill(x + pad, y + 12, inner_w, h - 84, 0x1c_24_2e);
    c.border(x + pad, y + 12, inner_w, h - 84, PANEL_EDGE);
    let line_h = 22;
    let visible = ((h - 84 - 16) / line_h).max(1) as usize;
    let total = snap.log.len();
    let end = total.saturating_sub(ui.log_scroll.min(total));
    let start = end.saturating_sub(visible);
    for (i, line) in snap.log[start..end].iter().enumerate() {
        c.text(
            x + pad + 12,
            y + 20 + i as i32 * line_h,
            &truncate_px(line, inner_w - 24),
            0xd7_e0_e8,
            1,
        );
    }
    if total == 0 {
        c.text(x + pad + 12, y + 20, "ログはまだありません。", WHITE, 1);
    }
    let by = y + h - 56;
    let buttons: [(&str, Action); 3] = [
        ("上へ", Action::LogScroll(10)),
        ("下へ", Action::LogScroll(-10)),
        ("最新へ", Action::LogScroll(i32::MIN)),
    ];
    let bw = (w - pad * 2 - 20) / 3;
    for (i, (label, action)) in buttons.iter().enumerate() {
        let br = (x + pad + i as i32 * (bw + 10), by, bw, 40);
        draw_button(
            c,
            br,
            label,
            seen && inside(mouse.0, mouse.1, br),
            true,
            false,
        );
        ui.btn(br, action.clone(), true);
    }
}

fn render_about(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 20;
    let inner_w = w - pad * 2;
    app_icon(c, App::Host, x + pad, y + 18, 56, false);
    c.text_bold(
        x + pad + 72,
        y + 22,
        &format!("{}（{}）", crate::brand::NAME, crate::brand::NAME_JP),
        TEXT,
        2,
    );
    c.text(x + pad + 72, y + 66, crate::brand::TAGLINE, MUTED, 1);
    let mut cy = y + 104;
    for (label, value) in [
        ("バージョン", format!("v{}", crate::state::VERSION)),
        (
            "起動スロット",
            format!(
                "{}（A: {} / B: {}）",
                snap.slot.to_uppercase(),
                if snap.update.version_a.is_empty() {
                    "-".into()
                } else {
                    snap.update.version_a.clone()
                },
                if snap.update.version_b.is_empty() {
                    "-".into()
                } else {
                    snap.update.version_b.clone()
                }
            ),
        ),
        ("QEMU", snap.host.qemu_version.clone()),
        (
            "画面",
            format!(
                "{}x{}（UIスケール {:.0}%）",
                ui.fb_size.0,
                ui.fb_size.1,
                ui.ui_scale * 100.0
            ),
        ),
        ("仮想化", snap.host.accel.to_uppercase()),
        (
            "更新状態",
            if snap.update.last_result.is_empty() {
                "-".into()
            } else {
                snap.update.last_result.clone()
            },
        ),
    ] {
        kv(c, x + pad, cy, label, &value, inner_w - 150);
        cy += 28;
    }
    cy += 8;
    for line in [
        "OSはESPのA/Bスロットに丸ごと入り、更新は裏側スロットへ",
        "書いて再起動するだけ。失敗すれば自動で戻ります。",
        "VMディスク・設定・テンプレートは別データ領域にあり、",
        "更新が触れることはありません。",
        "",
        "本体GUIのコンソールはVNCです（フレームバッファ直描画で",
        "SPICEクライアント描画基盤がないため）。SPICEはWeb GUIと",
        "外部クライアント向けで、VM設定で有効化できます。",
        "ストレージプールは「ストレージ」→「プール」、ピア/移行/",
        "レプリケーションは「バックアップ/運用」→「ピア/移行」。",
        "",
        "GPS PPS（TokiOS）には、ttyのシリアル接続ではなく",
        "FTDIアダプタ自体のUSBパススルーを使ってください。",
        "シリアル接続はDCD/PPSのタイミングを保証しません。",
    ] {
        if cy > y + h - 70 {
            break;
        }
        c.text(x + pad, cy, line, TEXT, 1);
        cy += 24;
    }
    let by = y + h - 56;
    let can_rollback =
        !snap.update.previous_slot.is_empty() && snap.update.previous_slot != snap.slot;
    let br = (x + pad, by, 320, 40);
    draw_button(
        c,
        br,
        "前スロットへロールバック",
        seen && inside(mouse.0, mouse.1, br),
        can_rollback,
        false,
    );
    ui.btn(br, Action::AskRollbackOs, can_rollback);
    let br2 = (x + pad + 340, by, 240, 40);
    draw_button(
        c,
        br2,
        "ホスト概要",
        seen && inside(mouse.0, mouse.1, br2),
        true,
        false,
    );
    ui.btn(br2, Action::OpenApp(App::Host), true);
}

fn render_editor(c: &mut Canvas, snap: &Snap, ui: &mut Ui, r: Rect, mouse: (i32, i32), seen: bool) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_x = x + pad;
    let inner_w = w - pad * 2;
    let Some(def) = ui.edit_def.clone() else {
        c.text(inner_x, y + 20, "編集対象がありません。", TEXT, 1);
        c.text(
            inner_x,
            y + 48,
            "仮想マシンウィンドウでVMを選んで「設定」を押すか、新規作成してください。",
            MUTED,
            1,
        );
        let br = (inner_x, y + 88, 240, 40);
        draw_button(
            c,
            br,
            "新規作成 (C)",
            seen && inside(mouse.0, mouse.1, br),
            true,
            true,
        );
        ui.btn(br, Action::CreateVm, true);
        return;
    };
    let running = ui.editor_running(snap);
    let mut rows_top = y + 12;
    if running {
        c.fill(inner_x, rows_top, inner_w, 30, HEADER);
        c.border(inner_x, rows_top, inner_w, 30, RED);
        c.text(
            inner_x + 16,
            rows_top + 5,
            "稼働中のため変更できません（停止してから編集）",
            RED_LIGHT,
            1,
        );
        rows_top += 40;
    }
    let buttons_y = y + h - 56;
    let rows_bottom = buttons_y - 10;
    let row_h = 28;
    let mut visible = ((rows_bottom - rows_top) / row_h).max(1) as usize;
    // Wizard progress tabs for new VMs.
    if let Some(step) = ui.edit_step {
        let tab_w = inner_w / 7;
        for (i, label) in WIZARD_STEPS.iter().enumerate() {
            let tr = (inner_x + i as i32 * tab_w, rows_top, tab_w - 4, 36);
            let bg = if i == step {
                ACCENT
            } else if i < step {
                0xd9_e8_d0
            } else {
                PANEL
            };
            c.fill(tr.0, tr.1, tr.2, tr.3, bg);
            c.border(tr.0, tr.1, tr.2, tr.3, PANEL_EDGE);
            let fg = if i == step { WHITE } else { TEXT };
            let text = format!("{} {}", i + 1, label);
            let tw = text_width(&text, 1);
            c.text(
                tr.0 + (tr.2 - tw).max(0) / 2,
                tr.1 + 8,
                &truncate_px(&text, tr.2 - 8),
                fg,
                1,
            );
            ui.btn(tr, Action::WizardStep(i), true);
        }
        rows_top += 48;
        visible = ((rows_bottom - rows_top) / row_h).max(1) as usize;
    }
    let rows = current_rows(ui, &def);
    let fields = selectable_fields(&rows);
    if !fields.is_empty() {
        ui.edit_row = ui.edit_row.min(fields.len() - 1);
    }
    let mut sel_display = 0usize;
    {
        let mut sel = 0usize;
        for (i, row) in rows.iter().enumerate() {
            if row.field().is_some() {
                if sel == ui.edit_row {
                    sel_display = i;
                }
                sel += 1;
            }
        }
    }
    if sel_display < ui.edit_scroll {
        ui.edit_scroll = sel_display;
    }
    if sel_display >= ui.edit_scroll + visible {
        ui.edit_scroll = sel_display + 1 - visible;
    }
    let max_scroll = rows.len().saturating_sub(visible);
    ui.edit_scroll = ui.edit_scroll.min(max_scroll);

    let label_x = inner_x + 14;
    let label_w = (inner_w * 38 / 100).clamp(200, 320);
    let value_x = inner_x + label_w + 24;
    let controls_w = 92;
    let value_w = (inner_x + inner_w - controls_w - 22 - value_x).max(80);
    let mut sel = 0usize;
    for (i, row) in rows.iter().enumerate() {
        let my_sel = if row.field().is_some() {
            let s = sel;
            sel += 1;
            Some(s)
        } else {
            None
        };
        if i < ui.edit_scroll || i >= ui.edit_scroll + visible {
            continue;
        }
        let ry = rows_top + (i - ui.edit_scroll) as i32 * row_h;
        match row {
            Row::Section(name) => {
                c.fill(inner_x, ry, inner_w, row_h, HEADER);
                c.fill(inner_x, ry, 4, row_h, ACCENT);
                c.text_bold(label_x, ry + 4, name, TEXT, 1);
            }
            Row::Field {
                field,
                label,
                value,
                kind,
            } => {
                let my_sel = my_sel.unwrap_or(0);
                let selected = my_sel == ui.edit_row;
                if selected {
                    c.fill(inner_x, ry, inner_w, row_h, ACCENT);
                } else if i % 2 == 0 {
                    c.fill(inner_x, ry, inner_w, row_h, 0xdf_e6_ec);
                }
                c.fill(inner_x, ry + row_h - 1, inner_w, 1, PANEL_EDGE);
                let hover = seen && inside(mouse.0, mouse.1, (inner_x, ry, inner_w, row_h));
                if hover && !selected {
                    c.border(inner_x, ry, inner_w, row_h, ACCENT);
                }
                let fg = if selected { WHITE } else { TEXT };
                let value_fg = if running && !selected { MUTED } else { fg };
                c.text(label_x, ry + 4, &truncate_px(label, label_w), fg, 1);
                let editing = ui
                    .text_edit
                    .as_ref()
                    .map(|e| &e.field == field)
                    .unwrap_or(false);
                if editing {
                    let buffer = ui.text_edit.as_ref().unwrap().buffer.clone();
                    c.border(
                        value_x - 6,
                        ry + 2,
                        value_w + 12,
                        row_h - 4,
                        if selected { WHITE } else { ACCENT },
                    );
                    if buffer.is_empty() {
                        let placeholder = match field {
                            FieldId::NicMac(_) => "（空欄 = 自動生成）",
                            _ => "（空欄）",
                        };
                        c.text(
                            value_x,
                            ry + 4,
                            placeholder,
                            if selected { WHITE } else { MUTED },
                            1,
                        );
                        c.fill(value_x, ry + 22, 10, 3, fg);
                    } else {
                        let shown = truncate_tail_px(&buffer, value_w - 14);
                        let tw = c.text(value_x, ry + 4, &shown, fg, 1);
                        c.fill(value_x + tw + 2, ry + 22, 10, 3, fg);
                    }
                } else {
                    c.text(value_x, ry + 4, &truncate_px(value, value_w), value_fg, 1);
                }
                let row_action = if *kind == RowKind::Action {
                    Action::EditRow(my_sel, 2)
                } else {
                    Action::EditRow(my_sel, 0)
                };
                ui.btn((inner_x, ry, inner_w, row_h), row_action, true);
                match kind {
                    RowKind::Stepper | RowKind::Cycle => {
                        let (minus, plus) = if *kind == RowKind::Stepper {
                            ("[-]", "[+]")
                        } else {
                            ("[<]", "[>]")
                        };
                        for (j, (glyph, delta)) in [(minus, -1), (plus, 1)].into_iter().enumerate()
                        {
                            let zr = (
                                inner_x + inner_w - 10 - controls_w + j as i32 * 46,
                                ry + 3,
                                42,
                                row_h - 6,
                            );
                            let zone_hover = seen && inside(mouse.0, mouse.1, zr);
                            if zone_hover && !selected {
                                c.border(zr.0, zr.1, zr.2, zr.3, ACCENT);
                            }
                            let gw = text_width(glyph, 1);
                            c.text(
                                zr.0 + (zr.2 - gw) / 2,
                                ry + 4,
                                glyph,
                                if zone_hover && !selected { ACCENT } else { fg },
                                1,
                            );
                            ui.btn(zr, Action::EditRow(my_sel, delta), true);
                        }
                        if *kind == RowKind::Cycle {
                            ui.btn(
                                (value_x, ry, value_w, row_h),
                                Action::EditRow(my_sel, 2),
                                true,
                            );
                        }
                    }
                    RowKind::Toggle | RowKind::Text => {
                        ui.btn(
                            (value_x, ry, value_w + controls_w, row_h),
                            Action::EditRow(my_sel, 2),
                            true,
                        );
                    }
                    RowKind::Action => {}
                }
            }
        }
    }
    if rows.len() > visible {
        let track_x = inner_x + inner_w - 5;
        let track_h = visible as i32 * row_h;
        c.fill(track_x, rows_top, 4, track_h, HEADER);
        let thumb_h = (track_h * visible as i32 / rows.len() as i32).max(16);
        let thumb_y =
            rows_top + (track_h - thumb_h) * ui.edit_scroll as i32 / max_scroll.max(1) as i32;
        c.fill(track_x, thumb_y, 4, thumb_h, MUTED);
    }
    if !ui.edit_error.is_empty() {
        c.text(
            inner_x,
            buttons_y + 10,
            &truncate_px(&ui.edit_error, inner_w - 400),
            RED_LIGHT,
            1,
        );
    } else if ui.text_edit.is_some() {
        c.text(
            inner_x,
            buttons_y + 10,
            "入力中: Enter=確定 / Esc=取消（英数字・記号のみ）",
            MUTED,
            1,
        );
    } else {
        c.text(
            inner_x,
            buttons_y + 10,
            if ui.edit_step.is_some() {
                "Tab:次へ Shift+Tab:戻る F9:作成"
            } else {
                "上下:選択 左右:変更 Enter:編集 Tab:セクション F9:保存 Esc:閉じる"
            },
            MUTED,
            1,
        );
    }
    if let Some(step) = ui.edit_step {
        let bw = ((inner_w - 40) / 3).clamp(90, 180);
        let back_r = (inner_x + inner_w - bw * 3 - 20, buttons_y, bw, 40);
        let cancel_r = (inner_x + inner_w - bw * 2 - 10, buttons_y, bw, 40);
        let next_r = (inner_x + inner_w - bw, buttons_y, bw, 40);
        draw_button(
            c,
            back_r,
            "戻る",
            seen && inside(mouse.0, mouse.1, back_r),
            step > 0,
            false,
        );
        ui.btn(back_r, Action::WizardBack, step > 0);
        draw_button(
            c,
            cancel_r,
            "キャンセル (Esc)",
            seen && inside(mouse.0, mouse.1, cancel_r),
            true,
            false,
        );
        ui.btn(cancel_r, Action::CancelEdit, true);
        if step >= 6 {
            draw_button(
                c,
                next_r,
                "完了（作成）",
                seen && inside(mouse.0, mouse.1, next_r),
                true,
                true,
            );
            ui.btn(next_r, Action::SaveEdit, true);
        } else {
            draw_button(
                c,
                next_r,
                "次へ (Tab)",
                seen && inside(mouse.0, mouse.1, next_r),
                true,
                true,
            );
            ui.btn(next_r, Action::WizardNext, true);
        }
        return;
    }
    let cancel_r = (inner_x + inner_w - 380, buttons_y, 180, 40);
    let save_r = (inner_x + inner_w - 180, buttons_y, 180, 40);
    draw_button(
        c,
        cancel_r,
        "キャンセル (Esc)",
        seen && inside(mouse.0, mouse.1, cancel_r),
        true,
        false,
    );
    ui.btn(cancel_r, Action::CancelEdit, true);
    draw_button(
        c,
        save_r,
        if ui.edit_is_new {
            "作成 (F9)"
        } else {
            "保存 (F9)"
        },
        seen && inside(mouse.0, mouse.1, save_r),
        !running,
        true,
    );
    ui.btn(save_r, Action::SaveEdit, !running);
}

fn render_installer(
    c: &mut Canvas,
    snap: &Snap,
    ui: &mut Ui,
    r: Rect,
    mouse: (i32, i32),
    seen: bool,
) {
    let (x, y, w, h) = r;
    let pad = 16;
    let inner_x = x + pad;
    let inner_w = w - pad * 2;
    let mut cy = y + 14;
    c.text(
        inner_x,
        cy,
        "内蔵ディスクへインストールします（ESP 1GiB A/B + 残り全部がデータ領域）。",
        TEXT,
        1,
    );
    cy += 24;
    c.text(inner_x, cy, "起動ディスクは除外されます。", MUTED, 1);
    cy += 36;
    for disk in &snap.disks {
        let dr = (inner_x, cy, inner_w, 52);
        let selected = ui.install_disk.as_deref() == Some(disk.name.as_str());
        if selected {
            c.fill(dr.0, dr.1, dr.2, dr.3, ACCENT);
        } else {
            c.fill(dr.0, dr.1, dr.2, dr.3, 0xdf_e6_ec);
            c.border(dr.0, dr.1, dr.2, dr.3, PANEL_EDGE);
        }
        let fg = if selected {
            WHITE
        } else if disk.eligible() {
            TEXT
        } else {
            MUTED
        };
        c.text_bold(
            inner_x + 16,
            cy + 4,
            &truncate_px(
                &format!(
                    "/dev/{}  {}  {}  S/N {}  {}",
                    disk.name,
                    disk.model,
                    disk.size_label(),
                    if disk.serial.is_empty() {
                        "不明"
                    } else {
                        &disk.serial
                    },
                    if disk.removable {
                        "リムーバブル"
                    } else {
                        "内蔵"
                    }
                ),
                inner_w - 32,
            ),
            fg,
            1,
        );
        c.text(
            inner_x + 16,
            cy + 26,
            &truncate_px(
                &match &disk.blocked {
                    Some(reason) => reason.clone(),
                    None => crate::installer::layout_summary(disk.size_bytes),
                },
                inner_w - 32,
            ),
            if selected { WHITE } else { MUTED },
            1,
        );
        if disk.eligible() {
            ui.btn(dr, Action::SelectDisk(disk.name.clone()), true);
        }
        cy += 62;
        if cy > y + h - 300 {
            break;
        }
    }
    cy += 8;
    let toggle =
        |c: &mut Canvas, ui: &mut Ui, cy: &mut i32, label: &str, on: bool, action: Action| {
            c.text_bold(
                inner_x,
                *cy,
                if on { "[x]" } else { "[ ]" },
                if on { ACCENT } else { MUTED },
                1,
            );
            c.text(inner_x + 44, *cy, label, TEXT, 1);
            ui.btn((inner_x, *cy, inner_w.min(820), 26), action, true);
            *cy += 36;
        };
    toggle(
        c,
        ui,
        &mut cy,
        "現在のデータ（設定・VM・証明書）を移行する",
        ui.migrate,
        Action::ToggleMigrate,
    );
    toggle(
        c,
        ui,
        &mut cy,
        "対象ディスクが全消去されることを理解しました",
        ui.ack,
        Action::ToggleAck,
    );
    cy += 8;
    let can_install = ui.install_disk.is_some()
        && ui.ack
        && snap.install.phase != "running"
        && !snap.statuses.iter().any(|s| s.running);
    let br = (inner_x, cy, 320, 44);
    draw_button(
        c,
        br,
        "インストール開始",
        seen && inside(mouse.0, mouse.1, br),
        can_install,
        true,
    );
    ui.btn(br, Action::AskInstall, can_install);
    cy += 64;
    if snap.install.phase != "idle" && cy < y + h - 60 {
        c.text(
            inner_x,
            cy,
            &format!(
                "進行状況: {} {}（{}%）",
                snap.install.phase, snap.install.stage, snap.install.percent
            ),
            TEXT,
            1,
        );
        cy += 28;
        c.bar(
            inner_x,
            cy,
            inner_w.min(820),
            snap.install.percent as f32 / 100.0,
        );
        cy += 26;
        if !snap.install.message.is_empty() {
            for line in snap.install.message.lines().take(3) {
                if cy > y + h - 30 {
                    break;
                }
                c.text(inner_x, cy, &truncate_px(line, inner_w), ACCENT, 1);
                cy += 24;
            }
        }
    }
}

fn render_confirm(c: &mut Canvas, confirm: &Confirm, ui: &mut Ui, mouse: (i32, i32), seen: bool) {
    let (sw, sh) = (c.w as i32, c.h as i32);
    ui.current_owner = Owner::Modal;
    c.dither(0x1c_24_2e);
    let w = 600.min(sw - 80);
    let h = 230;
    let x = (sw - w) / 2;
    let y = (sh - h) / 2;
    c.fill(x + 6, y + 6, w, h, 0x16_1e_26);
    c.fill(x, y, w, h, PANEL);
    c.border(x, y, w, h, ACCENT);
    c.fill(x + 1, y + 1, w - 2, TITLE_H, TITLE_BG);
    c.text_bold(x + 16, y + 7, "確認", WHITE, 1);
    let (title, body) = match confirm {
        Confirm::Reboot => (
            "再起動しますか？",
            "VMを全て停止（ACPI、最大20秒待機）してから再起動します。",
        ),
        Confirm::Shutdown => (
            "シャットダウンしますか？",
            "VMを全て停止（ACPI、最大20秒待機）してから電源を切ります。",
        ),
        Confirm::Install => (
            "インストールしますか？",
            "対象ディスクは全消去されます。この操作は取り消せません。",
        ),
        Confirm::DeleteVm(id) => (
            "VMを削除しますか？",
            "VMのディスクと設定が削除されます。この操作は取り消せません。",
        ),
        Confirm::SnapshotRollback(_, name) => (
            "スナップショットに戻しますか？",
            "現在のディスク状態は失われ、VMは停止状態になります。",
        ),
        Confirm::SnapshotDelete(_, name) => (
            "スナップショットを削除しますか？",
            "この操作は取り消せません。",
        ),
        Confirm::RollbackOs => (
            "前スロットへ戻しますか？",
            "次回起動から前スロットのOSが起動します。VMデータは無傷です。",
        ),
        Confirm::RestoreBackup(_, clone) => (
            "バックアップから復元しますか？",
            if *clone {
                "新しいVM IDでクローンとして復元します（MAC再生成）。"
            } else {
                "対象VMの定義とディスクを上書きします（対象VMは停止中のみ）。"
            },
        ),
        Confirm::DeleteBackup(_) => ("バックアップを削除しますか？", "この操作は取り消せません。"),
        Confirm::RestoreHistory(_) => (
            "設定をこの時点へ戻しますか？",
            "稼働中VMの定義が変わる場合は拒否します。復元自体も履歴に残ります。",
        ),
        Confirm::RevokeToken(_) => (
            "APIトークンを失効しますか？",
            "このトークンを使うスクリプトは即座に使えなくなります。",
        ),
        Confirm::DeleteAccount(_) => (
            "アカウントを削除しますか？",
            "このアカウントではログインできなくなります。",
        ),
        Confirm::ResetAccounts => (
            "全アカウントをリセットしますか？",
            "PINログインに戻ります。ロックアウト復旧用です。",
        ),
        Confirm::PoolCreate => (
            "プールを作成しますか？",
            "選択ディスクは全消去され、btrfsプールとして初期化されます。この操作は取り消せません。",
        ),
        Confirm::PoolAdd => (
            "ディスクを追加しますか？",
            "追加ディスクは全消去され、プールへ組み込まれます。この操作は取り消せません。",
        ),
        Confirm::DeletePeer(_) => (
            "ピアを削除しますか？",
            "登録・定期複製・証明書ピンが削除されます。相手ホストのVMには影響しません。",
        ),
        Confirm::StartMigration(_, _) => (
            "ライブマイグレーションを開始しますか？",
            "稼働中VMをディスク込みで相手へ移します。成功するとこのホストのVMは移行済みになり起動できません。",
        ),
        Confirm::ClearMigrated(_) => (
            "移行済みマークを解除しますか？",
            "二重起動防止が外れます。移行先でVMが停止していることを確認済みの場合のみ解除してください。",
        ),
    };
    let title = match confirm {
        Confirm::DeleteVm(id) => format!("VM {id} を削除しますか？"),
        Confirm::SnapshotRollback(id, name) => {
            format!("VM {id} を「{name}」に戻しますか？")
        }
        Confirm::SnapshotDelete(id, name) => format!("VM {id} の「{name}」を削除しますか？"),
        Confirm::RestoreBackup(name, _) => format!("「{name}」から復元しますか？"),
        Confirm::DeleteBackup(name) => format!("「{name}」を削除しますか？"),
        Confirm::DeletePeer(id) => format!("ピア {id} を削除しますか？"),
        Confirm::StartMigration(id, peer) => {
            format!("VM {id} をピア {peer} へ移行しますか？")
        }
        Confirm::ClearMigrated(id) => format!("VM {id} の移行済みマークを解除しますか？"),
        _ => title.to_string(),
    };
    c.text_bold(x + 24, y + 54, &truncate_px(&title, w - 48), TEXT, 1);
    for (i, line) in wrap_px(body, w - 48, 2).iter().enumerate() {
        c.text(x + 24, y + 88 + i as i32 * 22, line, MUTED, 1);
    }
    // Destructive-target detail line (second confirmation must
    // name exactly what will be erased / moved).
    let detail = match confirm {
        Confirm::Install => ui
            .install_disk
            .as_ref()
            .map(|disk| format!("対象: /dev/{disk}")),
        Confirm::PoolCreate => Some(format!(
            "プール {}（{}）対象: {}",
            ui.pool_form_id.trim(),
            pool_kind_label(&ui.pool_form_kind),
            ui.pool_form_members
                .iter()
                .map(|m| format!("/dev/{m}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        Confirm::PoolAdd => Some(format!(
            "プール {} へ追加: {}",
            ui.pool_selected.as_deref().unwrap_or("-"),
            ui.pool_form_members
                .iter()
                .map(|m| format!("/dev/{m}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => None,
    };
    if let Some(detail) = detail {
        c.text(x + 24, y + 134, &truncate_px(&detail, w - 48), RED_LIGHT, 1);
    }
    let bw = (w - 72) / 2;
    let yes = (x + 24, y + h - 68, bw, 44);
    let no = (x + 48 + bw, y + h - 68, bw, 44);
    draw_button(
        c,
        yes,
        "はい (Y)",
        seen && inside(mouse.0, mouse.1, yes),
        true,
        true,
    );
    draw_button(
        c,
        no,
        "いいえ (N)",
        seen && inside(mouse.0, mouse.1, no),
        true,
        false,
    );
    ui.buttons.clear();
    ui.btn(yes, Action::ConfirmYes, true);
    ui.btn(no, Action::ConfirmNo, true);
}

fn spawn_vm_op(ui: &mut Ui, id: u32, op: VmOp, snap: &Snap) {
    let running = snap.is_running(id);
    let (label, f): (&str, fn(u32) -> Result<String, String>) = match op {
        VmOp::Toggle => {
            if running {
                ("ACPIシャットダウン", crate::vm::shutdown_vm)
            } else {
                ("起動", crate::vm::start_vm)
            }
        }
        VmOp::Reset => ("リセット", crate::vm::reboot_vm),
        VmOp::ForceStop => ("強制停止", crate::vm::force_stop_vm),
        VmOp::PauseResume => {
            // Pause if running normally, resume if paused: ask QMP.
            let paused = crate::vm::vm_qmp_status(id)
                .map(|s| s.contains("paused"))
                .unwrap_or(false);
            if paused {
                ("再開", crate::vm::resume_vm)
            } else {
                ("一時停止", crate::vm::pause_vm)
            }
        }
    };
    ui.set_message(format!("VM {id} {label}…"));
    std::thread::spawn(move || match f(id) {
        Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
        Err(e) => crate::state::log_line(format!("[gui] VM {id}: {e}")),
    });
}

fn refresh_snapshots(ui: &mut Ui) {
    if let Some(id) = ui.selected {
        let (list, err) = match crate::vm::list_snapshots(id) {
            Ok(list) => (list, String::new()),
            Err(e) => (Vec::new(), e),
        };
        if let Some(sel) = &ui.snap_selected {
            if !list.iter().any(|s| &s.name == sel) {
                ui.snap_selected = None;
            }
        }
        ui.snap_cache = Some((id, list, err, Instant::now()));
    }
}

// ------------------------------------------------- live RFB console ----
//
// Embedded VNC client for the console window: a worker thread
// owns the RFB connection (reader thread decodes frames, this
// thread forwards input commands), the GUI thread keeps its own
// framebuffer copy and blits dirty rectangles. Clicking the guest
// screen grabs keyboard/mouse; Ctrl+Alt releases.

enum LiveCmd {
    Key(bool, u32),
    Pointer(u8, u16, u16),
    Stop,
}

enum LiveMsg {
    Frame {
        w: usize,
        h: usize,
        dirty: (usize, usize, usize, usize),
        px: Vec<u32>, // cropped to dirty rect
        frames: u64,
        /// Reader-side decode+transfer time for this frame.
        decode_ms: f32,
    },
    Status(String),
}

struct LiveConsole {
    vm: u32,
    tx: Sender<LiveCmd>,
    rx: std::sync::mpsc::Receiver<LiveMsg>,
    w: usize,
    h: usize,
    px: Vec<u32>,
    status: String,
    frames: u64,
    fps: u32,
    fps_count: u32,
    fps_since: Instant,
    dead: bool,
    retry_at: Instant,
}

impl LiveConsole {
    fn send(&self, cmd: LiveCmd) {
        let _ = self.tx.send(cmd);
    }
}

/// Block until `fd` is readable (or error). Used to time RFB
/// decode separately from guest idle time.
fn wait_readable(fd: c_int) {
    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }
    extern "C" {
        fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    }
    let mut pfd = PollFd { fd, events: 0x1, revents: 0 };
    unsafe { poll(&mut pfd, 1, -1) };
}

fn spawn_live_console(vm: u32, addr: String, port: u16, password: String) -> LiveConsole {
    let (cmd_tx, cmd_rx) = channel::<LiveCmd>();
    let (msg_tx, msg_rx) = channel::<LiveMsg>();
    std::thread::spawn(move || {
        // Interactive thread: nice 10 starved input/present on a
        // 2-core host with a guest running; 5 still yields to guests.
        crate::sys::set_thread_nice(5);
        // The guest VNC server may lag VM start by a moment.
        let mut conn = None;
        for _ in 0..30 {
            match crate::rfb::connect_guest_addr(&addr, port, &password) {
                Ok(c) => {
                    conn = Some(c);
                    break;
                }
                Err(e) => {
                    let _ = msg_tx.send(LiveMsg::Status(format!("接続中… ({e})")));
                    // Stop early if the GUI went away / switched VM.
                    match cmd_rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(LiveCmd::Stop) => return,
                        Ok(_) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                        Err(_) => {}
                    }
                }
            }
        }
        let Some((mut stream, init)) = conn else {
            let _ = msg_tx.send(LiveMsg::Status(
                "VNCへ接続できませんでした（再接続ボタンで再試行）".into(),
            ));
            return;
        };
        let _ = msg_tx.send(LiveMsg::Status(format!(
            "接続中 {}x{}（画面クリックで操作開始、Ctrl+Altで解除）",
            init.width, init.height
        )));
        if crate::rfb::send_update_request(&mut stream, false, init.width, init.height).is_err() {
            return;
        }
        // Reader thread: blocking decode loop.
        let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        {
            let alive = alive.clone();
            let msg_tx = msg_tx.clone();
            let reader_stream = match stream.try_clone() {
                Ok(r) => r,
                Err(_) => return,
            };
            let _ = reader_stream.set_read_timeout(None);
            let reader_fd = reader_stream.as_raw_fd();
            // Large buffered reader (v0.13.1): hextile tiles no
            // longer cost a syscall each. Update requests go
            // through a separate writer clone of the socket.
            let mut reader = std::io::BufReader::with_capacity(256 * 1024, reader_stream);
            let mut writer = match stream.try_clone() {
                Ok(w) => w,
                Err(_) => return,
            };
            std::thread::spawn(move || {
                // Interactive thread: nice 10 starved input/present on a
                // 2-core host with a guest running; 5 still yields to guests.
                crate::sys::set_thread_nice(5);
                let mut fb =
                    crate::rfb::Framebuffer::new(init.width as usize, init.height as usize);
                // Any panic in decode/crop must mark the console
                // dead so auto-reconnect fires, not freeze it
                // with alive=true forever (audit C-M7).
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    loop {
                        // Wait for data first so decode_ms measures
                        // decode, not idle waiting for the guest.
                        wait_readable(reader_fd);
                        let decode_t0 = Instant::now();
                        match crate::rfb::read_server_message(&mut reader, &mut fb) {
                            Ok(Some(dirty)) => {
                                // Clamp dirty to the framebuffer.
                                let (dx, dy, dw, dh) = (
                                    dirty.0.min(fb.w),
                                    dirty.1.min(fb.h),
                                    dirty.2.min(fb.w.saturating_sub(dirty.0.min(fb.w))),
                                    dirty.3.min(fb.h.saturating_sub(dirty.1.min(fb.h))),
                                );
                                let dirty = (dx, dy, dw, dh);
                                let mut px = Vec::with_capacity(dw * dh);
                                for yy in dy..(dy + dh).min(fb.h) {
                                    let row = yy * fb.w;
                                    px.extend_from_slice(
                                        &fb.px[row + dx..row + (dx + dw).min(fb.w)],
                                    );
                                }
                                // Pad rows if the dirty rect ran past the edge.
                                while px.len() < dw * dh {
                                    px.push(0);
                                }
                                let msg = LiveMsg::Frame {
                                    w: fb.w,
                                    h: fb.h,
                                    dirty,
                                    px,
                                    frames: fb.frames,
                                    decode_ms: decode_t0.elapsed().as_secs_f32() * 1000.0,
                                };
                                if msg_tx.send(msg).is_err() {
                                    break;
                                }
                                if crate::rfb::send_update_request(
                                    &mut writer,
                                    true,
                                    fb.w as u16,
                                    fb.h as u16,
                                )
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                let _ =
                                    msg_tx.send(LiveMsg::Status(format!("切断されました: {e}")));
                                break;
                            }
                        }
                    }
                }));
                if result.is_err() {
                    let _ = msg_tx.send(LiveMsg::Status(
                        "切断されました（内部エラー。再接続します）".into(),
                    ));
                }
                alive.store(false, std::sync::atomic::Ordering::Relaxed);
            });
        }
        // Input pump.
        loop {
            match cmd_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(LiveCmd::Key(down, keysym)) => {
                    if crate::rfb::send_key(&mut stream, down, keysym).is_err() {
                        break;
                    }
                }
                Ok(LiveCmd::Pointer(mask, x, y)) => {
                    if crate::rfb::send_pointer(&mut stream, mask, x, y).is_err() {
                        break;
                    }
                }
                Ok(LiveCmd::Stop) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(_) => {
                    if !alive.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                }
            }
        }
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });
    LiveConsole {
        vm,
        tx: cmd_tx,
        rx: msg_rx,
        w: 0,
        h: 0,
        px: Vec::new(),
        status: "接続しています…".into(),
        frames: 0,
        fps: 0,
        fps_count: 0,
        fps_since: Instant::now(),
        dead: false,
        retry_at: Instant::now(),
    }
}

/// Keep the live console attached to the selected running VM
/// (one active console; switching VM reconnects).
fn ensure_live_console(ui: &mut Ui, snap: &Snap) {
    let want =
        if ui.is_open(App::Console) && !ui.win(App::Console).map(|w| w.minimized).unwrap_or(true) {
            ui.selected.and_then(|id| {
                snap.status_of(id)
                    .filter(|s| s.running && s.def.vnc_enabled)
                    .map(|s| {
                        (
                            id,
                            "127.0.0.1".to_string(),
                            s.def.vnc_internal_port(),
                            s.def.vnc_effective_password(&crate::web::pin()),
                        )
                    })
            })
        } else {
            None
        };
    match want {
        Some((id, addr, port, password)) => {
            let stale = ui
                .live
                .as_ref()
                .map(|l| l.vm != id || (l.dead && Instant::now() >= l.retry_at))
                .unwrap_or(true);
            if stale {
                if let Some(old) = ui.live.take() {
                    old.send(LiveCmd::Stop);
                }
                ui.console_grabbed = false;
                ui.live = Some(spawn_live_console(id, addr, port, password));
            }
        }
        None => {
            if let Some(old) = ui.live.take() {
                old.send(LiveCmd::Stop);
            }
            ui.console_grabbed = false;
        }
    }
}

/// Map a host mouse position to guest coordinates using the
/// displayed guest image rect from the last render.
fn guest_coords(ui: &Ui, mouse: (i32, i32)) -> Option<(u16, u16)> {
    let (dx, dy, dw, dh) = ui.console_guest_rect?;
    let live = ui.live.as_ref()?;
    if live.w == 0 || dw <= 0 || dh <= 0 {
        return None;
    }
    let gx = ((mouse.0 - dx) as i64 * live.w as i64 / dw as i64).clamp(0, live.w as i64 - 1);
    let gy = ((mouse.1 - dy) as i64 * live.h as i64 / dh as i64).clamp(0, live.h as i64 - 1);
    Some((gx as u16, gy as u16))
}

fn request_console_shot(ui: &mut Ui) {
    if ui.console_pending {
        return;
    }
    let Some(id) = ui.selected else { return };
    if !crate::vm::is_running(id) {
        return;
    }
    ui.console_pending = true;
    let tx = ui.console_tx.clone();
    std::thread::spawn(move || {
        let shot = match crate::vm::screenshot_bmp(id) {
            Ok(bmp) => match decode_bmp(&bmp) {
                Some((w, h, px)) => ConsoleShot {
                    vm: id,
                    w,
                    h,
                    px,
                    err: String::new(),
                    at: Instant::now(),
                },
                None => ConsoleShot {
                    vm: id,
                    w: 0,
                    h: 0,
                    px: Vec::new(),
                    err: "画面データの解析に失敗しました".into(),
                    at: Instant::now(),
                },
            },
            Err(e) => ConsoleShot {
                vm: id,
                w: 0,
                h: 0,
                px: Vec::new(),
                err: e,
                at: Instant::now(),
            },
        };
        let _ = tx.send(shot);
    });
}

/// Decode the 24bpp bottom-up BMP that vm::screenshot_bmp produces.
fn decode_bmp(bmp: &[u8]) -> Option<(usize, usize, Vec<u32>)> {
    if bmp.len() < 54 || &bmp[0..2] != b"BM" {
        return None;
    }
    let data_off = u32::from_le_bytes(bmp[10..14].try_into().ok()?) as usize;
    let w = i32::from_le_bytes(bmp[18..22].try_into().ok()?);
    let h = i32::from_le_bytes(bmp[22..26].try_into().ok()?);
    let bpp = u16::from_le_bytes(bmp[28..30].try_into().ok()?);
    if w <= 0 || h == 0 || bpp != 24 {
        return None;
    }
    let top_down = h < 0;
    let (w, h) = (w as usize, h.unsigned_abs() as usize);
    if !crate::rfb::valid_dimensions(w, h) {
        return None;
    }
    let row_bytes = (w * 3 + 3) & !3;
    if bmp.len() < data_off + row_bytes * h {
        return None;
    }
    let mut px = vec![0u32; w * h];
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let row = data_off + src_y * row_bytes;
        for x in 0..w {
            let i = row + x * 3;
            px[y * w + x] =
                ((bmp[i + 2] as u32) << 16) | ((bmp[i + 1] as u32) << 8) | bmp[i] as u32;
        }
    }
    Some((w, h, px))
}

/// Release console grab: every held key and mouse button is
/// released in the guest (Pointer(0)) so nothing sticks.
fn release_grab(ui: &mut Ui) {
    if let Some(live) = &ui.live {
        for (_, ks) in ui.console_keys.drain(..) {
            live.send(LiveCmd::Key(false, ks));
        }
        for ks in [0xffe3u32, 0xffe4, 0xffe9, 0xffea, 0xffe1, 0xffe2] {
            live.send(LiveCmd::Key(false, ks));
        }
        if let Some((gx, gy)) = guest_coords(ui, (0, 0)) {
            live.send(LiveCmd::Pointer(0, gx, gy));
        }
    } else {
        ui.console_keys.clear();
    }
    ui.console_grabbed = false;
    ui.console_buttons = 0;
}

// ------------------------------------------- v0.13.0 actions ----

fn pool_members_eligible(ui: &Ui) -> Result<(), String> {
    if let Some(cache) = &ui.pool_cache {
        for member in &ui.pool_form_members {
            match cache.candidates.iter().find(|d| &d.name == member) {
                Some(disk) if disk.eligible() => {}
                Some(disk) => {
                    return Err(format!(
                        "ディスク {member} は使用できません: {}",
                        disk.blocked.as_deref().unwrap_or("使用不可")
                    ));
                }
                None => {
                    return Err(format!(
                        "ディスク {member} が候補一覧にありません（「状態を更新」で再取得）"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn pool_create_def(ui: &Ui) -> Result<crate::pool::PoolDef, String> {
    let id = ui.pool_form_id.trim().to_string();
    if !crate::pool::valid_pool_id(&id) {
        return Err("プールIDが不正です（小文字英数と-、1〜24文字、default不可）".into());
    }
    let mut name = ui.pool_form_name.trim().to_string();
    if name.is_empty() {
        name = id.clone();
    }
    if name.chars().count() > 48 || name.chars().any(|c| c.is_control()) {
        return Err("プール名は48文字以内の1行にしてください".into());
    }
    if !crate::pool::valid_pool_kind(&ui.pool_form_kind) {
        return Err("プール種別は single/mirror のみです".into());
    }
    if ui.pool_form_members.is_empty() {
        return Err("初期化する候補ディスクを選択してください".into());
    }
    if ui.pool_form_kind == "mirror" && ui.pool_form_members.len() < 2 {
        return Err("mirrorプールには2台以上のディスクが必要です".into());
    }
    pool_members_eligible(ui)?;
    if crate::settings::get().pools.iter().any(|p| p.id == id) {
        return Err(format!(
            "プール {id} は既に登録されています（未マウントなら一覧で選んで「再マウント」）"
        ));
    }
    let expected = format!("FORMAT {id}");
    if ui.pool_form_confirm.trim() != expected {
        return Err(format!(
            "確認文字列が一致しません。対象ディスクの全データが消去されます。実行するには「{expected}」と正確に入力してください"
        ));
    }
    Ok(crate::pool::PoolDef {
        id,
        name,
        kind: ui.pool_form_kind.clone(),
        members: ui.pool_form_members.clone(),
        created: crate::state::unix_now(),
    })
}

fn pool_add_target(ui: &Ui) -> Result<(crate::pool::PoolDef, String), String> {
    let Some(pool_id) = ui.pool_selected.clone() else {
        return Err("追加先プールを一覧で選択してください".into());
    };
    if pool_id == crate::pool::DEFAULT_POOL_ID {
        return Err("既定プールにはディスクを追加できません（追加プールを選択）".into());
    }
    let def = crate::settings::get()
        .pools
        .into_iter()
        .find(|p| p.id == pool_id)
        .ok_or_else(|| format!("プール {pool_id} が登録されていません"))?;
    if ui.pool_form_members.len() != 1 {
        return Err("追加する候補ディスクを1台選択してください".into());
    }
    pool_members_eligible(ui)?;
    let expected = format!("FORMAT {}", def.id);
    if ui.pool_form_confirm.trim() != expected {
        return Err(format!(
            "確認文字列が一致しません。追加ディスクの全データが消去されます。実行するには「{expected}」と正確に入力してください"
        ));
    }
    Ok((def, ui.pool_form_members[0].clone()))
}

fn persist_pool_def(def: &crate::pool::PoolDef, replace: bool) -> Result<(), String> {
    let def = def.clone();
    update_host_gui(|host| {
        if let Some(slot) = host.pools.iter_mut().find(|p| p.id == def.id) {
            if replace {
                *slot = def;
                return Ok(());
            }
            return Err(format!("プール {} は既に登録されています", def.id));
        }
        host.pools.push(def);
        Ok(())
    })
}

fn start_pool_create(ui: &mut Ui) {
    let def = match pool_create_def(ui) {
        Ok(def) => def,
        Err(e) => {
            ui.v013_result = e.clone();
            ui.set_message(e);
            return;
        }
    };
    let confirm = ui.pool_form_confirm.trim().to_string();
    ui.pool_form_confirm.clear();
    ui.form_edit = None;
    ui.pool_selected = Some(def.id.clone());
    let label = format!("プール {} の作成", def.id);
    spawn_v013(ui, &label, move || {
        match crate::pool::create_pool(&crate::vm::data_dir(), &def, &confirm) {
            Ok(msg) => match persist_pool_def(&def, false) {
                Ok(()) => format!("プール「{}」を作成しました。{msg}", def.name),
                Err(e) => format!(
                    "プール {} は作成・マウント済みですが定義保存に失敗しました: {e}（再起動前に設定を確認してください）",
                    def.id
                ),
            },
            Err(e)
                if e.contains("フォーマット済み")
                    && e.contains("マウントできませんでした") =>
            {
                // Formatted but not mounted: keep the definition
                // so the operator can fix the cause and retry
                // with 再マウント instead of reformatting.
                match persist_pool_def(&def, true) {
                    Ok(()) => format!(
                        "{e} 定義を保存しました。原因を直して一覧の「再マウント」で再試行してください。"
                    ),
                    Err(pe) => format!("{e} 定義保存にも失敗しました: {pe}"),
                }
            }
            Err(e) => format!("プール作成に失敗しました（定義は保存していません）: {e}"),
        }
    });
}

fn start_pool_add(ui: &mut Ui) {
    let (mut def, disk) = match pool_add_target(ui) {
        Ok(pair) => pair,
        Err(e) => {
            ui.v013_result = e.clone();
            ui.set_message(e);
            return;
        }
    };
    let confirm = ui.pool_form_confirm.trim().to_string();
    ui.pool_form_confirm.clear();
    ui.form_edit = None;
    let label = format!("プール {} へのディスク追加", def.id);
    spawn_v013(ui, &label, move || {
        match crate::pool::add_device(&crate::vm::data_dir(), &mut def, &disk, &confirm) {
            // Ok includes the balance-start-failure warning:
            // the member list is already updated on disk, so
            // persist it either way.
            Ok(msg) => match persist_pool_def(&def, true) {
                Ok(()) => msg,
                Err(e) => format!(
                    "{msg} ただしメンバー定義の保存に失敗しました: {e}（ディスクは追加済みです。設定を確認してください）"
                ),
            },
            Err(e) => format!("ディスク追加に失敗しました（定義は変更していません）: {e}"),
        }
    });
}

fn register_peer(ui: &mut Ui) {
    let peer = crate::migrate::PeerDef {
        id: ui.peer_form_id.trim().to_string(),
        name: ui.peer_form_name.trim().to_string(),
        address: ui.peer_form_address.trim().to_string(),
        token: ui.peer_form_token.trim().to_string(),
        created: crate::state::unix_now(),
    };
    let result = (|| -> Result<String, String> {
        crate::migrate::validate_peer(&peer)?;
        // Same token shape migrate requires at use time; the
        // token itself is never echoed or logged.
        let secret = peer.token.strip_prefix("yado_").unwrap_or("");
        if secret.len() != 64 || !secret.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "APIトークンが不正です（相手ホストで発行した読み書きトークン yado_… を入力）"
                    .into(),
            );
        }
        let existed = crate::settings::get().peers.iter().any(|p| p.id == peer.id);
        let name = peer.name.clone();
        let id = peer.id.clone();
        update_host_gui(|host| {
            if let Some(slot) = host.peers.iter_mut().find(|p| p.id == peer.id) {
                let created = slot.created;
                *slot = peer;
                slot.created = created;
            } else {
                if host.peers.len() >= 16 {
                    return Err("ピアは16台までです".into());
                }
                host.peers.push(peer);
            }
            Ok(())
        })?;
        Ok(format!(
            "ピア「{name}」（{id}）を{}しました",
            if existed { "更新" } else { "登録" }
        ))
    })();
    match result {
        Ok(msg) => {
            ui.peer_selected = Some(ui.peer_form_id.trim().to_string());
            ui.peer_form_token.clear();
            ui.form_edit = None;
            ui.v013_result = msg.clone();
            ui.set_message(msg);
        }
        Err(e) => {
            ui.v013_result = e.clone();
            ui.set_message(e);
        }
    }
}

fn run_action(ui: &mut Ui, action: Action, snap: &Snap) {
    if !matches!(action, Action::FormFocus(_)) {
        ui.form_edit = None;
    }
    match action {
        Action::SelectVm(id) => {
            ui.selected = Some(id);
            ui.snap_selected = None;
            ui.snap_cache = None;
        }
        Action::VmOp(op) => {
            if let Some(id) = ui.selected {
                spawn_vm_op(ui, id, op, snap);
            }
        }
        Action::OpenSettings => open_editor(ui, snap, false),
        Action::CreateVm => open_editor(ui, snap, true),
        Action::RegenPin => {
            let p = crate::web::regenerate_pin();
            ui.set_message(format!("PINを再生成しました: {p}"));
        }
        Action::RamAck => {
            crate::vm::acknowledge_ram_fallback();
            ui.set_message("RAMのみ動作を確認しました（再起動で消えます）");
        }
        Action::ToggleMeters => {
            ui.meters_on = !ui.meters_on;
            save_windows(&ui.windows, ui.meters_on);
            ui.set_message(if ui.meters_on {
                "デスクトップメーターを表示します"
            } else {
                "デスクトップメーターを非表示にしました"
            });
        }
        Action::AskReboot => {
            ui.start_open = false;
            ui.confirm = Some(Confirm::Reboot);
        }
        Action::AskShutdown => {
            ui.start_open = false;
            ui.confirm = Some(Confirm::Shutdown);
        }
        Action::AskDeleteVm => {
            if let Some(id) = ui.selected {
                ui.confirm = Some(Confirm::DeleteVm(id));
            }
        }
        Action::AskInstall => ui.confirm = Some(Confirm::Install),
        Action::AskSnapshotRollback => {
            if let (Some(id), Some(name)) = (ui.selected, ui.snap_selected.clone()) {
                ui.confirm = Some(Confirm::SnapshotRollback(id, name));
            }
        }
        Action::AskSnapshotDelete => {
            if let (Some(id), Some(name)) = (ui.selected, ui.snap_selected.clone()) {
                ui.confirm = Some(Confirm::SnapshotDelete(id, name));
            }
        }
        Action::AskRollbackOs => ui.confirm = Some(Confirm::RollbackOs),
        Action::ConfirmNo => ui.confirm = None,
        Action::ConfirmYes => {
            let confirm = ui.confirm.take();
            match confirm {
                Some(Confirm::Reboot) => {
                    save_windows(&ui.windows, ui.meters_on);
                    // Abort if maintenance is busy (e.g. backup
                    // running): never power off under it (A-H1).
                    match crate::vm::claim_maintenance("power") {
                        Ok(guard) => {
                            ui.set_message("VMを停止して再起動します…");
                            std::thread::spawn(move || {
                                let _g = guard;
                                crate::vm::stop_all(20);
                                crate::sys::sync_disks();
                                std::thread::sleep(Duration::from_millis(300));
                                let _ = crate::sys::reboot();
                            });
                        }
                        Err(e) => ui.set_message(format!("再起動を中止しました: {e}")),
                    }
                }
                Some(Confirm::Shutdown) => {
                    save_windows(&ui.windows, ui.meters_on);
                    match crate::vm::claim_maintenance("power") {
                        Ok(guard) => {
                            ui.set_message("VMを停止してシャットダウンします…");
                            std::thread::spawn(move || {
                                let _g = guard;
                                crate::vm::stop_all(20);
                                crate::sys::sync_disks();
                                std::thread::sleep(Duration::from_millis(300));
                                let _ = crate::sys::poweroff();
                            });
                        }
                        Err(e) => ui.set_message(format!("シャットダウンを中止しました: {e}")),
                    }
                }
                Some(Confirm::Install) => {
                    save_windows(&ui.windows, ui.meters_on);
                    if let Some(disk) = ui.install_disk.clone() {
                        match crate::installer::start(&disk, ui.migrate) {
                            Ok(()) => ui
                                .set_message(format!("/dev/{disk} へのインストールを開始しました")),
                            Err(e) => ui.set_message(e),
                        }
                    }
                }
                Some(Confirm::DeleteVm(id)) => {
                    std::thread::spawn(move || match crate::vm::delete_vm(id) {
                        Ok(()) => crate::state::log_line(format!("[gui] VM {id} を削除しました")),
                        Err(e) => crate::state::log_line(format!("[gui] VM {id} 削除失敗: {e}")),
                    });
                    ui.set_message(format!("VM {id} を削除しています…"));
                }
                Some(Confirm::SnapshotRollback(id, name)) => {
                    std::thread::spawn(move || match crate::vm::rollback_snapshot(id, &name) {
                        Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                        Err(e) => crate::state::log_line(format!("[gui] ロールバック失敗: {e}")),
                    });
                    ui.snap_cache = None;
                    ui.set_message("スナップショットに戻しています…");
                }
                Some(Confirm::SnapshotDelete(id, name)) => {
                    std::thread::spawn(move || match crate::vm::delete_snapshot(id, &name) {
                        Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                        Err(e) => {
                            crate::state::log_line(format!("[gui] スナップショット削除失敗: {e}"))
                        }
                    });
                    ui.snap_cache = None;
                    ui.snap_selected = None;
                    ui.set_message("スナップショットを削除しています…");
                }
                Some(Confirm::RestoreBackup(name, clone)) => {
                    let target = if clone {
                        let used: Vec<u32> =
                            crate::vm::statuses().iter().map(|s| s.def.id).collect();
                        let mut next = 100u32;
                        while used.contains(&next) {
                            next += 1;
                        }
                        Some(next)
                    } else {
                        None
                    };
                    std::thread::spawn(move || {
                        crate::vm::set_config_source("gui");
                        match crate::backup::restore_backup(&name, target) {
                            Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                            Err(e) => crate::state::log_line(format!("[gui] 復元失敗: {e}")),
                        }
                    });
                    ui.set_message("バックアップから復元しています…（結果はログ）");
                }
                Some(Confirm::DeleteBackup(name)) => {
                    match crate::backup::delete_backup(&name) {
                        Ok(msg) => ui.set_message(msg),
                        Err(e) => ui.set_message(e),
                    }
                    ui.backup_selected = None;
                }
                Some(Confirm::RestoreHistory(name)) => {
                    crate::vm::set_config_source("gui");
                    match crate::ops::restore_history(&name) {
                        Ok(msg) => ui.set_message(msg),
                        Err(e) => ui.set_message(e),
                    }
                }
                Some(Confirm::RevokeToken(tid)) => {
                    match crate::ops::revoke_token(&tid) {
                        Ok(msg) => ui.set_message(msg),
                        Err(e) => ui.set_message(e),
                    }
                    ui.token_selected = None;
                }
                Some(Confirm::DeleteAccount(name)) => {
                    match crate::accounts::delete(&name) {
                        Ok(()) => ui.set_message(format!("アカウント {name} を削除しました")),
                        Err(e) => ui.set_message(e),
                    }
                    ui.account_selected = None;
                }
                Some(Confirm::ResetAccounts) => {
                    match crate::accounts::reset_all() {
                        Ok(()) => ui
                            .set_message("全アカウントをリセットしました（PINログインに戻ります）"),
                        Err(e) => ui.set_message(e),
                    }
                    ui.account_selected = None;
                }
                Some(Confirm::RollbackOs) => match crate::vm::claim_maintenance("update-rollback")
                    .and_then(|_g| crate::update::rollback())
                {
                    Ok(msg) => ui.set_message(msg),
                    Err(e) => ui.set_message(e),
                },
                Some(Confirm::PoolCreate) => start_pool_create(ui),
                Some(Confirm::PoolAdd) => start_pool_add(ui),
                Some(Confirm::DeletePeer(peer_id)) => {
                    let job_active = crate::migrate::job_status()
                        .map(|j| j.is_active() && j.peer_id == peer_id)
                        .unwrap_or(false);
                    if job_active {
                        ui.set_message("このピアへの移行が実行中のため削除できません");
                    } else if crate::migrate::replica_running() {
                        ui.set_message("レプリケーション実行中のため削除できません");
                    } else {
                        let result = update_host_gui(|host| {
                            host.peers.retain(|p| p.id != peer_id);
                            host.replicas.retain(|r| r.peer_id != peer_id);
                            Ok(())
                        });
                        match result {
                            Ok(()) => {
                                let _ = crate::migrate::forget_peer_pin(&peer_id);
                                if ui.peer_selected.as_deref() == Some(peer_id.as_str()) {
                                    ui.peer_selected = None;
                                }
                                ui.replica_selected = None;
                                let msg = format!(
                                    "ピア {peer_id} を削除しました（定期複製・証明書ピンも削除）"
                                );
                                ui.v013_result = msg.clone();
                                ui.set_message(msg);
                            }
                            Err(e) => ui.set_message(e),
                        }
                    }
                }
                Some(Confirm::StartMigration(vm_id, peer_id)) => {
                    match crate::migrate::start_migration(vm_id, &peer_id) {
                        Ok(msg) => {
                            ui.v013_result = msg.clone();
                            ui.set_message(msg);
                        }
                        Err(e) => {
                            ui.v013_result = e.clone();
                            ui.set_message(e);
                        }
                    }
                }
                Some(Confirm::ClearMigrated(vm_id)) => {
                    if crate::vm::is_running(vm_id) {
                        ui.set_message("稼働中のVMの移行済みマークは解除できません");
                    } else {
                        crate::vm::set_config_source("gui");
                        let result = crate::vm::save_config_mutated(|cfg| {
                            match cfg.vms.iter_mut().find(|v| v.id == vm_id) {
                                Some(vm) => {
                                    vm.migrated_to.clear();
                                    Ok(())
                                }
                                None => Err(format!("VM {vm_id} がありません")),
                            }
                        });
                        match result {
                            Ok(cfg) => {
                                crate::settings::adopt(cfg.host.clone());
                                let msg = format!(
                                    "VM {vm_id} の移行済みマークを解除しました（このホストで起動できます）"
                                );
                                ui.v013_result = msg.clone();
                                ui.set_message(msg);
                            }
                            Err(e) => ui.set_message(e),
                        }
                    }
                }
                None => {}
            }
        }
        Action::SelectDisk(name) => ui.install_disk = Some(name),
        Action::ToggleMigrate => ui.migrate = !ui.migrate,
        Action::ToggleAck => ui.ack = !ui.ack,
        Action::EditRow(row, delta) => {
            if ui.text_edit.is_some() && !commit_text_edit(ui) {
                return;
            }
            ui.edit_row = row;
            if delta != 0 {
                if let Some(def) = &ui.edit_def {
                    let fields = selectable_fields(&current_rows(ui, def));
                    if let Some(field) = fields.get(row).cloned() {
                        if delta == 2 {
                            adjust_field(ui, snap, &field, 0, true);
                        } else {
                            adjust_field(ui, snap, &field, delta, false);
                        }
                    }
                }
            }
        }
        Action::WizardStep(step) => {
            // Forward jumps validate each skipped step.
            if let Some(current) = ui.edit_step {
                if step > current {
                    for _ in current..step {
                        let before = ui.edit_step;
                        wizard_next(ui);
                        if ui.edit_step == before {
                            break;
                        }
                    }
                } else {
                    wizard_goto(ui, step);
                }
            }
        }
        Action::WizardBack => wizard_back(ui),
        Action::WizardNext => wizard_next(ui),
        Action::SaveEdit => {
            if ui.text_edit.is_none() || commit_text_edit(ui) {
                save_editor(ui, snap);
            }
        }
        Action::CancelEdit => cancel_editor(ui),
        Action::OpenApp(app) => {
            ui.open_app(app);
            if app == App::Snapshots {
                refresh_snapshots(ui);
            }
            if app == App::Storage && ui.storage_tab == 1 {
                refresh_pool_cache(ui, false);
            }
            if app == App::Console {
                request_console_shot(ui);
            }
        }
        Action::DesktopIcon(app) => {
            let now = Instant::now();
            let double = ui
                .last_icon_click
                .map(|(a, t)| a == app && now.duration_since(t) < Duration::from_millis(500))
                .unwrap_or(false);
            ui.icon_selected = Some(app);
            ui.last_icon_click = Some((app, now));
            if double {
                ui.open_app(app);
                if app == App::Snapshots {
                    refresh_snapshots(ui);
                }
            }
        }
        Action::CloseWindow(app) => ui.close_app(app),
        Action::MinimizeWindow(app) => ui.minimize_app(app),
        Action::MaximizeWindow(app) => ui.toggle_maximize(app),
        Action::TaskbarApp(app) => {
            if ui.focused() == Some(app) {
                ui.minimize_app(app);
            } else {
                ui.open_app(app);
            }
        }
        Action::ToggleStart => ui.start_open = !ui.start_open,
        Action::ConsoleKey(key) => {
            if let Some(id) = ui.selected {
                std::thread::spawn(move || {
                    if let Err(e) = crate::vm::send_key(id, key) {
                        crate::state::log_line(format!("[gui] キー送信失敗: {e}"));
                    }
                });
            }
        }
        Action::ConsoleTextFocus => {
            if ui.console_typing {
                // Second click / send button: send the text.
                if let Some(id) = ui.selected {
                    let text = std::mem::take(&mut ui.console_text);
                    if !text.is_empty() {
                        std::thread::spawn(move || {
                            if let Err(e) = crate::vm::send_text(id, &text) {
                                crate::state::log_line(format!("[gui] テキスト送信失敗: {e}"));
                            }
                        });
                    }
                }
                ui.console_typing = false;
            } else {
                ui.console_typing = true;
            }
        }
        Action::ConsoleRefresh => request_console_shot(ui),
        Action::ConsoleGrab => {
            if ui.console_grabbed {
                release_grab(ui);
            } else if ui.live.as_ref().map(|l| l.w > 0).unwrap_or(false) {
                ui.console_grabbed = true;
                ui.console_typing = false;
            }
        }
        Action::ConsoleFullscreen => {
            ui.console_fullscreen = !ui.console_fullscreen;
            if ui.console_fullscreen {
                ui.open_app(App::Console);
                ui.console_fs_hint_until = Instant::now() + Duration::from_secs(4);
            }
            ui.console_dirty = None;
        }
        Action::ConsoleReconnect => {
            release_grab(ui);
            if let Some(old) = ui.live.take() {
                old.send(LiveCmd::Stop);
            }
            // ensure_live_console respawns on the next tick.
        }
        Action::SelectSnapshot(name) => ui.snap_selected = Some(name),
        Action::CreateSnapshot => {
            if let Some(id) = ui.selected {
                let stamp =
                    crate::state::fmt_jst(crate::state::unix_now()).replace(['-', ' ', ':'], "");
                let name = format!("snap-{stamp}");
                std::thread::spawn(move || match crate::vm::create_snapshot(id, &name) {
                    Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                    Err(e) => {
                        crate::state::log_line(format!("[gui] スナップショット作成失敗: {e}"))
                    }
                });
                ui.snap_cache = None;
                ui.set_message("スナップショットを作成しています…");
            }
        }
        Action::RefreshSnapshots => refresh_snapshots(ui),
        Action::LogScroll(delta) => {
            if delta == i32::MIN {
                ui.log_scroll = 0;
            } else if delta > 0 {
                ui.log_scroll = ui.log_scroll.saturating_add(delta as usize);
            } else {
                ui.log_scroll = ui.log_scroll.saturating_sub((-delta) as usize);
            }
        }
        Action::CreateFloppy(size_kib) => {
            let stamp =
                crate::state::fmt_jst(crate::state::unix_now()).replace(['-', ' ', ':'], "");
            let name = format!("floppy-{stamp}.img");
            match crate::vm::create_blank_floppy(&name, size_kib) {
                Ok(msg) => ui.set_message(msg),
                Err(e) => ui.set_message(e),
            }
        }
        Action::AttachLatestFloppy => {
            if let Some(id) = ui.selected {
                if let Some(latest) = crate::vm::list_floppy().last() {
                    let image = latest.name.clone();
                    match crate::vm::change_floppy(id, 0, &image) {
                        Ok(msg) => ui.set_message(msg),
                        Err(e) => ui.set_message(e),
                    }
                }
            }
        }
        Action::DhcpRenew => {
            ui.set_message("DHCPを再取得しています…");
            std::thread::spawn(|| {
                // Reacquire on the link-up interface only, clearing
                // stale addresses elsewhere (v0.5.3 single-active).
                let ifaces = crate::hostdev::list_ifaces();
                if let Some(iface) = crate::hostdev::select_active_iface(&ifaces) {
                    match crate::sys::dhcp_acquire(&iface, Duration::from_secs(5)) {
                        Ok(lease) => {
                            for other in ifaces.iter().filter(|i| {
                                i.name != iface
                                    && !i.is_bridge
                                    && i.master.is_empty()
                                    && !i.addr.is_empty()
                            }) {
                                crate::sys::clear_iface_config(&other.name);
                            }
                            let ip = crate::sys::fmt_ip(lease.addr);
                            if crate::sys::apply_lease(&iface, &lease).is_ok() {
                                crate::hostdev::register_lease(&iface, &lease);
                            }
                            let shared = crate::state::shared();
                            *shared.iface.lock().unwrap() = Some(iface.clone());
                            *shared.ip.lock().unwrap() = Some(ip.clone());
                            crate::state::log_line(format!("[gui] DHCP再取得 {iface}: {ip}"));
                        }
                        Err(e) => crate::state::log_line(format!("[gui] DHCP再取得失敗: {e}")),
                    }
                } else {
                    crate::state::log_line(
                        "[gui] DHCP再取得: リンクのあるインターフェースがありません".to_string(),
                    );
                }
                crate::hostdev::reconcile_network(false);
            });
        }
        Action::NetDiag => {
            ui.net_diag = vec!["診断中…（ゲートウェイping含む）".into()];
            // Run inline: bounded by 2s ping timeout, user-initiated.
            ui.net_diag = crate::hostdev::network_diagnosis();
            for line in &ui.net_diag {
                crate::state::log_line(format!("[netdiag] {line}"));
            }
        }
        Action::NicRoleCycle(mac) => {
            let roles = crate::hostdev::effective_roles();
            let cur = crate::hostdev::role_for_mac(&mac, &roles).to_string();
            let next = match cur.as_str() {
                "both" => "mgmt",
                "mgmt" => "vm",
                "vm" => "unused",
                _ => "both",
            };
            let mut new_roles: Vec<crate::settings::NicRoleDef> = roles
                .into_iter()
                .filter(|r| !r.mac.eq_ignore_ascii_case(&mac))
                .collect();
            if next != "both" {
                new_roles.push(crate::settings::NicRoleDef {
                    mac: mac.clone(),
                    role: next.into(),
                });
            }
            ui.ifaces_cache.1 = Instant::now() - Duration::from_secs(10);
            std::thread::spawn(
                move || match crate::hostdev::apply_roles_change(new_roles) {
                    Ok(msg) => crate::state::log_line(format!("[net] {msg}")),
                    Err(e) => crate::state::log_line(format!("[net] NIC役割変更失敗: {e}")),
                },
            );
            ui.set_message(format!(
                "NIC役割を{}へ変更しています（60秒以内に確定）",
                crate::settings::role_label(next)
            ));
        }
        Action::BridgeCreateUplink => {
            let uplink = crate::hostdev::list_ifaces()
                .into_iter()
                .find(|i| !i.is_bridge)
                .map(|i| i.name)
                .unwrap_or_default();
            let def = crate::settings::BridgeDef {
                name: "vmbr0".into(),
                uplink,
                ip_mode: "dhcp".into(),
                ip: String::new(),
                mask: "255.255.255.0".into(),
                gateway: String::new(),
                dns: String::new(),
                dhcp_server: false,
            };
            match crate::hostdev::apply_bridge_change(def) {
                Ok(msg) => ui.set_message(&msg),
                Err(e) => ui.set_message(&e),
            }
        }
        Action::BridgeCreateInternal => {
            let def = crate::settings::BridgeDef {
                name: "vmbr1".into(),
                uplink: String::new(),
                ip_mode: "static".into(),
                ip: "192.168.99.1".into(),
                mask: "255.255.255.0".into(),
                gateway: String::new(),
                dns: String::new(),
                dhcp_server: true,
            };
            match crate::hostdev::apply_bridge_change(def) {
                Ok(msg) => ui.set_message(&msg),
                Err(e) => ui.set_message(&e),
            }
        }
        Action::BridgeDelete(name) => match crate::hostdev::delete_bridge_change(&name) {
            Ok(msg) => ui.set_message(&msg),
            Err(e) => ui.set_message(&e),
        },
        Action::BridgeConfirm => match crate::hostdev::confirm_pending() {
            Ok(msg) => ui.set_message(&msg),
            Err(e) => ui.set_message(&e),
        },
        Action::BridgeRevert => match crate::hostdev::revert_pending() {
            Ok(msg) => ui.set_message(&msg),
            Err(e) => ui.set_message(&e),
        },
        Action::OpsTab(tab) => ui.ops_tab = tab,
        Action::Ops2Refresh => {
            ui.ops2_cache = None;
            ui.set_message("運用情報を再読み込みしました");
        }
        Action::HistoryRange(range) => ui.hist_range = range.min(2),
        Action::ExtBackupSelect(device) => ui.ext_selected = Some(device),
        Action::OpenInstallerMigrate => {
            ui.migrate = true;
            ui.open_app(App::Installer);
            ui.set_message("移行インストール: 対象ディスクを選んでください（全消去されます）");
        }
        Action::SetupAckTcg => {
            let mut settings = crate::settings::get();
            settings.setup_ack_kvm_tcg = !settings.setup_ack_kvm_tcg;
            let ack = settings.setup_ack_kvm_tcg;
            match crate::settings::update(settings) {
                Ok(()) => {
                    ui.ops2_cache = None;
                    ui.set_message(if ack {
                        "TCG運用を確認済みにしました"
                    } else {
                        "TCG運用の確認を取り消しました"
                    });
                }
                Err(e) => ui.set_message(e),
            }
        }
        Action::DiagBundleSave => {
            if !ui.ops2_busy {
                ui.ops2_busy = true;
                ui.ops2_result.clear();
                let tx = ui.ops2_tx.clone();
                std::thread::spawn(move || {
                    let msg = match crate::ops2::save_diag_bundle(
                        &crate::ops2::DiagOptions::default(),
                    ) {
                        Ok(path) => format!(
                            "診断バンドルを保存しました: {}（秘密情報は除外/マスク済み。Web GUIからダウンロードできます）",
                            path.display()
                        ),
                        Err(e) => format!("診断バンドル保存失敗: {e}"),
                    };
                    crate::state::log_line(format!("[gui] {msg}"));
                    let _ = tx.send(msg);
                });
                ui.set_message("診断バンドルを生成しています…");
            }
        }
        Action::NotifyTestSend => {
            if !ui.ops2_busy {
                ui.ops2_busy = true;
                ui.ops2_result.clear();
                let cfg = crate::settings::get().notify;
                let tx = ui.ops2_tx.clone();
                std::thread::spawn(move || {
                    let msg = match crate::ops2::notify_test(&cfg) {
                        Ok(results) => results
                            .iter()
                            .map(|r| {
                                format!(
                                    "{}: {}（{}）",
                                    r.channel,
                                    if r.ok { "送信成功" } else { "送信失敗" },
                                    r.detail
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" / "),
                        Err(e) => format!("通知テスト失敗: {e}"),
                    };
                    crate::state::log_line(format!("[gui] 通知テスト: {msg}"));
                    let _ = tx.send(msg);
                });
                ui.set_message("通知テストを送信しています…");
            }
        }
        Action::ExtBackupRunConfigured => {
            if !ui.ops2_busy {
                ui.ops2_busy = true;
                ui.ops2_result.clear();
                let cfg = crate::settings::get().ext_backup;
                let tx = ui.ops2_tx.clone();
                std::thread::spawn(move || {
                    let msg = match crate::ops2::run_ext_backup(&cfg, None) {
                        Ok(report) => {
                            let mut msg = report.summary();
                            if !report.errors.is_empty() {
                                msg.push_str(&format!(" エラー: {}", report.errors.join(" / ")));
                            }
                            msg
                        }
                        Err(e) => format!("外部バックアップ失敗: {e}"),
                    };
                    crate::state::log_line(format!("[gui] {msg}"));
                    let _ = tx.send(msg);
                });
                ui.set_message("設定済み先へ外部バックアップしています…（検証込み）");
            }
        }
        Action::ExtBackupRun => {
            if !ui.ops2_busy {
                if let Some(device) = ui.ext_selected.clone() {
                    ui.ops2_busy = true;
                    ui.ops2_result.clear();
                    let mut cfg = crate::settings::get().ext_backup;
                    cfg.enabled = true;
                    cfg.mode = "usb".into();
                    cfg.device = device.clone();
                    let tx = ui.ops2_tx.clone();
                    std::thread::spawn(move || {
                        let msg = match crate::ops2::run_ext_backup(&cfg, None) {
                            Ok(report) => {
                                let mut msg = report.summary();
                                if !report.errors.is_empty() {
                                    msg.push_str(&format!(
                                        " エラー: {}",
                                        report.errors.join(" / ")
                                    ));
                                }
                                msg.push_str("（アンマウント済み、取り外せます）");
                                msg
                            }
                            Err(e) => format!("外部バックアップ失敗: {e}"),
                        };
                        crate::state::log_line(format!("[gui] {msg}"));
                        let _ = tx.send(msg);
                    });
                    ui.set_message(format!(
                        "/dev/{device} へ外部バックアップしています…（検証込み）"
                    ));
                } else {
                    ui.set_message("候補デバイスを選択してください");
                }
            }
        }
        Action::SelectBackup(name) => ui.backup_selected = Some(name),
        Action::BackupSelectedVm => {
            if let Some(id) = ui.selected {
                std::thread::spawn(move || match crate::backup::backup_vm(id, "gui") {
                    Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                    Err(e) => crate::state::log_line(format!("[gui] バックアップ失敗: {e}")),
                });
                ui.set_message(format!("VM {id} をバックアップしています…（結果はログ）"));
            }
        }
        Action::BackupAll => {
            std::thread::spawn(|| match crate::backup::backup_all("gui") {
                Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                Err(e) => crate::state::log_line(format!("[gui] バックアップ失敗: {e}")),
            });
            ui.set_message("全VM＋設定をバックアップしています…（結果はログ）");
        }
        Action::BackupConfigOnly => match crate::backup::backup_config("gui") {
            Ok(msg) => ui.set_message(msg),
            Err(e) => ui.set_message(e),
        },
        Action::AskRestoreBackup(clone) => {
            if let Some(name) = ui.backup_selected.clone() {
                ui.confirm = Some(Confirm::RestoreBackup(name, clone));
            }
        }
        Action::AskDeleteBackup => {
            if let Some(name) = ui.backup_selected.clone() {
                ui.confirm = Some(Confirm::DeleteBackup(name));
            }
        }
        Action::SelectHistory(name) => ui.history_selected = Some(name),
        Action::AskRestoreHistory => {
            if let Some(name) = ui.history_selected.clone() {
                ui.confirm = Some(Confirm::RestoreHistory(name));
            }
        }
        Action::TokenCreateRead => match crate::ops::create_token("gui-read", "read") {
            Ok((_id, secret)) => {
                ui.ops_secret = secret;
                ui.set_message("読み取りトークンを作成しました（この画面でのみ表示）");
            }
            Err(e) => ui.set_message(e),
        },
        Action::TokenCreateRw => match crate::ops::create_token("gui-rw", "rw") {
            Ok((_id, secret)) => {
                ui.ops_secret = secret;
                ui.set_message("読み書きトークンを作成しました（この画面でのみ表示）");
            }
            Err(e) => ui.set_message(e),
        },
        Action::SelectToken(id) => ui.token_selected = Some(id),
        Action::AskRevokeToken => {
            if let Some(id) = ui.token_selected.clone() {
                ui.confirm = Some(Confirm::RevokeToken(id));
            }
        }
        Action::SelectAccount(name) => ui.account_selected = Some(name),
        Action::AccountCreateAdmin => {
            let existing = crate::accounts::list();
            let mut n = 1;
            let name = loop {
                let cand = format!("admin{n}");
                if !existing.iter().any(|a| a.name == cand) {
                    break cand;
                }
                n += 1;
            };
            let pw = crate::accounts::generate_password();
            if pw.is_empty() {
                ui.set_message("乱数生成に失敗しました");
            } else {
                match crate::accounts::create(&name, &pw, crate::accounts::Role::Admin) {
                    Ok(()) => {
                        ui.ops_secret =
                            format!("新規管理者 {name} / パスワード {pw}（この画面でのみ表示）");
                        ui.account_selected = Some(name);
                        ui.set_message("管理者を作成しました（PIN単独ログインは無効になります）");
                    }
                    Err(e) => ui.set_message(e),
                }
            }
        }
        Action::AccountToggle => {
            if let Some(name) = ui.account_selected.clone() {
                let cur = crate::accounts::list()
                    .into_iter()
                    .find(|a| a.name == name)
                    .map(|a| a.enabled)
                    .unwrap_or(false);
                match crate::accounts::set_enabled(&name, !cur) {
                    Ok(()) => ui.set_message(format!("アカウント {name} を更新しました")),
                    Err(e) => ui.set_message(e),
                }
            }
        }
        Action::AccountCycleRole => {
            if let Some(name) = ui.account_selected.clone() {
                let cur = crate::accounts::list()
                    .into_iter()
                    .find(|a| a.name == name)
                    .map(|a| a.role);
                if let Some(role) = cur {
                    match crate::accounts::set_role(&name, role.next()) {
                        Ok(()) => {
                            ui.set_message(format!("アカウント {name} のロールを変更しました"))
                        }
                        Err(e) => ui.set_message(e),
                    }
                }
            }
        }
        Action::AccountRegenPassword => {
            if let Some(name) = ui.account_selected.clone() {
                let pw = crate::accounts::generate_password();
                if pw.is_empty() {
                    ui.set_message("乱数生成に失敗しました");
                } else {
                    match crate::accounts::set_password(&name, &pw) {
                        Ok(()) => {
                            ui.ops_secret =
                                format!("{name} 新パスワード {pw}（この画面でのみ表示）");
                            ui.set_message("パスワードを再生成しました");
                        }
                        Err(e) => ui.set_message(e),
                    }
                }
            }
        }
        Action::AccountRegenVnc => {
            if let Some(name) = ui.account_selected.clone() {
                let pw = crate::vm::generate_vnc_password();
                if pw.is_empty() {
                    ui.set_message("乱数生成に失敗しました");
                } else {
                    match crate::accounts::set_vnc_password(&name, &pw) {
                        Ok(()) => {
                            ui.ops_secret =
                                format!("{name} VNCパスワード {pw}（この画面でのみ表示）");
                            ui.set_message("VNCパスワードを再生成しました");
                        }
                        Err(e) => ui.set_message(e),
                    }
                }
            }
        }
        Action::AskDeleteAccount => {
            if let Some(name) = ui.account_selected.clone() {
                ui.confirm = Some(Confirm::DeleteAccount(name));
            }
        }
        Action::AskResetAccounts => {
            ui.confirm = Some(Confirm::ResetAccounts);
        }
        Action::CdCycle(unit) => {
            if let Some(id) = ui.selected {
                let mut options: Vec<String> = vec![String::new()];
                for m in crate::vm::list_media_all() {
                    options.push(m.name);
                }
                let cur = crate::vm::cd_media(id)
                    .get(unit)
                    .cloned()
                    .unwrap_or_default();
                let pos = options.iter().position(|o| *o == cur).unwrap_or(0);
                let next = options[(pos + 1) % options.len()].clone();
                std::thread::spawn(move || {
                    crate::vm::set_config_source("gui");
                    match crate::vm::change_cd(id, unit, &next) {
                        Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                        Err(e) => crate::state::log_line(format!("[gui] CD交換失敗: {e}")),
                    }
                });
                ui.set_message(format!("VM {id} CD{} を交換しています…", unit + 1));
            }
        }
        Action::DiskGrowSelected => {
            if let Some(id) = ui.selected {
                let cur = crate::vm::get_vm(id)
                    .and_then(|d| d.disks.first().map(|x| x.size_gib))
                    .unwrap_or(0);
                std::thread::spawn(move || {
                    crate::vm::set_config_source("gui");
                    match crate::vm::grow_disk(id, 0, cur + 1) {
                        Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                        Err(e) => crate::state::log_line(format!("[gui] ディスク拡張失敗: {e}")),
                    }
                });
                ui.set_message(format!(
                    "VM {id} ディスク1を {} GiBへ拡張しています…",
                    cur + 1
                ));
            }
        }
        Action::StorageTab(tab) => {
            ui.storage_tab = tab.min(1);
            if ui.storage_tab == 0 {
                ui.form_edit = None;
            } else {
                refresh_pool_cache(ui, false);
            }
        }
        Action::PoolSelect(id) => {
            ui.pool_selected = Some(id);
            ui.pool_form_confirm.clear();
        }
        Action::PoolRefresh => {
            refresh_pool_cache(ui, true);
            ui.set_message("プール状態を再取得しています…");
        }
        Action::PoolRemount => {
            if let Some(def) = ui.pool_selected.as_deref().and_then(|id| {
                crate::settings::get()
                    .pools
                    .into_iter()
                    .find(|p| p.id == id)
            }) {
                let label = format!("プール {} の再マウント", def.id);
                spawn_v013(ui, &label, move || {
                    match crate::pool::ensure_mounted(&crate::vm::data_dir(), &def) {
                        Ok(msg) => msg,
                        Err(e) => format!("再マウントに失敗しました: {e}"),
                    }
                });
            } else {
                ui.set_message("再マウントする追加プールを選択してください");
            }
        }
        Action::PoolMode(mode) => {
            ui.pool_mode = mode.min(1);
            ui.pool_form_members.clear();
            ui.pool_form_confirm.clear();
        }
        Action::PoolToggleDisk(name) => {
            if ui.pool_mode == 1 {
                if ui.pool_form_members == [name.clone()] {
                    ui.pool_form_members.clear();
                } else {
                    ui.pool_form_members = vec![name];
                }
            } else if let Some(pos) = ui.pool_form_members.iter().position(|m| m == &name) {
                ui.pool_form_members.remove(pos);
            } else {
                ui.pool_form_members.push(name);
            }
        }
        Action::PoolKindCycle => {
            ui.pool_form_kind = if ui.pool_form_kind == "mirror" {
                "single".into()
            } else {
                "mirror".into()
            };
        }
        Action::AskPoolCreate => match pool_create_def(ui) {
            Ok(_) => ui.confirm = Some(Confirm::PoolCreate),
            Err(e) => {
                ui.v013_result = e.clone();
                ui.set_message(e);
            }
        },
        Action::AskPoolAdd => match pool_add_target(ui) {
            Ok(_) => ui.confirm = Some(Confirm::PoolAdd),
            Err(e) => {
                ui.v013_result = e.clone();
                ui.set_message(e);
            }
        },
        Action::FormFocus(field) => ui.form_edit = Some(field),
        Action::ListScroll(kind, delta) => {
            let slot = match kind {
                0 => &mut ui.pool_scroll,
                1 => &mut ui.cand_scroll,
                2 => &mut ui.peer_scroll,
                _ => &mut ui.replica_scroll,
            };
            if delta > 0 {
                *slot = slot.saturating_add(delta as usize);
            } else {
                *slot = slot.saturating_sub((-delta) as usize);
            }
        }
        Action::PeerSubTab(tab) => {
            ui.peer_subtab = tab.min(1);
            ui.form_edit = None;
        }
        Action::PeerSelect(id) => {
            ui.peer_selected = Some(id.clone());
            if let Some(peer) = crate::settings::get()
                .peers
                .into_iter()
                .find(|p| p.id == id)
            {
                ui.peer_form_id = peer.id;
                ui.peer_form_name = peer.name;
                ui.peer_form_address = peer.address;
                // Token is never shown back; re-enter to update.
                ui.peer_form_token.clear();
            }
        }
        Action::PeerCycle(delta) => {
            let peers = crate::settings::get().peers;
            if peers.is_empty() {
                ui.set_message("ピアが未登録です（左のタブで登録）");
            } else {
                let cur = ui
                    .peer_selected
                    .as_deref()
                    .and_then(|id| peers.iter().position(|p| p.id == id))
                    .unwrap_or(usize::MAX);
                let next = if cur == usize::MAX {
                    0
                } else if delta >= 0 {
                    (cur + 1) % peers.len()
                } else {
                    (cur + peers.len() - 1) % peers.len()
                };
                ui.peer_selected = Some(peers[next].id.clone());
            }
        }
        Action::PeerCheck => {
            if let Some(peer_id) = ui.peer_selected.clone() {
                spawn_v013(ui, "ピア接続確認", move || {
                    let peer = match crate::migrate::find_peer(&peer_id) {
                        Some(peer) => peer,
                        None => return format!("ピア {peer_id} が登録されていません"),
                    };
                    match crate::migrate::peer_status(&peer) {
                        Ok(st) => {
                            let compat = crate::migrate::version_compatible(
                                crate::state::VERSION,
                                &st.version,
                            );
                            format!(
                                "ピア「{}」接続OK: {} YadoOS v{}（{}）空き {} / {}、VM {}台、証明書 {}{}",
                                peer.name,
                                if st.hostname.is_empty() {
                                    "-"
                                } else {
                                    &st.hostname
                                },
                                if st.version.is_empty() {
                                    "不明"
                                } else {
                                    &st.version
                                },
                                if st.accel.is_empty() { "-" } else { &st.accel },
                                crate::vm::fmt_bytes(st.data_free_bytes),
                                crate::vm::fmt_bytes(st.data_total_bytes),
                                st.vms.len(),
                                st.cert_fingerprint,
                                if compat {
                                    ""
                                } else {
                                    " ※バージョン互換なし（移行/複製は拒否されます）"
                                }
                            )
                        }
                        Err(e) => format!("ピア「{}」接続確認に失敗しました: {e}", peer.name),
                    }
                });
            } else {
                ui.set_message("ピアを選択してください");
            }
        }
        Action::AskDeletePeer => {
            if let Some(id) = ui.peer_selected.clone() {
                ui.confirm = Some(Confirm::DeletePeer(id));
            }
        }
        Action::PeerRegister => register_peer(ui),
        Action::PeerVmCycle(delta) => {
            let ids: Vec<u32> = snap.statuses.iter().map(|s| s.def.id).collect();
            if ids.is_empty() {
                ui.set_message("VMがありません");
            } else {
                let cur = ui
                    .selected
                    .and_then(|id| ids.iter().position(|i| *i == id))
                    .unwrap_or(usize::MAX);
                let next = if cur == usize::MAX {
                    0
                } else if delta >= 0 {
                    (cur + 1) % ids.len()
                } else {
                    (cur + ids.len() - 1) % ids.len()
                };
                ui.selected = Some(ids[next]);
                ui.snap_cache = None;
                ui.snap_selected = None;
            }
        }
        Action::AskStartMigration => match (ui.selected, ui.peer_selected.clone()) {
            (Some(vm_id), Some(peer_id)) => {
                let errors = snap
                    .status_of(vm_id)
                    .map(|s| crate::migrate::migration_compat_errors(&s.def, s.running))
                    .unwrap_or_else(|| vec![format!("VM {vm_id} がありません")]);
                if errors.is_empty() {
                    ui.confirm = Some(Confirm::StartMigration(vm_id, peer_id));
                } else {
                    let msg = errors.join(" / ");
                    ui.v013_result = msg.clone();
                    ui.set_message(msg);
                }
            }
            _ => ui.set_message("対象VMとピアを選択してください"),
        },
        Action::MigrationCancel => match crate::migrate::cancel_migration() {
            Ok(msg) => {
                ui.v013_result = msg.clone();
                ui.set_message(msg);
            }
            Err(e) => {
                ui.v013_result = e.clone();
                ui.set_message(e);
            }
        },
        Action::ReplicaNow => match (ui.selected, ui.peer_selected.clone()) {
            (Some(vm_id), Some(peer_id)) => {
                spawn_v013(ui, "レプリケーション", move || {
                    match crate::migrate::replicate_now(vm_id, &peer_id) {
                        Ok(msg) => msg,
                        Err(e) => format!("レプリケーションに失敗しました: {e}"),
                    }
                });
            }
            _ => ui.set_message("対象VMとピアを選択してください"),
        },
        Action::ReplicaIntervalCycle => {
            const INTERVALS: [u32; 7] = [1, 3, 6, 12, 24, 72, 168];
            let pos = INTERVALS
                .iter()
                .position(|h| *h == ui.replica_interval_hours)
                .unwrap_or(4);
            ui.replica_interval_hours = INTERVALS[(pos + 1) % INTERVALS.len()];
        }
        Action::ReplicaAdd => match (ui.selected, ui.peer_selected.clone()) {
            (Some(vm_id), Some(peer_id)) => {
                if crate::migrate::find_peer(&peer_id).is_none() {
                    ui.set_message(format!("ピア {peer_id} が登録されていません"));
                } else {
                    let interval = ui.replica_interval_hours;
                    let result = update_host_gui(|host| {
                        if let Some(slot) = host
                            .replicas
                            .iter_mut()
                            .find(|r| r.vm_id == vm_id && r.peer_id == peer_id)
                        {
                            slot.interval_hours = interval;
                        } else {
                            if host.replicas.len() >= 64 {
                                return Err("レプリケーションは64件までです".into());
                            }
                            host.replicas.push(crate::migrate::ReplicaDef {
                                vm_id,
                                peer_id: peer_id.clone(),
                                interval_hours: interval,
                                last_ok: 0,
                                last_error: String::new(),
                            });
                        }
                        Ok(())
                    });
                    match result {
                        Ok(()) => {
                            ui.replica_selected = Some((vm_id, peer_id.clone()));
                            let msg = format!(
                                "VM {vm_id} → {peer_id} の定期複製（{interval}時間ごと）を保存しました"
                            );
                            ui.v013_result = msg.clone();
                            ui.set_message(msg);
                        }
                        Err(e) => ui.set_message(e),
                    }
                }
            }
            _ => ui.set_message("対象VMとピアを選択してください"),
        },
        Action::ReplicaSelect(vm_id, peer_id) => {
            ui.replica_selected = Some((vm_id, peer_id));
        }
        Action::ReplicaDelete => {
            if let Some((vm_id, peer_id)) = ui.replica_selected.clone() {
                let result = update_host_gui(|host| {
                    host.replicas
                        .retain(|r| !(r.vm_id == vm_id && r.peer_id == peer_id));
                    Ok(())
                });
                match result {
                    Ok(()) => {
                        ui.replica_selected = None;
                        let msg = format!("VM {vm_id} → {peer_id} の定期複製を削除しました");
                        ui.v013_result = msg.clone();
                        ui.set_message(msg);
                    }
                    Err(e) => ui.set_message(e),
                }
            }
        }
        Action::AskClearMigrated => {
            if let Some(id) = ui.selected {
                ui.confirm = Some(Confirm::ClearMigrated(id));
            }
        }
        Action::VirtioDownload => {
            std::thread::spawn(|| match crate::ops::download_virtio_win() {
                Ok(msg) => crate::state::log_line(format!("[gui] {msg}")),
                Err(e) => crate::state::log_line(format!("[gui] virtio-win取得失敗: {e}")),
            });
            ui.set_message("virtio-win.iso をダウンロードしています…（約700MB、結果はログ）");
        }
    }
}

/// Which layer owns a click at (x, y): modal > start menu > taskbar
/// > topmost window covering the point > desktop.
fn click_owner(ui: &Ui, x: i32, y: i32) -> Owner {
    if ui.confirm.is_some() {
        return Owner::Modal;
    }
    let (_sw, sh) = ui.screen;
    if ui.start_open {
        let (r, _) = start_menu_rect(ui.screen);
        if inside(x, y, r) {
            return Owner::StartMenu;
        }
    }
    if y >= sh - TASKBAR_H {
        return Owner::Taskbar;
    }
    for win in ui.windows.iter().rev() {
        if !win.minimized && inside(x, y, win.rect) {
            return Owner::Window(win.app);
        }
    }
    Owner::Desktop
}

pub fn run() -> io::Result<()> {
    // Interactive thread: nice 10 starved input/present on a
    // 2-core host with a guest running; 5 still yields to guests.
    crate::sys::set_thread_nice(5);
    let vt = VtGraphics::acquire();
    let mut display = Display::open()?;
    let (tx, rx) = channel::<Input>();
    spawn_input(tx);
    let (lw, lh) = logical_size(display.w() as i32, display.h() as i32);
    let mut canvas = Canvas::new(lw as usize, lh as usize);
    let mut frame_count: u32 = 0;
    let mut frame_ms_sum: f32 = 0.0;
    let mut frame_ms_max: f32 = 0.0;
    let mut changed_px_sum: u64 = 0;
    let mut stats_since = Instant::now();
    let mut ui = Ui::new(
        (lw, lh),
        (display.w() as i32, display.h() as i32),
        display.scale(),
    );
    ui.display_label = display.label().to_string();
    let mut mouse = (lw / 2, lh / 2);
    // Fractional remainder for relative-mouse scaling.
    let mut mouse_frac = (0.0f32, 0.0f32);
    let mut mouse_seen = false;
    let mut mouse_down = false;
    let mut abs_pointer = false;
    let mut cursor = CursorState::default();
    let mut snap = Snap::take(ui.is_open(App::Installer), ui.is_open(App::Log));
    if ui.selected.is_none() {
        ui.selected = snap.statuses.first().map(|s| s.def.id);
    }
    let mut snap_sig = snap.signature();
    let mut dirty = true;
    let mut last_snap = Instant::now();
    let mut last_render = Instant::now() - Duration::from_millis(100);
    let mut last_clock_sec = -1i64;
    let mut last_meters_change = Instant::now();
    let mut clock_dirty = false;
    let mut last_hover: Option<Rect> = None;
    let mut last_geom_save = Instant::now();
    // v0.13.1 frame paths: a pending guest frame that can take
    // the partial/fullscreen path, and the drag compositor.
    let mut console_frame_pending = false;
    let mut drag_cache: Option<DragCache> = None;
    // Guest pointer coalescing: latest position per event drain
    // (button/wheel events still send immediately).
    let mut pending_pointer: Option<(u8, u16, u16)> = None;

    loop {
        // Event-driven wait: input wakes us instantly (cursor
        // stays 60fps-responsive); the timeout only covers the
        // next timer (snapshot 1s, clock, needle frame). The old
        // fixed 20ms poll woke 50x/s even when fully idle.
        let wait_ms = if dirty || mouse_down {
            // 60Hz frame pacing: sleep until the frame deadline
            // instead of polling every 8ms (which quantised
            // frames to 16-24ms). Input still wakes instantly
            // and is forwarded before the render gate, so input
            // latency is not paced.
            let elapsed = last_render.elapsed().as_millis() as u64;
            if elapsed >= 16 {
                0
            } else {
                (16 - elapsed).max(1)
            }
        } else if ui.meters_on && last_meters_change.elapsed() < Duration::from_millis(1200) {
            66
        } else {
            // Needles settled: wake 4x/s for clock/snapshot only.
            // Input still wakes instantly via the channel.
            250
        };
        let mut events = Vec::new();
        match rx.recv_timeout(Duration::from_millis(wait_ms)) {
            Ok(ev) => events.push(ev),
            Err(_) => {}
        }
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        let mut actions: Vec<Action> = Vec::new();
        for ev in events {
            // While an editor save runs, drain clicks/keys/wheel
            // instead of replaying them afterwards; mouse move
            // still tracks.
            if ui.edit_busy && !matches!(ev, Input::MouseRel(..) | Input::MouseAbs(..)) {
                continue;
            }
            match ev {
                Input::MouseRel(dx, dy) => {
                    if !abs_pointer {
                        mouse_seen = true;
                        mouse_frac.0 += dx as f32 / display.scale();
                        mouse_frac.1 += dy as f32 / display.scale();
                        let (mx, my) = (mouse_frac.0.trunc() as i32, mouse_frac.1.trunc() as i32);
                        mouse_frac.0 -= mx as f32;
                        mouse_frac.1 -= my as f32;
                        mouse.0 = (mouse.0 + mx).clamp(0, lw - 1);
                        mouse.1 = (mouse.1 + my).clamp(0, lh - 1);
                        if ui.console_grabbed {
                            if let Some((gx, gy)) = guest_coords(&ui, mouse) {
                                pending_pointer = Some((ui.console_buttons, gx, gy));
                            }
                        } else if mouse_down {
                            drag_to(&mut ui, mouse);
                            dirty = true;
                        }
                    }
                }
                Input::MouseAbs(x, y, max_x, max_y) => {
                    abs_pointer = true;
                    mouse_seen = true;
                    if max_x > 0 && max_y > 0 {
                        mouse.0 = (x * lw / max_x).clamp(0, lw - 1);
                        mouse.1 = (y * lh / max_y).clamp(0, lh - 1);
                        if ui.console_grabbed {
                            if let Some((gx, gy)) = guest_coords(&ui, mouse) {
                                pending_pointer = Some((ui.console_buttons, gx, gy));
                            }
                        } else if mouse_down {
                            drag_to(&mut ui, mouse);
                            dirty = true;
                        }
                    }
                }
                Input::MouseButtonEx(bit, down) => {
                    mouse_seen = true;
                    if ui.console_grabbed {
                        if down {
                            ui.console_buttons |= bit;
                        } else {
                            ui.console_buttons &= !bit;
                        }
                        if let (Some(live), Some((gx, gy))) = (&ui.live, guest_coords(&ui, mouse)) {
                            live.send(LiveCmd::Pointer(ui.console_buttons, gx, gy));
                        }
                    }
                }
                Input::MouseWheel(dir) => {
                    let over_guest = ui
                        .console_guest_rect
                        .map(|r| inside(mouse.0, mouse.1, r))
                        .unwrap_or(false);
                    if ui.console_grabbed || (over_guest && ui.focused() == Some(App::Console)) {
                        if let (Some(live), Some((gx, gy))) = (&ui.live, guest_coords(&ui, mouse)) {
                            let bit = if dir > 0 { 8 } else { 16 };
                            live.send(LiveCmd::Pointer(ui.console_buttons | bit, gx, gy));
                            live.send(LiveCmd::Pointer(ui.console_buttons, gx, gy));
                        }
                    } else {
                        // Wheel scrolls the focused app's list.
                        dirty = true;
                        match ui.focused() {
                            Some(App::Settings) => {
                                if dir > 0 {
                                    ui.edit_scroll = ui.edit_scroll.saturating_sub(3);
                                    ui.edit_row = ui.edit_row.saturating_sub(3);
                                } else {
                                    ui.edit_scroll = ui.edit_scroll.saturating_add(3);
                                    ui.edit_row = ui.edit_row.saturating_add(3);
                                }
                            }
                            Some(App::Log) => {
                                if dir > 0 {
                                    ui.log_scroll = ui.log_scroll.saturating_add(3);
                                } else {
                                    ui.log_scroll = ui.log_scroll.saturating_sub(3);
                                }
                            }
                            Some(App::Snapshots) => {
                                if dir > 0 {
                                    ui.snap_scroll = ui.snap_scroll.saturating_sub(3);
                                } else {
                                    ui.snap_scroll = ui.snap_scroll.saturating_add(3);
                                }
                            }
                            Some(App::Vms) | None => {
                                let ids: Vec<u32> =
                                    snap.statuses.iter().map(|s| s.def.id).collect();
                                if !ids.is_empty() {
                                    let cur = ui
                                        .selected
                                        .and_then(|id| ids.iter().position(|i| *i == id))
                                        .unwrap_or(0);
                                    let next = if dir > 0 {
                                        cur.saturating_sub(1)
                                    } else {
                                        (cur + 1).min(ids.len() - 1)
                                    };
                                    ui.selected = Some(ids[next]);
                                    ui.snap_cache = None;
                                    ui.snap_selected = None;
                                    ui.snap_scroll = 0;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Input::MouseButton(down) => {
                    mouse_seen = true;
                    if ui.console_grabbed {
                        let owner = click_owner(&ui, mouse.0, mouse.1);
                        if down && owner != Owner::Window(App::Console) {
                            // Clicking away releases the grab and
                            // the click is swallowed (it must not
                            // also activate whatever was clicked).
                            release_grab(&mut ui);
                            mouse_down = true;
                            dirty = true;
                            continue;
                        } else {
                            if down {
                                ui.console_buttons |= 1;
                            } else {
                                ui.console_buttons &= !1;
                            }
                            if let (Some(live), Some((gx, gy))) =
                                (&ui.live, guest_coords(&ui, mouse))
                            {
                                live.send(LiveCmd::Pointer(ui.console_buttons, gx, gy));
                            }
                            mouse_down = down;
                            continue;
                        }
                    }
                    if down && !mouse_down {
                        dirty = true;
                        let owner = click_owner(&ui, mouse.0, mouse.1);
                        if owner != Owner::StartMenu && owner != Owner::Taskbar {
                            ui.start_open = false;
                        }
                        // Window chrome: focus, drag, resize, and
                        // double-click title to maximize. Title
                        // buttons are ordinary buttons (owner layer).
                        let mut chrome_handled = false;
                        if let Owner::Window(app) = owner {
                            let was_focused = ui.focused() == Some(app);
                            ui.focus_app(app);
                            if let Some(win) = ui.win(app).cloned() {
                                let (wx, wy, ww, wh) = win.rect;
                                let on_title_buttons =
                                    mouse.0 >= wx + ww - 3 * 44 && mouse.1 < wy + TITLE_H + 1;
                                if !on_title_buttons {
                                    if mouse.1 < wy + TITLE_H + 1 {
                                        let now = Instant::now();
                                        let double = ui
                                            .last_title_click
                                            .map(|(a, t)| {
                                                a == app
                                                    && now.duration_since(t)
                                                        < Duration::from_millis(500)
                                            })
                                            .unwrap_or(false);
                                        ui.last_title_click = Some((app, now));
                                        if double {
                                            ui.toggle_maximize(app);
                                            chrome_handled = true;
                                        } else if !win.maximized {
                                            ui.drag = Some(Drag {
                                                app,
                                                dx: mouse.0 - wx,
                                                dy: mouse.1 - wy,
                                                resize: false,
                                                moved: false,
                                                start_rect: win.rect,
                                            });
                                            chrome_handled = true;
                                        }
                                    } else if !win.maximized
                                        && mouse.0 >= wx + ww - 20
                                        && mouse.1 >= wy + wh - 20
                                    {
                                        ui.drag = Some(Drag {
                                            app,
                                            dx: mouse.0 - (wx + ww),
                                            dy: mouse.1 - (wy + wh),
                                            resize: true,
                                            moved: false,
                                            start_rect: win.rect,
                                        });
                                        chrome_handled = true;
                                    }
                                }
                            }
                            let _ = was_focused;
                        }
                        if !chrome_handled {
                            for btn in ui.buttons.iter().rev() {
                                if btn.enabled
                                    && btn.owner == owner
                                    && inside(mouse.0, mouse.1, btn.rect)
                                {
                                    actions.push(btn.action.clone());
                                    break;
                                }
                            }
                        }
                    }
                    if !down && mouse_down {
                        if ui.drag.take().is_some() {
                            ui.geom_dirty = true;
                            dirty = true;
                        }
                    }
                    mouse_down = down;
                }
                Input::Key(code) => {
                    if ui.console_grabbed {
                        // Ctrl+Alt releases the grab (not forwarded).
                        let is_ctrl = code == 29 || code == 97;
                        let is_alt = code == KEY_ALT_L || code == KEY_ALT_R;
                        if code == KEY_F11 {
                            actions.push(Action::ConsoleFullscreen);
                            dirty = true;
                            continue;
                        }
                        if (is_alt && ui.ctrl) || (is_ctrl && ui.alt) {
                            release_grab(&mut ui);
                            ui.ctrl = false;
                            ui.alt = false;
                            ui.shift = false;
                            dirty = true;
                            continue;
                        }
                        match code {
                            KEY_SHIFT_L | KEY_SHIFT_R => ui.shift = true,
                            KEY_ALT_L | KEY_ALT_R => ui.alt = true,
                            29 | 97 => ui.ctrl = true,
                            KEY_CAPS => ui.caps = !ui.caps,
                            _ => {}
                        }
                        if let Some(ks) = crate::rfb::keysym_for_evdev(code, ui.shift, ui.caps) {
                            // Remember the keysym actually sent:
                            // release must use it even if shift/caps
                            // changed in between (stuck-key bug).
                            if !ui.console_keys.iter().any(|(c, _)| *c == code) {
                                ui.console_keys.push((code, ks));
                            }
                            if let Some(live) = &ui.live {
                                live.send(LiveCmd::Key(true, ks));
                            }
                        }
                        continue;
                    }
                    match code {
                        KEY_SHIFT_L | KEY_SHIFT_R => {
                            ui.shift = true;
                            continue;
                        }
                        KEY_CAPS => {
                            ui.caps = !ui.caps;
                            continue;
                        }
                        KEY_ALT_L | KEY_ALT_R => {
                            ui.alt = true;
                            continue;
                        }
                        _ => {}
                    }
                    dirty = true;
                    if code == KEY_F11
                        && (ui.console_fullscreen || ui.focused() == Some(App::Console))
                    {
                        actions.push(Action::ConsoleFullscreen);
                        continue;
                    }
                    if code == KEY_ESC && ui.console_fullscreen {
                        ui.console_fullscreen = false;
                        continue;
                    }
                    if ui.confirm.is_some() {
                        match code {
                            KEY_Y | KEY_ENTER => actions.push(Action::ConfirmYes),
                            KEY_N | KEY_ESC => actions.push(Action::ConfirmNo),
                            _ => {}
                        }
                        continue;
                    }
                    if ui.alt && code == KEY_TAB {
                        ui.cycle_focus();
                        continue;
                    }
                    if ui.console_typing && ui.focused() == Some(App::Console) {
                        match code {
                            KEY_ESC => ui.console_typing = false,
                            KEY_ENTER => actions.push(Action::ConsoleTextFocus),
                            KEY_BACKSPACE | KEY_DELETE => {
                                ui.console_text.pop();
                            }
                            _ => {
                                if let Some(ch) = key_char(code, ui.shift, ui.caps) {
                                    if ui.console_text.chars().count() < 240 {
                                        ui.console_text.push(ch);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    if let Some(field) = ui.form_edit {
                        if ui.focused() == Some(field.app()) {
                            form_key(&mut ui, code);
                            continue;
                        }
                        ui.form_edit = None;
                    }
                    match ui.focused() {
                        Some(App::Settings) => editor_key(&mut ui, &snap, code),
                        Some(App::Installer) => match code {
                            KEY_ESC => ui.close_app(App::Installer),
                            _ => {}
                        },
                        Some(App::Log) => match code {
                            KEY_UP => actions.push(Action::LogScroll(1)),
                            KEY_DOWN => actions.push(Action::LogScroll(-1)),
                            KEY_PAGEUP => actions.push(Action::LogScroll(10)),
                            KEY_PAGEDOWN => actions.push(Action::LogScroll(-10)),
                            KEY_HOME => actions.push(Action::LogScroll(i32::MAX / 2)),
                            KEY_END => actions.push(Action::LogScroll(i32::MIN)),
                            _ => {}
                        },
                        // Hotkeys are scoped: VM operations only
                        // from the VM list / desktop, host keys
                        // only from Host / desktop. Other apps
                        // (Console, Storage, Network, About...)
                        // never trigger them by accident.
                        Some(App::Host) => match code {
                            KEY_P => actions.push(Action::RegenPin),
                            KEY_I => actions.push(Action::OpenApp(App::Installer)),
                            KEY_ESC => {
                                ui.start_open = false;
                                ui.icon_selected = None;
                            }
                            _ => {}
                        },
                        Some(App::Vms) | None => match code {
                            KEY_S => actions.push(Action::AskShutdown),
                            KEY_R => actions.push(Action::AskReboot),
                            KEY_P => actions.push(Action::RegenPin),
                            KEY_I => actions.push(Action::OpenApp(App::Installer)),
                            KEY_E | KEY_F2 => actions.push(Action::OpenSettings),
                            KEY_C => actions.push(Action::CreateVm),
                            KEY_ENTER => actions.push(Action::VmOp(VmOp::Toggle)),
                            KEY_DELETE => actions.push(Action::AskDeleteVm),
                            KEY_UP | KEY_LEFT | KEY_DOWN | KEY_RIGHT => {
                                let ids: Vec<u32> =
                                    snap.statuses.iter().map(|s| s.def.id).collect();
                                if !ids.is_empty() {
                                    let cur = ui
                                        .selected
                                        .and_then(|id| ids.iter().position(|i| *i == id))
                                        .unwrap_or(0);
                                    let next = match code {
                                        KEY_DOWN | KEY_RIGHT => (cur + 1) % ids.len(),
                                        _ => (cur + ids.len() - 1) % ids.len(),
                                    };
                                    ui.selected = Some(ids[next]);
                                    ui.snap_cache = None;
                                    ui.snap_selected = None;
                                }
                            }
                            KEY_ESC => {
                                ui.start_open = false;
                                ui.icon_selected = None;
                            }
                            _ => {}
                        },
                        _ => match code {
                            KEY_ESC => {
                                ui.start_open = false;
                                ui.icon_selected = None;
                            }
                            _ => {}
                        },
                    }
                }
                Input::KeyUp(code) => {
                    if ui.console_grabbed {
                        let sent = ui
                            .console_keys
                            .iter()
                            .find(|(c, _)| *c == code)
                            .map(|(_, ks)| *ks);
                        ui.console_keys.retain(|(c, _)| *c != code);
                        if let Some(ks) = sent {
                            if let Some(live) = &ui.live {
                                live.send(LiveCmd::Key(false, ks));
                            }
                        }
                    }
                    if code == KEY_SHIFT_L || code == KEY_SHIFT_R {
                        ui.shift = false;
                    }
                    if code == KEY_ALT_L || code == KEY_ALT_R {
                        ui.alt = false;
                    }
                    if code == 29 || code == 97 {
                        ui.ctrl = false;
                    }
                }
            }
        }
        if let Some((mask, gx, gy)) = pending_pointer.take() {
            if let Some(live) = &ui.live {
                live.send(LiveCmd::Pointer(mask, gx, gy));
            }
        }
        for action in actions {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_action(&mut ui, action, &snap)
            }));
            if result.is_err() {
                crate::state::log_line("[gui] action panicked; contained");
                ui.set_message("内部エラーが発生しました（ログを確認）");
            }
            dirty = true;
        }

        // Editor save worker result.
        while let Ok(done) = ui.edit_rx.try_recv() {
            ui.edit_busy = false;
            match done.result {
                Ok((id, message)) => {
                    ui.selected = Some(id);
                    ui.edit_error.clear();
                    ui.set_message(message);
                    ui.close_app(App::Settings);
                    ui.open_app(App::Vms);
                }
                Err(e) => ui.edit_error = e,
            }
            dirty = true;
        }

        // v0.12.0 operations worker results (diag/notify/ext backup).
        while let Ok(msg) = ui.ops2_rx.try_recv() {
            ui.ops2_busy = false;
            ui.ops2_result = msg.clone();
            ui.ops2_cache = None;
            ui.set_message(msg);
            dirty = true;
        }

        // v0.13.0 worker results (pools / peer check / replica).
        while let Ok(msg) = ui.v013_rx.try_recv() {
            match msg {
                V013Msg::Done(msg) => {
                    ui.v013_busy = false;
                    ui.v013_result = msg.clone();
                    // Pool membership / mount state may have
                    // changed; refetch in the background.
                    ui.pool_cache = None;
                    ui.set_message(msg);
                }
                V013Msg::Pools(statuses, candidates) => {
                    ui.pool_loading = false;
                    ui.pool_cache = Some(PoolCache {
                        statuses,
                        candidates,
                        at: Instant::now(),
                    });
                }
            }
            dirty = true;
        }

        // Console screenshot worker results.
        while let Ok(shot) = ui.console_rx.try_recv() {
            ui.console_pending = false;
            ui.console_shot = Some(shot);
            dirty = true;
        }
        // Live RFB console frames.
        let dirty_before_console = dirty;
        if let Some(live) = &mut ui.live {
            while let Ok(msg) = live.rx.try_recv() {
                match msg {
                    LiveMsg::Frame {
                        w,
                        h,
                        dirty: (dx, dy, dw, dh),
                        px,
                        frames,
                        decode_ms,
                    } => {
                        if live.w != w || live.h != h || live.px.len() != w * h {
                            live.w = w;
                            live.h = h;
                            live.px = vec![0; w * h];
                        }
                        for yy in 0..dh {
                            if dy + yy >= h {
                                break;
                            }
                            let src = yy * dw;
                            if dx >= w {
                                break;
                            }
                            let dst = (dy + yy) * w + dx;
                            let n = dw
                                .min(w.saturating_sub(dx))
                                .min(px.len().saturating_sub(src));
                            if n > 0 {
                                live.px[dst..dst + n].copy_from_slice(&px[src..src + n]);
                            }
                        }
                        live.frames = frames;
                        ui.console_decode_ms = if ui.console_decode_ms == 0.0 {
                            decode_ms
                        } else {
                            ui.console_decode_ms * 0.8 + decode_ms * 0.2
                        };
                        // Union into the not-yet-rendered dirty
                        // span (guest coords) for the partial
                        // console/fullscreen path.
                        let rect = (dx as i32, dy as i32, dw as i32, dh as i32);
                        ui.console_dirty = Some(match ui.console_dirty {
                            None => rect,
                            Some((ux, uy, uw, uh)) => {
                                let x0 = ux.min(rect.0);
                                let y0 = uy.min(rect.1);
                                let x1 = (ux + uw).max(rect.0 + rect.2);
                                let y1 = (uy + uh).max(rect.1 + rect.3);
                                (x0, y0, x1 - x0, y1 - y0)
                            }
                        });
                        console_frame_pending = true;
                        live.fps_count += 1;
                        if live.fps_since.elapsed() >= Duration::from_secs(1) {
                            live.fps = live.fps_count;
                            live.fps_count = 0;
                            live.fps_since = Instant::now();
                        }
                        dirty = true;
                    }
                    LiveMsg::Status(text) => {
                        if text.contains("切断") || text.contains("接続できません") {
                            live.dead = true;
                            live.retry_at = Instant::now() + Duration::from_secs(3);
                            ui.console_grabbed = false;
                        }
                        live.status = text;
                        dirty = true;
                    }
                }
            }
        }

        let mut snap_changed_this_iter = false;
        if last_snap.elapsed() >= Duration::from_millis(1000) {
            last_snap = Instant::now();
            snap = Snap::take(ui.is_open(App::Installer), ui.is_open(App::Log));
            if !snap.statuses.iter().any(|s| Some(s.def.id) == ui.selected) {
                ui.selected = snap.statuses.first().map(|s| s.def.id);
            }
            let sig = snap.signature();
            if sig != snap_sig {
                snap_sig = sig;
                dirty = true;
                snap_changed_this_iter = true;
            }
            ensure_live_console(&mut ui, &snap);
            // Screenshot fallback refresh every ~2 s while visible
            // (only needed when VNC is disabled for the guest).
            let vnc_off = ui
                .selected
                .and_then(|id| snap.status_of(id))
                .map(|st| !st.def.vnc_enabled)
                .unwrap_or(false);
            if vnc_off
                && ui.is_open(App::Console)
                && ui.win(App::Console).map(|w| !w.minimized).unwrap_or(false)
            {
                let stale = ui
                    .console_shot
                    .as_ref()
                    .map(|s| s.at.elapsed() >= Duration::from_secs(2) || Some(s.vm) != ui.selected)
                    .unwrap_or(true);
                if stale {
                    request_console_shot(&mut ui);
                }
            }
            // Snapshot list refresh every ~3 s while visible.
            if ui.is_open(App::Snapshots) {
                let stale = ui
                    .snap_cache
                    .as_ref()
                    .map(|(vm, _, _, at)| {
                        Some(*vm) != ui.selected || at.elapsed() >= Duration::from_secs(3)
                    })
                    .unwrap_or(true);
                if stale {
                    refresh_snapshots(&mut ui);
                    dirty = true;
                }
            }
            if !ui.message.is_empty() && ui.message_at.elapsed() >= Duration::from_secs(8) {
                ui.message.clear();
                dirty = true;
            }
            if (ui.is_open(App::Storage) && ui.storage_tab == 1)
                || (ui.is_open(App::Backup) && ui.ops_tab == 8)
                || ui.v013_busy
                || crate::migrate::job_status()
                    .map(|j| j.is_active())
                    .unwrap_or(false)
                || crate::migrate::replica_running()
            {
                dirty = true;
            }
        }
        let now_sec = crate::state::unix_now();
        if now_sec != last_clock_sec {
            last_clock_sec = now_sec;
            // Clock-only change: repaint just the taskbar below
            // instead of the full scene every second.
            clock_dirty = true;
        }
        if mouse_seen {
            let owner = click_owner(&ui, mouse.0, mouse.1);
            let hover = ui
                .buttons
                .iter()
                .rev()
                .find(|b| b.enabled && b.owner == owner && inside(mouse.0, mouse.1, b.rect))
                .map(|b| b.rect);
            if hover != last_hover {
                last_hover = hover;
                dirty = true;
            }
        }
        if ui.geom_dirty && last_geom_save.elapsed() >= Duration::from_millis(800) {
            save_windows(&ui.windows, ui.meters_on);
            ui.geom_dirty = false;
            last_geom_save = Instant::now();
        }

        // Gauge needles: sample 1s, damped motion between samples.
        // When only the cluster changed and no window/menu/dialog
        // covers it, repaint just its rectangle (dirty-rect blit)
        // instead of the whole scene. Fullscreen console: no
        // meters/clock repaint at all -- background work must
        // never disturb a display-main guest (v0.13.1).
        let meters_changed = !ui.console_fullscreen && ui.meters_on && ui.meters.tick();
        if meters_changed {
            last_meters_change = Instant::now();
        }
        if clock_dirty && !dirty && !ui.console_fullscreen {
            clock_dirty = false;
            let btn_len = ui.buttons.len();
            render_taskbar(&mut canvas, &snap, &mut ui, mouse, mouse_seen);
            ui.buttons.truncate(btn_len);
            let (sw, sh) = (canvas.w as i32, canvas.h as i32);
            changed_px_sum +=
                display.present(&canvas, Some((0, sh - TASKBAR_H, sw, TASKBAR_H))) as u64;
            cursor.note_present();
            frame_count += 1;
        } else if dirty || ui.console_fullscreen {
            clock_dirty = false;
        }
        if meters_changed && !dirty {
            if let Some((mx, my, mw, mh)) = meters_rect(ui.screen) {
                let covered = ui.start_open
                    || ui.confirm.is_some()
                    || ui.windows.iter().any(|win| {
                        !win.minimized
                            && win.rect.0 < mx + mw
                            && win.rect.0 + win.rect.2 > mx
                            && win.rect.1 < my + mh
                            && win.rect.1 + win.rect.3 > my
                    });
                // Meters-only repaint at ~15fps: needle motion
                // stays smooth, cluster cost quarters vs 33ms.
                if !covered && last_render.elapsed() >= Duration::from_millis(66) {
                    // Repaint desktop gradient under the panel, then
                    // the cluster, then blit only that rectangle.
                    let sh = canvas.h as i32;
                    for yy in my..(my + mh).min(sh) {
                        canvas.fill(mx, yy, mw, 1, gradient_row(sh, yy));
                    }
                    let t0 = Instant::now();
                    render_meters(&mut canvas, &ui);
                    let render_ms = t0.elapsed().as_secs_f32() * 1000.0;
                    let t1 = Instant::now();
                    changed_px_sum +=
                        display.present(&canvas, Some((mx, my, mw + 6, mh + 6))) as u64;
                    let present_ms = t1.elapsed().as_secs_f32() * 1000.0;
                    let ms = render_ms + present_ms;
                    ui.gui_frame_ms = ui.gui_frame_ms * 0.8 + ms * 0.2;
                    ui.gui_render_ms = ui.gui_render_ms * 0.8 + render_ms * 0.2;
                    ui.gui_present_ms = ui.gui_present_ms * 0.8 + present_ms * 0.2;
                    frame_count += 1;
                    frame_ms_sum += ms;
                    frame_ms_max = frame_ms_max.max(ms);
                    cursor.note_present();
                    last_render = Instant::now();
                }
            }
        }
        if dirty && last_render.elapsed() >= Duration::from_millis(16) {
            let t0 = Instant::now();
            // Frame path selection (v0.13.1): drag compositor,
            // fullscreen/partial console, else full scene.
            let mut present_rect: Option<Rect> = None;
            let mut hint_strip = false;
            let dragging = ui.drag.is_some() && mouse_down && !ui.console_fullscreen;
            if dragging && drag_cache.is_none() {
                drag_cache = capture_drag_cache(&mut canvas, &snap, &mut ui, mouse, mouse_seen);
            }
            let console_only = console_frame_pending
                && !dirty_before_console
                && !snap_changed_this_iter
                && ui.drag.is_none();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if dragging {
                    if let Some(cache) = &drag_cache {
                        if render_drag_frame(&mut canvas, &mut ui, cache) {
                            return;
                        }
                    }
                    render(&mut canvas, &snap, &mut ui, mouse, mouse_seen);
                } else if ui.console_fullscreen && console_only {
                    if render_console_fullscreen(&mut canvas, &snap, &mut ui, false) {
                        present_rect = ui.console_present_rect.or(ui.console_guest_rect);
                        hint_strip = true;
                    } else {
                        render(&mut canvas, &snap, &mut ui, mouse, mouse_seen);
                    }
                } else if console_only {
                    match render_console_partial(&mut canvas, &snap, &mut ui, mouse, mouse_seen)
                    {
                        Some(rect) => present_rect = Some(rect),
                        None => render(&mut canvas, &snap, &mut ui, mouse, mouse_seen),
                    }
                } else {
                    render(&mut canvas, &snap, &mut ui, mouse, mouse_seen);
                }
            }));
            if result.is_err() {
                crate::state::log_line("[gui] render panicked; contained");
                present_rect = None;
            }
            let render_ms = t0.elapsed().as_secs_f32() * 1000.0;
            let t1 = Instant::now();
            changed_px_sum += display.present(&canvas, present_rect) as u64;
            if hint_strip {
                let (sw, sh) = (canvas.w as i32, canvas.h as i32);
                changed_px_sum += display.present(&canvas, Some((0, sh - 48, sw, 48))) as u64;
            }
            let present_ms = t1.elapsed().as_secs_f32() * 1000.0;
            let ms = render_ms + present_ms;
            ui.gui_frame_ms = if ui.gui_frame_ms == 0.0 {
                ms
            } else {
                ui.gui_frame_ms * 0.8 + ms * 0.2
            };
            ui.gui_render_ms = ui.gui_render_ms * 0.8 + render_ms * 0.2;
            ui.gui_present_ms = ui.gui_present_ms * 0.8 + present_ms * 0.2;
            ui.display_label = display.label().to_string();
            frame_count += 1;
            frame_ms_sum += ms;
            frame_ms_max = frame_ms_max.max(ms);
            cursor.note_present();
            dirty = false;
            console_frame_pending = false;
            if ui.drag.is_none() {
                drag_cache = None;
            }
            last_render = Instant::now();
        }
        if stats_since.elapsed() >= Duration::from_secs(15) {
            let secs = stats_since.elapsed().as_secs_f32();
            ui.gui_fps = (frame_count as f32 / secs).round() as u32;
            if frame_count > 0 {
                let rss_mib = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|t| {
                        t.lines()
                            .find(|l| l.starts_with("VmRSS:"))
                            .and_then(|l| l.split_whitespace().nth(1))
                            .and_then(|v| v.parse::<u64>().ok())
                    })
                    .map(|kib| kib / 1024)
                    .unwrap_or(0);
                println!(
                    "[gui] frame avg {:.1}ms max {:.1}ms {} frames/{:.0}s ({}x{} scale {:.2} {} changed {}px/frame decode {:.1}ms) rss {}MiB",
                    frame_ms_sum / frame_count as f32,
                    frame_ms_max,
                    frame_count,
                    secs,
                    display.w(),
                    display.h(),
                    display.scale(),
                    display.label(),
                    changed_px_sum / frame_count as u64,
                    ui.console_decode_ms,
                    rss_mib
                );
            }
            frame_count = 0;
            frame_ms_sum = 0.0;
            frame_ms_max = 0.0;
            changed_px_sum = 0;
            stats_since = Instant::now();
        }
        let cursor_want = if mouse_seen && !(ui.console_fullscreen && ui.console_grabbed) {
            Some(mouse)
        } else {
            None
        };
        cursor.sync(&mut display, &canvas, cursor_want);
    }
    #[allow(unreachable_code)]
    {
        vt.restore();
        Ok(())
    }
}

fn drag_to(ui: &mut Ui, mouse: (i32, i32)) {
    let Some(drag) = &ui.drag else { return };
    let (app, dx, dy, resize) = (drag.app, drag.dx, drag.dy, drag.resize);
    let screen = ui.screen;
    if let Some(win) = ui.windows.iter_mut().find(|w| w.app == app) {
        if resize {
            win.rect.2 =
                (mouse.0 - dx - win.rect.0).clamp(480.min(screen.0.max(1)), screen.0.max(1));
            let avail_h = (screen.1 - TASKBAR_H).max(1);
            win.rect.3 = (mouse.1 - dy - win.rect.1).clamp(320.min(avail_h), avail_h);
            win.rect = clamp_rect(win.rect, screen);
        } else {
            win.rect.0 = mouse.0 - dx;
            win.rect.1 = mouse.1 - dy;
            win.rect = clamp_rect(win.rect, screen);
        }
    }
    if let Some(drag) = &mut ui.drag {
        drag.moved = true;
    }
    ui.geom_dirty = true;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(is_new: bool) -> Vec<String> {
        let def = crate::vm::new_default(101, "vm101");
        build_rows(&def, is_new)
            .iter()
            .filter_map(|r| match r {
                Row::Field { label, .. } => Some(label.clone()),
                Row::Section(_) => None,
            })
            .collect()
    }

    #[test]
    fn ui_scale_and_meters_at_real_resolutions() {
        // Logical height is fb_h*4/3 (clamped 640..960) at low
        // resolutions so the blit stays near-native (800x600 ->
        // 1067x800 @75%, not 1280x960 @62%); gauges everywhere.
        for (fw, fh) in [
            (640, 480),
            (800, 600),
            (1024, 768),
            (1280, 800),
            (1366, 768),
            (1920, 1080),
            (2560, 1440),
        ] {
            let (lw, lh) = logical_size(fw, fh);
            assert!((620..=1200).contains(&lh), "{fw}x{fh} logical {lw}x{lh}");
            assert!(lw >= 850, "{fw}x{fh} logical {lw}x{lh}");
            if fh <= 720 {
                assert!(
                    ui_scale(fw, fh) >= 0.7,
                    "{fw}x{fh} scale {}",
                    ui_scale(fw, fh)
                );
            }
            let (mx, my, mw, mh) = meters_rect((lw, lh)).expect("gauges visible");
            assert!(mx >= 0 && mx + mw <= lw, "{fw}x{fh} meters x");
            assert!(my >= 0 && my + mh <= lh - TASKBAR_H, "{fw}x{fh} meters y");
            // Effective text height stays in a sane band.
            let text_px = 20.0 * ui_scale(fw, fh);
            assert!((9.0..=27.0).contains(&text_px), "{fw}x{fh} text {text_px}");
        }
        // Native 1:1 for common real-hardware modes (v0.5.8:
        // scaled bilinear full-frame blit made the GUI heavy).
        for (fw, fh) in [(1024, 768), (1280, 800), (1366, 768), (1920, 1080)] {
            assert_eq!(ui_scale(fw, fh), 1.0, "{fw}x{fh}");
            assert_eq!(logical_size(fw, fh), (fw, fh), "{fw}x{fh}");
        }
        assert!(ui_scale(800, 600) < 1.0);
        assert!(ui_scale(2560, 1440) > 1.0);
        // Compact cluster on a narrow logical screen, hidden
        // only when truly tiny.
        assert!(meters_rect((760, 700)).is_some());
        assert!(meters_rect((500, 700)).is_none());
        assert!(meters_rect((1280, 420)).is_none());
    }

    #[test]
    fn small_screen_geometry_and_parse() {
        // 640x480: window fully reachable, start menu fits.
        let r = clamp_rect((500, 400, 780, 540), (640, 480));
        assert!(r.0 >= 0 && r.0 + r.2 <= 640, "{r:?}");
        assert!(r.1 >= 0 && r.1 + r.3 <= 480 - TASKBAR_H, "{r:?}");
        let (menu, item_h) = start_menu_rect((640, 480));
        assert!(
            menu.1 >= 0 && menu.1 + menu.3 <= 480 - TASKBAR_H,
            "{menu:?}"
        );
        assert!(item_h >= 24);
        let (menu, _) = start_menu_rect((800, 600));
        assert!(menu.1 + menu.3 <= 600 - TASKBAR_H);
        // Strict geometry parse: malformed lines skipped whole.
        let text = "host=10,10,700,500,0,0\nvms=bad,10,700,500,0,0\nlog=10,10,700\nabout=10,10,700,500,2,0\n";
        let wins = parse_windows(text, (1280, 800));
        assert_eq!(wins.len(), 1);
        assert_eq!(wins[0].app, App::Host);
        // Directional step from out-of-range values.
        assert_eq!(step(300000, -1, 256, 64, 262144), 299744);
        assert_eq!(step(32, 1, 256, 64, 262144), 288);
        assert_eq!(step(262144, 1, 256, 64, 262144), 262144);
        // BMP top-down (negative height).
        let mut bmp = vec![0u8; 54 + 8];
        bmp[0] = b'B';
        bmp[1] = b'M';
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-2i32).to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
        bmp[54] = 30;
        bmp[55] = 20;
        bmp[56] = 10; // top row BGR
        bmp[58] = 3;
        bmp[59] = 2;
        bmp[60] = 1; // bottom row
        let (w, h, px) = decode_bmp(&bmp).unwrap();
        assert_eq!((w, h), (1, 2));
        assert_eq!(px[0], 0x0a141e);
        assert_eq!(px[1], 0x010203);
    }

    #[test]
    fn present_diff_only_touches_changed_rows() {
        // Fake framebuffer over a leaked buffer (32bpp standard).
        let (w, h) = (64usize, 48usize);
        let buf: &'static mut [u32] = Box::leak(vec![0u32; w * h].into_boxed_slice());
        let mut fb = Surface {
            _file: Some(std::fs::File::open("/dev/null").unwrap()),
            ptr: buf.as_mut_ptr() as *mut u8,
            map_len: w * h * 4,
            w,
            h,
            stride: w * 4,
            bpp: 32,
            red: (16, 8),
            green: (8, 8),
            blue: (0, 8),
            scale: 1.0,
        };
        let mut canvas = Canvas::new(w, h);
        canvas.fill(0, 0, w as i32, h as i32, 0x112233);
        let mut prev: Vec<u32> = Vec::new();
        let changed = fb.present_diff(&canvas, &mut prev, None);
        assert_eq!(changed, w * h);
        assert!(buf.iter().all(|&px| px == 0x112233));
        // Idle frame: nothing changes, nothing is presented.
        assert_eq!(fb.present_diff(&canvas, &mut prev, None), 0);
        // One small rect changes: only its span is presented.
        canvas.fill(10, 20, 5, 3, 0xaabbcc);
        assert_eq!(fb.present_diff(&canvas, &mut prev, None), 15);
        assert_eq!(buf[20 * w + 10], 0xaabbcc);
        assert_eq!(buf[20 * w + 9], 0x112233);
        std::mem::forget(fb); // do not munmap the leaked buffer
    }

    #[test]
    fn cursor_leaves_no_garbage_across_diff_presents() {
        // Regression (v0.5.9): diff presenting only rewrites
        // changed scene spans, so a present does not necessarily
        // erase the cursor. Forgetting the old cursor position
        // after a present left cursor-shaped garbage behind on
        // the next move. Simulate the main loop (present ->
        // note_present -> sync, fast moves, partial meters-style
        // presents, scene changes crossing the cursor) at
        // native/down/up scales and require the framebuffer to
        // end up pixel-identical to a fresh present + one cursor.
        fn fake_fb(w: usize, h: usize, scale: f32) -> (Surface, &'static mut [u32]) {
            let buf: &'static mut [u32] = Box::leak(vec![0u32; w * h].into_boxed_slice());
            let fb = Surface {
                _file: Some(std::fs::File::open("/dev/null").unwrap()),
                ptr: buf.as_mut_ptr() as *mut u8,
                map_len: w * h * 4,
                w,
                h,
                stride: w * 4,
                bpp: 32,
                red: (16, 8),
                green: (8, 8),
                blue: (0, 8),
                scale,
            };
            (fb, buf)
        }
        for (scale, fw, fh) in [
            (1.0f32, 160usize, 120usize),
            (0.75, 120, 90),
            (1.2, 192, 144),
        ] {
            let (lw, lh) = (160usize, 120usize);
            let mut canvas = Canvas::new(lw, lh);
            for y in 0..lh {
                for x in 0..lw {
                    canvas.px[y * lw + x] = ((((x * 37 + y * 91) % 251) << 16)
                        | (((x * 17 + y * 53) % 241) << 8)
                        | 0x40) as u32;
                }
            }
            let (fb, buf) = fake_fb(fw, fh, scale);
            let mut display = Display {
                kind: DisplayKind::Fb(fb),
                prevs: [Vec::new(), Vec::new()],
                back: 0,
                drm_last_rect: None,
                drm_cursor_rect: None,
            };
            let mut cursor = CursorState::default();
            // Initial present + cursor.
            display.present(&canvas, None);
            cursor.note_present();
            cursor.sync(&mut display, &canvas, Some((20, 20)));
            // Scene change far from the cursor (clock tick): the
            // diff present does not touch the cursor rectangle.
            // Moving now is the exact garbage case.
            canvas.fill(130, 5, 20, 8, 0x223344);
            display.present(&canvas, None);
            cursor.note_present();
            cursor.sync(&mut display, &canvas, Some((60, 50)));
            // Scene change crossing the cursor (half-erases it),
            // pointer stays put: sync must restore + redraw.
            canvas.fill(55, 45, 30, 30, 0x445566);
            display.present(&canvas, None);
            cursor.note_present();
            cursor.sync(&mut display, &canvas, Some((60, 50)));
            // Meters-style partial present elsewhere, then a fast
            // sweep across windows/meters/console areas and to
            // the bottom-right edge.
            canvas.fill(100, 80, 40, 30, 0x667788);
            display.present(&canvas, Some((100, 80, 46, 36)));
            cursor.note_present();
            let mut last = (60, 50);
            for i in 0..40 {
                last = (10 + i * 3, 100 - i * 2);
                cursor.sync(&mut display, &canvas, Some(last));
            }
            last = (lw as i32 - 3, lh as i32 - 3);
            cursor.sync(&mut display, &canvas, Some(last));
            // Reference: fresh present of the same canvas + the
            // cursor drawn once at the final position.
            let (mut fb2, buf2) = fake_fb(fw, fh, scale);
            let mut prev2: Vec<u32> = Vec::new();
            fb2.present_diff(&canvas, &mut prev2, None);
            fb2.update_cursor(&canvas, None, Some(last), 1.0);
            let diffs: Vec<(usize, usize, u32, u32)> = buf
                .iter()
                .zip(buf2.iter())
                .enumerate()
                .filter(|(_, (a, b))| a != b)
                .map(|(i, (a, b))| (i % fw, i / fw, *a, *b))
                .collect();
            assert!(
                diffs.is_empty(),
                "cursor garbage at scale {scale}: {} px, first {:?}",
                diffs.len(),
                &diffs[..diffs.len().min(8)]
            );
            std::mem::forget(display);
            std::mem::forget(fb2);
        }
    }

    #[test]
    fn meter_parsers_and_math() {
        let stat = "cpu  100 0 100 800 50 0 0 0 0 0\ncpu0 50 0 50 400 25 0 0 0 0 0\ncpu1 50 0 50 400 25 0 0 0 0 0\nintr 123\n";
        let cpus = parse_proc_stat(stat);
        assert_eq!(cpus.len(), 3);
        assert_eq!(cpus[0].total, 1050);
        assert_eq!(cpus[0].iowait, 50);
        let prev = CpuTimes {
            total: 1000,
            idle: 800,
            iowait: 40,
        };
        let cur = CpuTimes {
            total: 2000,
            idle: 1400,
            iowait: 140,
        };
        let (busy, iowait) = cpu_percents(&prev, &cur);
        assert!((busy - 40.0).abs() < 0.01, "{busy}");
        assert!((iowait - 10.0).abs() < 0.01, "{iowait}");
        let mem = "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\nSwapTotal:       2097152 kB\nSwapFree:        1048576 kB\n";
        assert_eq!(parse_meminfo(mem), (16384000, 8192000, 2097152, 1048576));
        assert_eq!(
            parse_pressure_io("some avg10=3.25 avg60=1.00 avg300=0.50 total=123\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
            Some(3.25)
        );
        assert_eq!(parse_pressure_io(""), None);
        let disks = "   8       0 sda 100 0 800 10 200 0 1600 20 0 30 40\n   8       1 sda1 90 0 700 9 190 0 1500 19 0 29 39\n 259       0 nvme0n1 100 0 800 10 200 0 1600 20 0 30 40\n 259       1 nvme0n1p1 90 0 700 9 190 0 1500 19 0 29 39\n   7       0 loop0 1 0 8 0 0 0 0 0 0 0 0\n";
        assert_eq!(parse_diskstats(disks), (1600, 3200));
        // Gauge sweep geometry: 0 lower-left, 50% top, 100% lower-right.
        let (x0, y0) = gauge_point(100, 100, 80.0, 0.0);
        let (x1, y1) = gauge_point(100, 100, 80.0, 0.5);
        let (x2, y2) = gauge_point(100, 100, 80.0, 1.0);
        assert!(x0 < 100 && y0 > 100, "{x0},{y0}");
        assert_eq!((x1, y1), (100, 20));
        assert!(x2 > 100 && y2 > 100, "{x2},{y2}");
    }

    #[test]
    fn editor_row_order_is_deterministic() {
        assert_eq!(
            labels(false),
            [
                "VM名",
                "ゲストOS",
                "アーキテクチャ",
                "FM TOWNS ROM",
                "CPUソケット",
                "コア/ソケット",
                "スレッド/コア",
                "CPUモデル",
                "マシンタイプ",
                "ゲスト内仮想化 (VT-x/AMD-V)",
                "Hyper-V拡張 (hv_*)",
                "メモリ",
                "バルーン",
                "ディスク1 容量",
                "ディスク1 バス",
                "ディスク1 キャッシュ",
                "ディスク1 TRIM (discard)",
                "ディスク1 ブートディスク",
                "ディスク1 接続イメージ (.img等)",
                "ディスク1 イメージの扱い",
                "ディスク1 読み取り専用で接続",
                "ディスク追加",
                "ディスク削除（最後）",
                "CD/DVD1 イメージ",
                "CD/DVD2 イメージ",
                "NIC1 モデル",
                "NIC1 MACアドレス",
                "NIC1 接続",
                "NIC1 接続方式",
                "NIC1 ブリッジ名",
                "NIC1 VLAN ID (0=なし)",
                "NIC1 ポート転送",
                "NIC追加",
                "NIC削除（最後）",
                "ビデオ",
                "VRAM",
                "VNC",
                "外部VNCを許可 (LAN)",
                "外部VNCの待ち受け",
                "外部VNCパスワード (4-8文字)",
                "ストレージプール",
                "SPICEコンソール",
                "外部SPICEを許可 (LAN)",
                "SPICEパスワード (8-32文字)",
                "移行済みマーク",
                "サウンド",
                "USB",
                "RTC",
                "HPET",
                "出力先",
                "ALSAデバイス",
                "シリアル追加",
                "シリアル削除（最後）",
                "フロッピー追加",
                "フロッピー削除（最後）",
                "USBデバイス",
                "PCI1 デバイス",
                "PCI1 ROMファイル",
                "PCI1 x-vga (BIOSのみ)",
                "PCI2 デバイス",
                "PCI2 ROMファイル",
                "PCI2 x-vga (BIOSのみ)",
                "PCI3 デバイス",
                "PCI3 ROMファイル",
                "PCI3 x-vga (BIOSのみ)",
                "PCI4 デバイス",
                "PCI4 ROMファイル",
                "PCI4 x-vga (BIOSのみ)",
                "IOMMUグループ不完全を承知",
                "カーネル (-kernel)",
                "initrd (-initrd)",
                "カーネル引数 (-append)",
                "icount（速度調整・TCG）",
                "パラレルポート LPT1",
                "ファームウェア",
                "起動順",
                "ブートメニュー",
                "ブート遅延",
                "Secure Boot",
                "TPM",
                "FWルール追加",
                "自動起動",
                "自動起動順序",
                "自動起動遅延",
                "TokiOS向け低遅延プリセット",
                "低遅延プロファイル",
                "CPUピン留め",
                "スケジューリング",
                "メモリ事前確保+ロック",
                "Hugepages",
                "専用IOThread",
                "ディスクAIO",
                "vhost-net希望（ブリッジ+KVM）",
                "ウォッチドッグ（クラッシュ時自動再起動）",
                "最大再起動回数",
                "再起動間隔（2倍ずつ）",
                "ヘルスチェック",
                "ヘルスチェックTCPポート",
                "Wake-on-LANで起動",
                "備考",
                "保存",
                "キャンセル",
            ]
        );
        assert_eq!(labels(true)[0], "VM ID");
        assert_eq!(labels(true)[1], "VM名");
    }

    #[test]
    fn text_entry_keymap() {
        assert_eq!(key_char(30, false, false), Some('a'));
        assert_eq!(key_char(30, true, false), Some('A'));
        assert_eq!(key_char(30, false, true), Some('A'));
        assert_eq!(key_char(39, true, false), Some(':')); // MAC / forwards
        assert_eq!(key_char(12, false, false), Some('-'));
        assert_eq!(key_char(51, false, false), Some(','));
        assert_eq!(key_char(52, false, false), Some('.'));
        assert_eq!(key_char(53, false, false), Some('/'));
        assert_eq!(key_char(57, false, false), Some(' '));
        assert_eq!(key_char(103, false, false), None); // Up arrow
    }

    #[test]
    fn wrap_px_wraps_japanese_by_width() {
        let lines = wrap_px("あいうえおかきくけこ", 48, 4);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|l| text_width(l, 1) <= 48));
        assert_eq!(wrap_px("短い", 400, 2), ["短い"]);
        assert_eq!(wrap_px("a\nb", 400, 4), ["a", "b"]);
        assert!(wrap_px(&"あ".repeat(100), 48, 2).len() <= 2);
    }

    #[test]
    fn cycle_wraps_and_recovers_unknown() {
        assert_eq!(cycle(&FIRMWARES, "bios", 1), "uefi");
        assert_eq!(cycle(&FIRMWARES, "bios", -1), "uefi");
        assert_eq!(cycle(&FIRMWARES, "uefi", 1), "bios");
        assert_eq!(cycle(&FIRMWARES, "unknown", 1), "bios");
        assert_eq!(cycle(&FIRMWARES, "unknown", -1), "uefi");
    }

    #[test]
    fn window_geometry_roundtrip() {
        let wins = vec![
            Win {
                app: App::Host,
                rect: (150, 36, 780, 470),
                restore: (150, 36, 780, 470),
                minimized: false,
                maximized: false,
            },
            Win {
                app: App::Vms,
                rect: (0, 0, 1280, 756),
                restore: (360, 170, 850, 540),
                minimized: true,
                maximized: true,
            },
        ];
        let text = serialize_windows(&wins, true);
        let back = parse_windows(&text, (1280, 800));
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].app, App::Host);
        assert_eq!(back[0].rect, (150, 36, 780, 470));
        assert_eq!(back[1].app, App::Vms);
        assert!(back[1].minimized && back[1].maximized);
        // Garbage lines are skipped, sizes clamped.
        let back = parse_windows("nonsense\nlog=10,10,10,10,0,0\n", (1280, 800));
        assert_eq!(back.len(), 1);
        assert!(back[0].rect.2 >= 420 && back[0].rect.3 >= 300);
    }

    #[test]
    fn v013_pool_form_and_labels() {
        assert!(VIDEO_MODELS.contains(&"qxl"));
        assert!(FormField::PeerToken.masked());
        assert!(!FormField::PoolConfirm.masked());
        assert_eq!(FormField::PeerToken.next(), FormField::PeerId);
        assert_eq!(migration_phase_label("migrating"), "転送中");
        let mut ui = Ui::new((1280, 800), (1280, 800), 1.0);
        ui.pool_form_id = "gui-test-pool".into();
        ui.pool_form_members = vec!["sdz".into()];
        // Typed confirmation must match exactly.
        ui.pool_form_confirm = "FORMAT other".into();
        assert!(pool_create_def(&ui).is_err());
        ui.pool_form_confirm = "FORMAT gui-test-pool".into();
        let def = pool_create_def(&ui).unwrap();
        assert_eq!(def.name, "gui-test-pool");
        assert_eq!(def.kind, "single");
        // Mirror needs two disks.
        ui.pool_form_kind = "mirror".into();
        assert!(pool_create_def(&ui).is_err());
        ui.pool_form_members.push("sdy".into());
        assert!(pool_create_def(&ui).is_ok());
        // Add-device needs a selected extra pool + one disk.
        assert!(pool_add_target(&ui).is_err());
    }
    // ---- GUI frame bench (ignored; run with --ignored --nocapture) ----
    #[test]
    fn scale_blit_dirty_matches_full() {
        // v0.13.1: dirty-span scale_blit must produce exactly
        // the full-blit pixels inside the span and leave the
        // rest untouched (console partial/fullscreen path).
        for (gw, gh, dw, dh) in [(1920usize, 1080usize, 1888i32, 884i32), (800, 600, 1888, 884), (1280, 720, 1280, 720)] {
            let src: Vec<u32> = (0..gw * gh).map(|i| (i as u32).wrapping_mul(2654435761) >> 8).collect();
            let mut full = Canvas::new(1920, 1080);
            full.px.iter_mut().for_each(|p| *p = 0x101418);
            full.scale_blit(&src, gw, gh, (16, 80, dw, dh), None);
            let mut partial = Canvas::new(1920, 1080);
            partial.px.iter_mut().for_each(|p| *p = 0x101418);
            // Pre-fill partial with full result, change source
            // in a dirty region, blit only that region.
            partial.px.copy_from_slice(&full.px);
            let mut src2 = src.clone();
            for y in 100..300 {
                for x in 200..520 {
                    if x < gw && y < gh {
                        src2[y * gw + x] = 0xabcdef;
                    }
                }
            }
            partial.scale_blit(&src2, gw, gh, (16, 80, dw, dh), Some((200, 100, 320, 200)));
            let mut expect = Canvas::new(1920, 1080);
            expect.px.iter_mut().for_each(|p| *p = 0x101418);
            expect.scale_blit(&src2, gw, gh, (16, 80, dw, dh), None);
            // Inside the mapped dirty span (+2px pad) partial
            // must equal expect; outside it must equal the old
            // full frame.
            let dx0 = 16 + 200 * dw / gw as i32 - 2;
            let dy0 = 80 + 100 * dh / gh as i32 - 2;
            let dx1 = 16 + 520 * dw / gw as i32 + 2;
            let dy1 = 80 + 300 * dh / gh as i32 + 2;
            for y in 0..1080i32 {
                for x in 0..1920i32 {
                    let i = y as usize * 1920 + x as usize;
                    if x >= dx0 && x < dx1 && y >= dy0 && y < dy1 {
                        assert_eq!(partial.px[i], expect.px[i], "inside dirty {gw}x{gh} at {x},{y}");
                    } else if x >= dx0 + 4 && x < dx1 - 4 && y >= dy0 + 4 && y < dy1 - 4 {
                        unreachable!()
                    }
                }
            }
            // Far outside: unchanged from previous frame.
            assert_eq!(partial.px[90 * 1920 + 20], full.px[90 * 1920 + 20]);
        }
    }

    #[test]
    fn gauge_face_cache_matches_direct() {
        // Cached face + needle/hub must equal the uncached
        // composition (face drawn direct + needle + hub).
        for (r, label, dimmed) in [(94, "CPU", false), (62, "SWAP", true), (52, "IO PSI", false)] {
            let mut a = Canvas::new(320, 320);
            a.px.iter_mut().for_each(|p| *p = 0x23303a);
            draw_gauge(&mut a, 160, 160, r, 0.42, label, dimmed);
            let mut b = Canvas::new(320, 320);
            b.px.iter_mut().for_each(|p| *p = 0x23303a);
            draw_gauge_face(&mut b, 160, 160, r, label, dimmed);
            let (tx, ty) = gauge_point(160, 160, (r as f32 * 0.83) as f32, 0.42);
            let (bx, by) = gauge_point(160, 160, -(r as f32 * 0.22), 0.42);
            b.line(bx, by, tx, ty, 3, 0xe8_9c_2e);
            b.disc(160, 160, (r / 10).clamp(5, 9), 0x8d_99_a5);
            b.disc(160, 160, (r / 22).clamp(2, 4), 0x2b_36_42);
            assert_eq!(a.px, b.px, "gauge r={r} label={label}");
        }
    }

    #[test]
    fn gradient_cache_matches_rows() {
        let mut c = Canvas::new(640, 480);
        desktop_gradient(&mut c);
        for y in 0..480i32 {
            assert_eq!(c.px[y as usize * 640], gradient_row(480, y));
            assert_eq!(c.px[y as usize * 640 + 639], gradient_row(480, y));
        }
    }

    #[test]
    fn fullscreen_guest_rect_keeps_aspect() {
        assert_eq!(fullscreen_guest_rect((1920, 1080), 1920, 1080), (0, 0, 1920, 1080));
        let r = fullscreen_guest_rect((1920, 1080), 800, 600);
        assert_eq!(r.3, 1080);
        assert_eq!(r.2, 1440);
        assert_eq!(r.0, 240);
        let r = fullscreen_guest_rect((1280, 800), 1920, 1080);
        assert_eq!(r.2, 1280);
        assert!(r.3 <= 800 && r.1 >= 0);
    }

    #[test]
    fn drm_uapi_constants() {
        // Verified against kernel UAPI headers (drm.h/drm_mode.h)
        // with a C program printing the ioctl numbers/sizes.
        assert_eq!(DRM_IOCTL_SET_MASTER, 0x641e);
        assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xc040_64a0);
        assert_eq!(DRM_IOCTL_MODE_SETCRTC, 0xc068_64a2);
        assert_eq!(DRM_IOCTL_MODE_CURSOR, 0xc01c_64a3);
        assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xc050_64a7);
        assert_eq!(DRM_IOCTL_MODE_PAGE_FLIP, 0xc018_64b0);
        assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB, 0xc020_64b2);
        assert_eq!(DRM_IOCTL_MODE_MAP_DUMB, 0xc010_64b3);
        assert_eq!(DRM_IOCTL_MODE_ADDFB2, 0xc068_64b8);
        assert_eq!(DRM_FORMAT_XRGB8888, 0x3432_5258);
        assert_eq!(DRM_FORMAT_ARGB8888, 0x3432_5241);
    }

    #[test]
    fn drag_compositor_matches_full_render() {
        // Drag frame (base + sprite) must match a full scene
        // render with the window at the dragged position,
        // except hover states (mouse parked on the title bar
        // in both) -- compare with mouse unseen.
        let snap = bench_snap();
        let mut ui = Ui::new((1280, 800), (1280, 800), 1.0);
        ui.windows = vec![
            Win { app: App::Vms, rect: (120, 90, 700, 500), restore: (120, 90, 700, 500), minimized: false, maximized: false },
            Win { app: App::Host, rect: (300, 160, 700, 500), restore: (300, 160, 700, 500), minimized: false, maximized: false },
        ];
        ui.selected = Some(101);
        ui.meters_on = true;
        ui.drag = Some(Drag {
            app: App::Host,
            dx: 100,
            dy: 10,
            resize: false,
            moved: false,
            start_rect: (300, 160, 700, 500),
        });
        let mut canvas = Canvas::new(1280, 800);
        render(&mut canvas, &snap, &mut ui, (0, 0), false);
        let cache = capture_drag_cache(&mut canvas, &snap, &mut ui, (0, 0), false)
            .expect("drag cache");
        ui.windows[1].rect.0 = 380;
        ui.windows[1].rect.1 = 210;
        let mut dragged = Canvas::new(1280, 800);
        dragged.px.copy_from_slice(&canvas.px);
        assert!(render_drag_frame(&mut dragged, &mut ui, &cache));
        let mut expect = Canvas::new(1280, 800);
        render(&mut expect, &snap, &mut ui, (0, 0), false);
        let diffs = dragged
            .px
            .iter()
            .zip(expect.px.iter())
            .filter(|(a, b)| a != b)
            .count();
        if diffs > 0 {
            let mut bb = (i32::MAX, i32::MAX, 0i32, 0i32);
            for (i, (a, b)) in dragged.px.iter().zip(expect.px.iter()).enumerate() {
                if a != b {
                    let (x, y) = ((i % 1280) as i32, (i / 1280) as i32);
                    bb.0 = bb.0.min(x); bb.1 = bb.1.min(y);
                    bb.2 = bb.2.max(x); bb.3 = bb.3.max(y);
                }
            }
            println!("drag diff bbox {bb:?}");
        }
        // Live values inside the Host window (load/uptime)
        // legitimately differ between the two renders; the
        // compositor itself must match everywhere else.
        assert!(diffs < 200, "drag compositor differs in {diffs}px");
    }

    fn bench_snap() -> Snap {
        let mut def = crate::vm::new_default(101, "bench-vm");
        def.vnc_enabled = true;
        Snap {
            statuses: vec![crate::vm::VmStatus {
                def,
                running: true,
                pid: Some(1),
                started: 0,
                accel: "kvm".into(),
                disk_actual_bytes: 0,
                pinned_cores: Vec::new(),
                vnc_bind: String::new(),
                serial_ptys: Vec::new(),
            }],
            host: crate::vm::HostInfo::default(),
            ip: "10.0.2.15".into(),
            pin: "000000".into(),
            slot: "a".into(),
            fingerprint: String::new(),
            disks: Vec::new(),
            install: crate::installer::status(),
            update: crate::update::status_cached(),
            log: Vec::new(),
        }
    }

    fn bench_live(w: usize, h: usize) -> LiveConsole {
        let (tx, _rx) = channel::<LiveCmd>();
        let (_tx2, rx) = channel::<LiveMsg>();
        LiveConsole {
            vm: 101,
            tx,
            rx,
            w,
            h,
            px: vec![0; w * h],
            status: String::new(),
            frames: 0,
            fps: 60,
            fps_count: 0,
            fps_since: Instant::now(),
            dead: false,
            retry_at: Instant::now(),
        }
    }

    fn bench_guest_frame(w: usize, h: usize, shift: usize) -> Vec<u32> {
        // Scrolling gradient + blocks: every pixel changes per frame
        // (worst-case animated guest, e.g. full-screen scroll).
        let mut px = vec![0u32; w * h];
        for y in 0..h {
            for x in 0..w {
                let sx = x + shift * 7;
                let sy = y + shift * 3;
                px[y * w + x] = ((((sx ^ sy) & 0xff) as u32) << 16)
                    | ((((sx / 16 + sy / 16) & 0xff) as u32) << 8)
                    | ((sx & 0xff) as u32);
            }
        }
        px
    }

    fn bench_fake_fb(w: usize, h: usize) -> (Surface, &'static mut [u32]) {
        let buf: &'static mut [u32] = Box::leak(vec![0u32; w * h].into_boxed_slice());
        let fb = Surface {
            _file: Some(std::fs::File::open("/dev/null").unwrap()),
            ptr: buf.as_mut_ptr() as *mut u8,
            map_len: w * h * 4,
            w,
            h,
            stride: w * 4,
            bpp: 32,
            red: (16, 8),
            green: (8, 8),
            blue: (0, 8),
            scale: 1.0,
        };
        (fb, buf)
    }

    fn bench_display(w: usize, h: usize) -> Display {
        let (fb, _buf) = bench_fake_fb(w, h);
        Display {
            kind: DisplayKind::Fb(fb),
            prevs: [Vec::new(), Vec::new()],
            back: 0,
            drm_last_rect: None,
            drm_cursor_rect: None,
        }
    }

    #[test]
    #[ignore]
    fn bench_gui_frames() {
        let (sw, sh) = (1920usize, 1080usize);
        let snap = bench_snap();
        let n = 120;
        // A: console maximized, animated guest, partial path
        // (render_console_partial + present window rect).
        for (gw, gh, label) in [
            (1920usize, 1080usize, "console-max-partial guest1920x1080"),
            (1280, 720, "console-max-partial guest1280x720"),
            (800, 600, "console-max-partial guest800x600"),
        ] {
            let mut ui = Ui::new((sw as i32, sh as i32), (sw as i32, sh as i32), 1.0);
            ui.windows = vec![Win {
                app: App::Console,
                rect: (0, 0, sw as i32, sh as i32 - TASKBAR_H),
                restore: (100, 60, 1100, 760),
                minimized: false,
                maximized: true,
            }];
            ui.selected = Some(101);
            ui.meters_on = true;
            let frames: Vec<Vec<u32>> = (0..4).map(|i| bench_guest_frame(gw, gh, i)).collect();
            ui.live = Some(bench_live(gw, gh));
            let mut canvas = Canvas::new(sw, sh);
            let mut display = bench_display(sw, sh);
            ui.live.as_mut().unwrap().px.copy_from_slice(&frames[0]);
            render(&mut canvas, &snap, &mut ui, (960, 540), true);
            display.present(&canvas, None);
            let (mut render_ms, mut present_ms, mut changed) = (0f64, 0f64, 0usize);
            for i in 0..n {
                ui.live.as_mut().unwrap().px.copy_from_slice(&frames[i % 4]);
                ui.console_dirty = Some((0, 0, gw as i32, gh as i32));
                let t = Instant::now();
                let rect = render_console_partial(&mut canvas, &snap, &mut ui, (960, 540), true);
                render_ms += t.elapsed().as_secs_f64() * 1000.0;
                let t = Instant::now();
                changed += display.present(&canvas, rect);
                present_ms += t.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "BENCH {label}: render {:.2}ms present {:.2}ms total {:.2}ms ({:.0}fps) changed {:.0}px/frame",
                render_ms / n as f64,
                present_ms / n as f64,
                (render_ms + present_ms) / n as f64,
                1000.0 / ((render_ms + present_ms) / n as f64),
                changed as f64 / n as f64
            );
            std::mem::forget(display);
        }
        // B: console fullscreen, animated guest, dirty-span path.
        for (gw, gh, label) in [
            (1920usize, 1080usize, "console-fullscreen guest1920x1080"),
            (1280, 720, "console-fullscreen guest1280x720"),
            (800, 600, "console-fullscreen guest800x600"),
        ] {
            let mut ui = Ui::new((sw as i32, sh as i32), (sw as i32, sh as i32), 1.0);
            ui.windows = vec![Win {
                app: App::Console,
                rect: (0, 0, sw as i32, sh as i32 - TASKBAR_H),
                restore: (100, 60, 1100, 760),
                minimized: false,
                maximized: true,
            }];
            ui.selected = Some(101);
            ui.console_fullscreen = true;
            ui.console_grabbed = true;
            let frames: Vec<Vec<u32>> = (0..4).map(|i| bench_guest_frame(gw, gh, i)).collect();
            ui.live = Some(bench_live(gw, gh));
            let mut canvas = Canvas::new(sw, sh);
            let mut display = bench_display(sw, sh);
            ui.live.as_mut().unwrap().px.copy_from_slice(&frames[0]);
            render(&mut canvas, &snap, &mut ui, (960, 540), true);
            display.present(&canvas, None);
            let (mut render_ms, mut present_ms, mut changed) = (0f64, 0f64, 0usize);
            for i in 0..n {
                ui.live.as_mut().unwrap().px.copy_from_slice(&frames[i % 4]);
                ui.console_dirty = Some((0, 0, gw as i32, gh as i32));
                let t = Instant::now();
                render_console_fullscreen(&mut canvas, &snap, &mut ui, false);
                render_ms += t.elapsed().as_secs_f64() * 1000.0;
                let t = Instant::now();
                changed += display.present(&canvas, ui.console_guest_rect);
                present_ms += t.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "BENCH {label}: render {:.2}ms present {:.2}ms total {:.2}ms ({:.0}fps) changed {:.0}px/frame",
                render_ms / n as f64,
                present_ms / n as f64,
                (render_ms + present_ms) / n as f64,
                1000.0 / ((render_ms + present_ms) / n as f64),
                changed as f64 / n as f64
            );
            std::mem::forget(display);
        }
        // C: small dirty rect (e.g. one window / cursor blink in
        // a 320x200 guest region), fullscreen 1920x1080 guest.
        {
            let (gw, gh) = (1920usize, 1080usize);
            let mut ui = Ui::new((sw as i32, sh as i32), (sw as i32, sh as i32), 1.0);
            ui.windows = vec![Win {
                app: App::Console,
                rect: (0, 0, sw as i32, sh as i32 - TASKBAR_H),
                restore: (100, 60, 1100, 760),
                minimized: false,
                maximized: true,
            }];
            ui.selected = Some(101);
            ui.console_fullscreen = true;
            ui.console_grabbed = true;
            let frames: Vec<Vec<u32>> = (0..4).map(|i| bench_guest_frame(gw, gh, i)).collect();
            ui.live = Some(bench_live(gw, gh));
            let mut canvas = Canvas::new(sw, sh);
            let mut display = bench_display(sw, sh);
            ui.live.as_mut().unwrap().px.copy_from_slice(&frames[0]);
            render(&mut canvas, &snap, &mut ui, (960, 540), true);
            display.present(&canvas, None);
            let (mut render_ms, mut present_ms, mut changed) = (0f64, 0f64, 0usize);
            for i in 0..n {
                ui.live.as_mut().unwrap().px.copy_from_slice(&frames[i % 4]);
                ui.console_dirty = Some((800, 400, 320, 200));
                let t = Instant::now();
                render_console_fullscreen(&mut canvas, &snap, &mut ui, false);
                render_ms += t.elapsed().as_secs_f64() * 1000.0;
                let t = Instant::now();
                changed += display.present(&canvas, ui.console_present_rect);
                present_ms += t.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "BENCH console-fullscreen small-dirty320x200: render {:.3}ms present {:.3}ms total {:.3}ms changed {:.0}px/frame",
                render_ms / n as f64,
                present_ms / n as f64,
                (render_ms + present_ms) / n as f64,
                changed as f64 / n as f64
            );
            std::mem::forget(display);
        }
        // D: window drag compositor over desktop+meters.
        {
            let mut ui = Ui::new((sw as i32, sh as i32), (sw as i32, sh as i32), 1.0);
            ui.windows = vec![
                Win { app: App::Vms, rect: (200, 120, 900, 620), restore: (200, 120, 900, 620), minimized: false, maximized: false },
                Win { app: App::Host, rect: (400, 200, 900, 620), restore: (400, 200, 900, 620), minimized: false, maximized: false },
            ];
            ui.selected = Some(101);
            ui.meters_on = true;
            ui.drag = Some(Drag {
                app: App::Host,
                dx: 200,
                dy: 10,
                resize: false,
                moved: false,
                start_rect: (400, 200, 900, 620),
            });
            let mut canvas = Canvas::new(sw, sh);
            let mut display = bench_display(sw, sh);
            render(&mut canvas, &snap, &mut ui, (600, 210), true);
            display.present(&canvas, None);
            let cache = capture_drag_cache(&mut canvas, &snap, &mut ui, (600, 210), true)
                .expect("drag cache");
            let (mut render_ms, mut present_ms, mut changed) = (0f64, 0f64, 0usize);
            for i in 0..n {
                ui.windows[1].rect.0 = 400 + (i as i32 % 40) * 8;
                ui.windows[1].rect.1 = 200 + (i as i32 % 20) * 6;
                let t = Instant::now();
                render_drag_frame(&mut canvas, &mut ui, &cache);
                render_ms += t.elapsed().as_secs_f64() * 1000.0;
                let t = Instant::now();
                changed += display.present(&canvas, None);
                present_ms += t.elapsed().as_secs_f64() * 1000.0;
            }
            println!(
                "BENCH drag-compositor: render {:.2}ms present {:.2}ms total {:.2}ms ({:.0}fps) changed {:.0}px/frame",
                render_ms / n as f64,
                present_ms / n as f64,
                (render_ms + present_ms) / n as f64,
                1000.0 / ((render_ms + present_ms) / n as f64),
                changed as f64 / n as f64
            );
            std::mem::forget(display);
        }
        // E: meters-only repaint (gauge face cache).
        {
            let mut ui = Ui::new((sw as i32, sh as i32), (sw as i32, sh as i32), 1.0);
            ui.meters_on = true;
            let mut canvas = Canvas::new(sw, sh);
            let mut display = bench_display(sw, sh);
            render(&mut canvas, &snap, &mut ui, (960, 540), false);
            display.present(&canvas, None);
            let (mx, my, mw, mh) = meters_rect(ui.screen).unwrap();
            let mut total_ms = 0f64;
            for i in 0..n {
                ui.meters.needle = [0.3 + (i % 10) as f32 * 0.01, 0.5, 0.2, 0.1];
                let t = Instant::now();
                render_meters(&mut canvas, &ui);
                display.present(&canvas, Some((mx, my, mw + 6, mh + 6)));
                total_ms += t.elapsed().as_secs_f64() * 1000.0;
            }
            println!("BENCH meters: {:.3}ms/frame", total_ms / n as f64);
            std::mem::forget(display);
        }
        // F: RFB hextile decode, streaming vs buffered payload,
        // 1920x1080 animated-style tiles (bg + coloured subrects).
        {
            let (gw, gh) = (1920usize, 1080usize);
            let mut wire = Vec::new();
            for ty in 0..gh.div_ceil(16) {
                for tx in 0..gw.div_ceil(16) {
                    let v = ((tx * 7 + ty * 13) & 0xff) as u8;
                    wire.push(0x1e); // bg|fg|any|coloured
                    wire.extend_from_slice(&[v, v.wrapping_add(40), v.wrapping_add(80), 0]);
                    wire.extend_from_slice(&[v.wrapping_add(9), 0x20, 0x30, 0]);
                    wire.push(3);
                    for k in 0..3u8 {
                        wire.extend_from_slice(&[v.wrapping_add(k * 30), 0x50, 0x60, 0]);
                        wire.push((k * 5) << 4 | (k * 3));
                        wire.push(0x33);
                    }
                }
            }
            let mut fb = crate::rfb::Framebuffer::new(gw, gh);
            let t = Instant::now();
            for _ in 0..n {
                crate::rfb::decode_rect_stream_for_bench(&mut &wire[..], &mut fb, gw, gh)
                    .unwrap();
            }
            let stream_ms = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
            let t = Instant::now();
            for _ in 0..n {
                crate::rfb::decode_rect(&mut fb, 0, 0, gw, gh, crate::rfb::ENC_HEXTILE, &wire)
                    .unwrap();
            }
            let buffered_ms = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
            println!(
                "BENCH rfb-hextile1080p: stream {:.2}ms buffered {:.2}ms ({} wire bytes)",
                stream_ms,
                buffered_ms,
                wire.len()
            );
        }
    }

}
