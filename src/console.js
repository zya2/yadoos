// YadoOS live guest console: a compact RFB (VNC) client.
// No external libraries (the OS is offline). Encodings: Hextile,
// CopyRect, Raw, DesktopSize. The server authenticates to QEMU
// with the PIN; this client only sees a synthetic security-none
// handshake over the authenticated WebSocket.
(function () {
  var wrap = document.getElementById('live-console');
  if (!wrap) return;
  var canvas = document.getElementById('live-screen');
  var statusEl = document.getElementById('live-status');
  var ctx = canvas.getContext('2d');
  var off = document.createElement('canvas');
  var offCtx = off.getContext('2d');
  var img = null; // ImageData at guest resolution
  var gw = 0, gh = 0;
  var ws = null, connected = false, retryMs = 1000, stopped = false;
  var frames = 0, fps = 0, lastFpsAt = Date.now();
  var queue = [], qlen = 0, waiters = [];

  function setStatus(s) { statusEl.textContent = s; }
  function pushData(u8) {
    queue.push(u8); qlen += u8.length;
    while (waiters.length && qlen >= waiters[0].n) {
      var w = waiters.shift();
      w.resolve(take(w.n));
    }
  }
  function take(n) {
    var out = new Uint8Array(n), pos = 0;
    while (pos < n) {
      var head = queue[0], need = n - pos;
      if (head.length <= need) {
        out.set(head, pos); pos += head.length; queue.shift();
      } else {
        out.set(head.subarray(0, need), pos);
        queue[0] = head.subarray(need); pos = n;
      }
    }
    qlen -= n;
    return out;
  }
  function read(n) {
    if (qlen >= n) return Promise.resolve(take(n));
    return new Promise(function (resolve) { waiters.push({ n: n, resolve: resolve }); });
  }
  function u16(b, o) { return (b[o] << 8) | b[o + 1]; }
  function i32(b, o) { return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]; }
  function send(bytes) { if (ws && ws.readyState === 1) ws.send(new Uint8Array(bytes)); }
  function sendU16(a, v) { a.push((v >> 8) & 255, v & 255); }
  function sendI32(a, v) { a.push((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255); }

  function setupScreen(w, h) {
    gw = w; gh = h;
    off.width = w; off.height = h;
    canvas.width = w; canvas.height = h;
    img = offCtx.createImageData(w, h);
    for (var i = 3; i < img.data.length; i += 4) img.data[i] = 255;
  }
  function putPx(x, y, b, g, r) {
    if (x < 0 || y < 0 || x >= gw || y >= gh) return;
    var i = (y * gw + x) * 4;
    img.data[i] = r; img.data[i + 1] = g; img.data[i + 2] = b; img.data[i + 3] = 255;
  }
  function fillRect(x, y, w, h, b, g, r) {
    for (var yy = y; yy < y + h; yy++)
      for (var xx = x; xx < x + w; xx++) putPx(xx, yy, b, g, r);
  }
  function present() {
    offCtx.putImageData(img, 0, 0);
    ctx.drawImage(off, 0, 0);
    frames++;
    var now = Date.now();
    if (now - lastFpsAt >= 1000) {
      fps = frames; frames = 0; lastFpsAt = now;
      if (connected) setStatus('接続中 ' + gw + 'x' + gh + ' / ' + fps + ' fps（クリックで操作開始、Ctrl+Alt+Delボタンあり）');
    }
  }
  function requestUpdate(incremental) {
    var m = [3, incremental ? 1 : 0];
    sendU16(m, 0); sendU16(m, 0); sendU16(m, gw); sendU16(m, gh);
    send(m);
  }

  async function decodeRect(x, y, w, h, enc) {
    var data, i, xx, yy;
    if (enc === 0) { // Raw
      data = await read(w * h * 4);
      i = 0;
      for (yy = 0; yy < h; yy++)
        for (xx = 0; xx < w; xx++) {
          putPx(x + xx, y + yy, data[i], data[i + 1], data[i + 2]); i += 4;
        }
    } else if (enc === 1) { // CopyRect
      data = await read(4);
      var sx = u16(data, 0), sy = u16(data, 2);
      var src = new Uint8ClampedArray(img.data);
      for (yy = 0; yy < h; yy++)
        for (xx = 0; xx < w; xx++) {
          var si = ((sy + yy) * gw + (sx + xx)) * 4;
          var di = ((y + yy) * gw + (x + xx)) * 4;
          if (si + 3 < src.length && di + 3 < img.data.length) {
            img.data[di] = src[si]; img.data[di + 1] = src[si + 1];
            img.data[di + 2] = src[si + 2]; img.data[di + 3] = 255;
          }
        }
    } else if (enc === 5) { // Hextile
      var bg = [0, 0, 0], fg = [255, 255, 255];
      for (var ty = 0; ty < h; ty += 16) {
        var th = Math.min(16, h - ty);
        for (var tx = 0; tx < w; tx += 16) {
          var tw = Math.min(16, w - tx);
          var sub = (await read(1))[0];
          if (sub & 1) {
            data = await read(tw * th * 4);
            i = 0;
            for (yy = 0; yy < th; yy++)
              for (xx = 0; xx < tw; xx++) {
                putPx(x + tx + xx, y + ty + yy, data[i], data[i + 1], data[i + 2]); i += 4;
              }
          } else {
            if (sub & 2) { data = await read(4); bg = [data[0], data[1], data[2]]; }
            if (sub & 4) { data = await read(4); fg = [data[0], data[1], data[2]]; }
            fillRect(x + tx, y + ty, tw, th, bg[0], bg[1], bg[2]);
            if (sub & 8) {
              var count = (await read(1))[0];
              var coloured = (sub & 16) !== 0;
              for (var s = 0; s < count; s++) {
                var col = fg;
                if (coloured) { data = await read(4); col = [data[0], data[1], data[2]]; }
                var xywh = await read(2);
                fillRect(x + tx + (xywh[0] >> 4), y + ty + (xywh[0] & 15),
                  (xywh[1] >> 4) + 1, (xywh[1] & 15) + 1, col[0], col[1], col[2]);
              }
            }
          }
        }
      }
    } else if (enc === -223) { // DesktopSize
      var old = img, ow = gw, oh = gh;
      setupScreen(w, h);
      for (yy = 0; yy < Math.min(h, oh); yy++)
        for (xx = 0; xx < Math.min(w, ow); xx++) {
          var oi = (yy * ow + xx) * 4, ni = (yy * gw + xx) * 4;
          img.data[ni] = old.data[oi]; img.data[ni + 1] = old.data[oi + 1];
          img.data[ni + 2] = old.data[oi + 2]; img.data[ni + 3] = 255;
        }
      requestUpdate(false);
    } else {
      throw new Error('未対応エンコーディング ' + enc);
    }
  }

  async function session() {
    await read(12); // protocol version
    send([82, 70, 66, 32, 48, 48, 51, 46, 48, 48, 56, 10]); // RFB 003.008
    var n = (await read(1))[0];
    if (n === 0) throw new Error('接続が拒否されました');
    await read(n); // security types (server offers none after PIN auth)
    send([1]);
    var result = await read(4);
    if (i32(result, 0) !== 0) throw new Error('認証に失敗しました');
    send([1]); // ClientInit: shared
    var head = await read(24);
    var w = u16(head, 0), h = u16(head, 2);
    var nameLen = i32(head, 20);
    if (nameLen > 0) await read(nameLen);
    setupScreen(w, h);
    // SetPixelFormat: 32bpp depth24 LE true-colour R16 G8 B0.
    send([0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    // SetEncodings: Hextile, CopyRect, Raw, DesktopSize.
    var m = [2, 0]; sendU16(m, 4);
    [5, 1, 0, -223].forEach(function (e) { sendI32(m, e); });
    send(m);
    connected = true; retryMs = 1000;
    setStatus('接続中 ' + gw + 'x' + gh + '（クリックで操作開始）');
    requestUpdate(false);
    for (;;) {
      var type = (await read(1))[0];
      if (type === 0) {
        var hdr = await read(3);
        var rects = u16(hdr, 1);
        for (var r = 0; r < rects; r++) {
          var rh = await read(12);
          await decodeRect(u16(rh, 0), u16(rh, 2), u16(rh, 4), u16(rh, 6), i32(rh, 8));
        }
        present();
        requestUpdate(true);
      } else if (type === 1) {
        var cm = await read(5);
        await read(u16(cm, 3) * 6);
      } else if (type === 2) {
        // Bell: ignore.
      } else if (type === 3) {
        var ct = await read(7);
        await read(i32(ct, 3));
      } else {
        throw new Error('不明なメッセージ ' + type);
      }
    }
  }

  var reconnectTimer = null;
  var connecting = false;
  function connect() {
    if (stopped || connecting) return;
    connecting = true;
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
    queue = []; qlen = 0; waiters = [];
    var proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    ws = new WebSocket(proto + location.host + wrap.getAttribute('data-ws'));
    ws.binaryType = 'arraybuffer';
    setStatus('接続しています…');
    ws.onmessage = function (ev) { pushData(new Uint8Array(ev.data)); };
    ws.onopen = function () {
      connecting = false;
      session().catch(function (e) {
        setStatus('切断: ' + e.message + '（自動再接続します）');
        try { ws.close(); } catch (err) {}
      });
    };
    ws.onclose = function () {
      connected = false;
      connecting = false;
      heldKeys = {};
      if (!stopped && !reconnectTimer) {
        setStatus('切断されました。' + Math.round(retryMs / 1000) + '秒後に再接続します…');
        reconnectTimer = setTimeout(function () {
          reconnectTimer = null;
          connect();
        }, retryMs);
        retryMs = Math.min(retryMs * 2, 10000);
      }
    };
    ws.onerror = function () { try { ws.close(); } catch (e) {} };
  }

  // ---- input ----
  function sendKey(down, keysym) {
    var m = [4, down ? 1 : 0, 0, 0];
    sendI32(m, keysym);
    send(m);
  }
  var SPECIAL = {
    Escape: 0xff1b, Enter: 0xff0d, Tab: 0xff09, Backspace: 0xff08,
    Delete: 0xffff, Insert: 0xff63, Home: 0xff50, End: 0xff57,
    PageUp: 0xff55, PageDown: 0xff56, ArrowUp: 0xff52, ArrowDown: 0xff54,
    ArrowLeft: 0xff51, ArrowRight: 0xff53, CapsLock: 0xffe5,
    Pause: 0xff13, ContextMenu: 0xff67,
    Henkan: 0xff23, Muhenkan: 0xff22, ZenkakuHankaku: 0xff2a,
    KanaMode: 0xff2d, Eisu: 0xff30
  };
  function keysymFor(e) {
    if (e.code === 'ShiftLeft') return 0xffe1;
    if (e.code === 'ShiftRight') return 0xffe2;
    if (e.code === 'ControlLeft') return 0xffe3;
    if (e.code === 'ControlRight') return 0xffe4;
    if (e.code === 'AltLeft') return 0xffe9;
    if (e.code === 'AltRight') return 0xffea;
    if (e.code === 'MetaLeft') return 0xffeb;
    if (e.code === 'MetaRight') return 0xffec;
    if (/^F([1-9]|1[0-2])$/.test(e.key)) return 0xffbe + parseInt(e.key.slice(1), 10) - 1;
    if (SPECIAL[e.key]) return SPECIAL[e.key];
    if (e.key && e.key.length === 1) {
      // e.key already reflects the local (e.g. Japanese) layout.
      var cp = e.key.codePointAt(0);
      return cp <= 0xff ? cp : 0x01000000 + cp;
    }
    return 0;
  }
  // Remember the keysym sent per physical key: release must use
  // it even if Shift/Caps changed in between (stuck keys).
  var heldKeys = {};
  wrap.addEventListener('keydown', function (e) {
    if (!connected || e.isComposing) return;
    var ks = keysymFor(e);
    if (ks) {
      e.preventDefault();
      if (e.code) heldKeys[e.code] = ks;
      sendKey(true, ks);
    }
  });
  wrap.addEventListener('keyup', function (e) {
    if (!connected) return;
    var ks = (e.code && heldKeys[e.code]) || keysymFor(e);
    if (e.code) delete heldKeys[e.code];
    if (ks) { e.preventDefault(); sendKey(false, ks); }
  });
  wrap.addEventListener('compositionend', function (e) {
    if (!connected || !e.data) return;
    typeText(e.data);
  });
  function typeText(text) {
    // Type text as key events (works for ASCII; other characters
    // are sent as Unicode keysyms, which many guests accept).
    var chars = Array.from(text);
    chars.forEach(function (ch) {
      var ks = ch === '\n' ? 0xff0d : ch === '\t' ? 0xff09 :
        (ch.codePointAt(0) <= 0xff ? ch.codePointAt(0) : 0x01000000 + ch.codePointAt(0));
      sendKey(true, ks); sendKey(false, ks);
    });
  }
  wrap.addEventListener('paste', function (e) {
    if (!connected) return;
    var text = (e.clipboardData || window.clipboardData).getData('text');
    if (text) { e.preventDefault(); typeText(text); }
  });

  var buttons = 0;
  function pointerPos(e) {
    var r = canvas.getBoundingClientRect();
    var x = Math.round((e.clientX - r.left) * gw / Math.max(1, r.width));
    var y = Math.round((e.clientY - r.top) * gh / Math.max(1, r.height));
    return [Math.max(0, Math.min(gw - 1, x)), Math.max(0, Math.min(gh - 1, y))];
  }
  function sendPointer(mask, x, y) {
    var m = [5, mask];
    sendU16(m, x); sendU16(m, y);
    send(m);
  }
  function maskFromButtons(b) {
    return (b & 1) | ((b & 2) ? 4 : 0) | ((b & 4) ? 2 : 0);
  }
  canvas.addEventListener('pointermove', function (e) {
    if (!connected) return;
    var p = pointerPos(e);
    buttons = maskFromButtons(e.buttons);
    sendPointer(buttons, p[0], p[1]);
  });
  canvas.addEventListener('pointerdown', function (e) {
    wrap.focus();
    if (!connected) return;
    e.preventDefault();
    canvas.setPointerCapture(e.pointerId);
    var p = pointerPos(e);
    buttons = maskFromButtons(e.buttons);
    sendPointer(buttons, p[0], p[1]);
  });
  canvas.addEventListener('pointerup', function (e) {
    if (!connected) return;
    var p = pointerPos(e);
    buttons = maskFromButtons(e.buttons);
    sendPointer(buttons, p[0], p[1]);
  });
  canvas.addEventListener('contextmenu', function (e) { e.preventDefault(); });
  canvas.addEventListener('wheel', function (e) {
    if (!connected) return;
    e.preventDefault();
    var p = pointerPos(e);
    var bit = e.deltaY < 0 ? 8 : 16;
    sendPointer(buttons | bit, p[0], p[1]);
    sendPointer(buttons, p[0], p[1]);
  }, { passive: false });

  document.getElementById('live-cad').addEventListener('click', function () {
    [0xffe3, 0xffe9, 0xffff].forEach(function (ks) { sendKey(true, ks); });
    [0xffff, 0xffe9, 0xffe3].forEach(function (ks) { sendKey(false, ks); });
    wrap.focus();
  });
  document.getElementById('live-paste').addEventListener('click', function () {
    if (navigator.clipboard && navigator.clipboard.readText) {
      navigator.clipboard.readText().then(function (text) {
        if (text) typeText(text);
        wrap.focus();
      }).catch(function () {
        setStatus('クリップボードを読めませんでした。画面をクリックしてCtrl+Vで貼り付けてください');
        wrap.focus();
      });
    } else {
      setStatus('画面をクリックしてCtrl+Vで貼り付けてください');
      wrap.focus();
    }
  });
  document.getElementById('live-full').addEventListener('click', function () {
    if (document.fullscreenElement) document.exitFullscreen();
    else if (wrap.requestFullscreen) wrap.requestFullscreen();
    wrap.focus();
  });
  document.getElementById('live-reconnect').addEventListener('click', function () {
    stopped = false; retryMs = 1000;
    if (ws) { try { ws.close(); } catch (e) {} }
    setTimeout(connect, 100);
  });
  connect();
})();
