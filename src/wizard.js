// YadoOS VM creation wizard (Proxmox-style steps). No external JS.
// The wizard controls are the friendly face; the full detailed
// settings form lives in the final step's <details> and is kept in
// sync, so nothing from the detailed editor is lost.
(function () {
  var form = document.getElementById('wizard-form');
  if (!form) return;
  var steps = Array.prototype.slice.call(form.querySelectorAll('.wiz-step'));
  var tabs = Array.prototype.slice.call(form.querySelectorAll('.wiz-tab'));
  var current = 0;
  var usedIds = (form.getAttribute('data-used-ids') || '').split(',')
    .filter(function (s) { return s !== ''; }).map(Number);
  var hostRam = parseInt(form.getAttribute('data-host-ram') || '0', 10) || 0;

  function q(sel) { return form.querySelector(sel); }
  function qa(sel) { return Array.prototype.slice.call(form.querySelectorAll(sel)); }
  function byName(name) {
    var adv = document.getElementById('wiz-advanced');
    return adv ? adv.querySelector('[name="' + name + '"]') : null;
  }
  function val(id) { var e = document.getElementById(id); return e ? e.value : ''; }
  function setVal(id, v) { var e = document.getElementById(id); if (e) e.value = v; }
  function checked(id) { var e = document.getElementById(id); return !!(e && e.checked); }
  function setChecked(id, v) { var e = document.getElementById(id); if (e) e.checked = !!v; }
  function dSet(name, v) { var e = byName(name); if (e) e.value = v; }
  function dCheck(name, v) { var e = byName(name); if (e) e.checked = !!v; }
  function dVal(name) { var e = byName(name); return e ? e.value : ''; }

  var PRESETS = {
    tokios:  { guest: 'tokios',  firmware: 'uefi', cores: 2, ram: 512,  bus: 'virtio', nic: 'virtio',  video: 'std',    rtc: 'utc',       usb: 'xhci', sound: 'none', balloon: false },
    sabaos:  { guest: 'sabaos',  firmware: 'uefi', cores: 2, ram: 1024, bus: 'virtio', nic: 'virtio',  video: 'std',    rtc: 'utc',       usb: 'xhci', sound: 'none', balloon: true },
    linux:   { guest: 'linux',   firmware: 'uefi', cores: 2, ram: 2048, bus: 'virtio', nic: 'virtio',  video: 'std',    rtc: 'utc',       usb: 'xhci', sound: 'none', balloon: true },
    windows: { guest: 'windows', firmware: 'uefi', cores: 2, ram: 4096, bus: 'sata',   nic: 'e1000',   video: 'std',    rtc: 'localtime', usb: 'xhci', sound: 'hda',  balloon: true },
    freebsd: { guest: 'freebsd', firmware: 'uefi', cores: 2, ram: 2048, bus: 'virtio', nic: 'virtio',  video: 'std',    rtc: 'utc',       usb: 'ehci', sound: 'none', balloon: true },
    legacy:  { guest: 'other',   firmware: 'bios', cores: 1, ram: 512,  bus: 'ide',    nic: 'rtl8139', video: 'cirrus', rtc: 'localtime', usb: 'uhci', sound: 'ac97', balloon: false },
    dos:     { guest: 'dos',     firmware: 'bios', cores: 1, ram: 64,   bus: 'ide',    nic: 'ne2k_isa', video: 'cirrus', rtc: 'localtime', usb: 'none', sound: 'sb16', balloon: false, cpu: 'pentium2', hpet: false },
    fmtowns: { guest: 'fmtowns', firmware: 'bios', cores: 1, ram: 4,    bus: 'scsi',   nic: 'none',    video: 'std',    rtc: 'localtime', usb: 'none', sound: 'sb16', balloon: false, arch: 'fmtowns' },
    other:   { guest: 'other',   firmware: 'uefi', cores: 2, ram: 2048, bus: 'virtio', nic: 'virtio',  video: 'std',    rtc: 'utc',       usb: 'xhci', sound: 'none', balloon: true }
  };

  function applyPreset(key) {
    var p = PRESETS[key];
    if (!p) return;
    qa('input[name="wizard_preset"]').forEach(function (r) { r.checked = r.value === key; });
    setVal('w-cores', p.cores);
    setVal('w-ram-num', p.ram);
    setVal('w-ram-range', Math.min(16384, Math.max(16, p.ram)));
    setVal('w-disk-bus', p.bus);
    setVal('w-nic-model', p.nic);
    if (p.cpu) setVal('w-cpu-model', p.cpu);
    if (p.hpet !== undefined) dCheck('hpet', p.hpet);
    setChecked('w-balloon', p.balloon && !checked('w-lowlatency'));
    dSet('guest_os', p.guest);
    dSet('firmware', p.firmware);
    dSet('video', p.video);
    dSet('rtc_base', p.rtc);
    dSet('usb', p.usb);
    dSet('sound', p.sound);
    if (p.arch) { setVal('w-arch', p.arch); dSet('arch', p.arch); }
    sync();
  }

  function inferPreset(name) {
    var n = (name || '').toLowerCase();
    if (n.indexOf('fmtowns') >= 0 || n.indexOf('towns') >= 0) return 'fmtowns';
    if (n.indexOf('freedos') >= 0 || n.indexOf('msdos') >= 0 || n.indexOf('dos') >= 0) return 'dos';
    if (n.indexOf('tokios') >= 0) return 'tokios';
    if (n.indexOf('sabaos') >= 0) return 'sabaos';
    if (n.indexOf('windows') >= 0 || n.indexOf('win11') >= 0 || n.indexOf('win10') >= 0) return 'windows';
    if (n.indexOf('freebsd') >= 0) return 'freebsd';
    if (n.indexOf('ubuntu') >= 0 || n.indexOf('debian') >= 0 || n.indexOf('alpine') >= 0 ||
        n.indexOf('fedora') >= 0 || n.indexOf('linux') >= 0) return 'linux';
    return null;
  }

  function mediaKind() {
    var r = q('input[name="wizard_media_kind"]:checked');
    return r ? r.value : 'none';
  }

  function syncMedia() {
    var kind = mediaKind();
    qa('.wiz-media-pane').forEach(function (pane) {
      pane.style.display = pane.getAttribute('data-kind') === kind ? '' : 'none';
    });
    // Reset the detailed media fields, then set the chosen one.
    dSet('cd0_iso', '');
    dSet('disk0_source', '');
    var slug = document.getElementById('w-template');
    if (kind === 'iso') {
      dSet('cd0_iso', val('w-iso'));
      dSet('boot_order', 'cdrom,disk,network');
      if (slug) slug.value = '';
      form.action = '/vm/create';
    } else if (kind === 'img') {
      dSet('disk0_source', val('w-img'));
      dSet('disk0_source_mode', val('w-img-mode') || 'copy');
      dCheck('disk0_readonly', checked('w-img-readonly'));
      dSet('boot_order', 'disk,cdrom,network');
      if (slug) slug.value = '';
      form.action = '/vm/create';
    } else if (kind === 'template') {
      dSet('boot_order', 'disk,cdrom,network');
      form.action = slug && slug.value ? '/vm/clone' : '/vm/create';
    } else {
      dSet('boot_order', dVal('arch') === 'fmtowns' ? 'cdrom,floppy,disk' : 'disk,cdrom,network');
      if (slug) slug.value = '';
      form.action = '/vm/create';
    }
  }

  function sync() {
    dSet('name', val('w-name'));
    dSet('sockets', val('w-sockets') || '1');
    dSet('cores', val('w-cores') || '1');
    dSet('threads', val('w-threads') || '1');
    dSet('cpu_model', val('w-cpu-model') || 'auto');
    dSet('machine', val('w-machine') || 'pc');
    dSet('arch', val('w-arch') || 'x86_64');
    dCheck('nested_virt', checked('w-nested'));
    dSet('ram_mib', val('w-ram-num') || '2048');
    dCheck('balloon', checked('w-balloon') && !checked('w-lowlatency'));
    dSet('disk0_size', val('w-disk-size-num') || '16');
    dSet('disk0_bus', val('w-disk-bus') || 'virtio');
    dSet('disk0_cache', val('w-disk-cache') || 'writeback');
    dCheck('disk0_enabled', true);
    dCheck('disk0_discard', true);
    dSet('nic0_model', val('w-nic-model') || 'virtio');
    dCheck('nic0_enabled', true);
    dCheck('nic0_connected', checked('w-nic-connected'));
    dSet('nic0_mode', val('w-nic-mode') || 'nat');
    dSet('nic0_bridge', val('w-nic-bridge') || 'vmbr0');
    dSet('nic0_vlan', val('w-nic-vlan') || '0');
    dSet('nic0_forwards', val('w-nic-mode') === 'bridge' ? '' : val('w-forwards'));
    var ram = parseInt(val('w-ram-num') || '0', 10) || 0;
    var gib = document.getElementById('w-ram-gib');
    if (gib) gib.textContent = (ram / 1024).toFixed(ram % 1024 === 0 ? 0 : 2) + ' GiB';
    var total = (parseInt(val('w-sockets') || '1', 10) || 1) *
      (parseInt(val('w-cores') || '1', 10) || 1) *
      (parseInt(val('w-threads') || '1', 10) || 1);
    var ct = document.getElementById('w-cpu-total');
    if (ct) ct.textContent = total;
    syncMedia();
    summary();
  }

  function mediaLabel() {
    var kind = mediaKind();
    if (kind === 'iso') return 'ISO: ' + (val('w-iso') || '（未選択）');
    if (kind === 'img') return 'ディスクイメージ: ' + (val('w-img') || '（未選択）') +
      '（' + (val('w-img-mode') === 'attach' ? 'そのまま接続' : 'コピーしてVM専用') + '）';
    if (kind === 'template') {
      var sel = document.getElementById('w-template');
      var label = sel && sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex].text : '';
      return 'テンプレート: ' + (label || '（未選択）');
    }
    return 'なし（空のディスクで作成）';
  }

  function summary() {
    var body = document.getElementById('wiz-summary');
    if (!body) return;
    var preset = q('input[name="wizard_preset"]:checked');
    var rows = [
      ['VM ID', val('w-id')],
      ['名前', val('w-name') || '（未入力）'],
      ['ゲストOS', (preset ? preset.value : '') + ' / ' + (dVal('firmware') === 'uefi' ? 'UEFI' : 'BIOS')],
      ['OS / メディア', mediaLabel()],
      ['ディスク', (val('w-disk-size-num') || '?') + ' GiB / ' + val('w-disk-bus') + ' / ' + val('w-disk-cache')],
      ['CPU', (document.getElementById('w-cpu-total') || {}).textContent + ' vCPU（' +
        val('w-sockets') + '×' + val('w-cores') + '×' + val('w-threads') + ' / ' + val('w-cpu-model') + '）'],
      ['メモリ', val('w-ram-num') + ' MiB' + (checked('w-balloon') && !checked('w-lowlatency') ? '（バルーン有効）' : '')],
      ['ネットワーク', val('w-nic-model') + (checked('w-nic-connected') ? '（接続）' : '（切断）') +
        (val('w-nic-mode') === 'bridge'
          ? ' / ブリッジ ' + val('w-nic-bridge') + (val('w-nic-vlan') !== '0' ? ' VLAN ' + val('w-nic-vlan') : '')
          : (val('w-forwards') ? ' / 転送 ' + val('w-forwards') : ''))],
      ['低遅延プロファイル', checked('w-lowlatency') ? '有効（TokiOS向け）' : '無効']
    ];
    body.innerHTML = rows.map(function (r) {
      var td = document.createElement('td'); td.textContent = r[1];
      var th = document.createElement('th'); th.textContent = r[0];
      var tr = document.createElement('tr'); tr.appendChild(th); tr.appendChild(td);
      return tr.outerHTML;
    }).join('');
  }

  function validate(step) {
    var id = parseInt(val('w-id') || '0', 10) || 0;
    var name = (val('w-name') || '').trim();
    switch (step) {
      case 0:
        if (id < 100 || id > 999) return 'VM IDは100〜999にしてください。';
        if (usedIds.indexOf(id) >= 0) return 'VM ' + id + 'は既に使われています。別のIDにしてください。';
        if (!name) return 'VM名を入力してください。';
        if (name.length > 48 || /[\n\r=\[\]]/.test(name)) return 'VM名は48文字以内で、改行・=・[]は使えません。';
        return '';
      case 1: {
        var kind = mediaKind();
        if (kind === 'iso' && !val('w-iso')) return 'ISOイメージを選択してください（アップロードは「イメージ」ページから）。';
        if (kind === 'img' && !val('w-img')) return 'ディスクイメージ（.img等）を選択してください。';
        if (kind === 'template' && !val('w-template')) return 'テンプレートを選択してください。';
        return '';
      }
      case 2: {
        var size = parseInt(val('w-disk-size-num') || '0', 10) || 0;
        if (size < 1 || size > 4096) return 'ディスク容量は1〜4096GiBにしてください。';
        return '';
      }
      case 3: {
        var total = (parseInt(val('w-sockets') || '0', 10) || 0) *
          (parseInt(val('w-cores') || '0', 10) || 0) *
          (parseInt(val('w-threads') || '0', 10) || 0);
        if (total < 1 || total > 64) return 'vCPUは合計1〜64にしてください（現在' + total + '）。';
        return '';
      }
      case 4: {
        var ram = parseInt(val('w-ram-num') || '0', 10) || 0;
        if (ram < 16 || ram > 262144) return 'メモリは16MiB〜256GiBにしてください。';
        if (hostRam > 0 && ram > hostRam) return 'メモリ' + ram + 'MiBはホストの搭載メモリ' + hostRam + 'MiBを超えています。';
        return '';
      }
      case 5: {
        if (val('w-nic-mode') === 'bridge') {
          if (!val('w-nic-bridge')) return 'ブリッジを選択してください（ホストページで作成）。';
          var vlan = parseInt(val('w-nic-vlan') || '0', 10);
          if (isNaN(vlan) || vlan < 0 || vlan > 4094) return 'VLAN IDは0〜4094にしてください。';
          return '';
        }
        var fwd = (val('w-forwards') || '').trim();
        if (fwd && !/^((tcp|udp):\d{1,5}:\d{1,5})(,\s*(tcp|udp):\d{1,5}:\d{1,5})*$/.test(fwd)) {
          return 'ポート転送は tcp:8080:80 の形式で、カンマ区切りで入力してください。';
        }
        return '';
      }
      default:
        for (var i = 0; i < 6; i++) {
          var e = validate(i);
          if (e) return e;
        }
        return '';
    }
  }

  function showError(step, msg) {
    qa('.wiz-error').forEach(function (e) { e.style.display = 'none'; e.textContent = ''; });
    if (!msg) return;
    var box = document.getElementById('wiz-error-' + step);
    if (box) { box.textContent = msg; box.style.display = ''; }
  }

  function go(step) {
    current = Math.max(0, Math.min(steps.length - 1, step));
    steps.forEach(function (s, i) { s.style.display = i === current ? '' : 'none'; });
    tabs.forEach(function (t, i) {
      t.classList.toggle('active', i === current);
      t.classList.toggle('done', i < current);
      t.setAttribute('aria-selected', i === current ? 'true' : 'false');
    });
    var back = document.getElementById('wiz-back');
    var next = document.getElementById('wiz-next');
    var finish = document.getElementById('wiz-finish');
    if (back) back.disabled = current === 0;
    if (next) next.style.display = current === steps.length - 1 ? 'none' : '';
    if (finish) finish.style.display = current === steps.length - 1 ? '' : 'none';
    sync();
    var first = steps[current].querySelector('input:not([type=hidden]),select,button');
    if (first) first.focus();
  }

  tabs.forEach(function (tab, i) {
    tab.addEventListener('click', function () {
      if (i > current) {
        for (var s = current; s < i; s++) {
          var e = validate(s);
          if (e) { showError(s, e); go(s); showError(s, e); return; }
        }
      }
      showError(current, '');
      go(i);
    });
  });
  var backBtn = document.getElementById('wiz-back');
  if (backBtn) backBtn.addEventListener('click', function () { showError(current, ''); go(current - 1); });
  var nextBtn = document.getElementById('wiz-next');
  if (nextBtn) nextBtn.addEventListener('click', function () {
    sync();
    var e = validate(current);
    if (e) { showError(current, e); return; }
    showError(current, '');
    go(current + 1);
  });
  form.addEventListener('submit', function (ev) {
    sync();
    var e = validate(6);
    if (e) {
      ev.preventDefault();
      for (var s = 0; s < 6; s++) {
        if (validate(s)) { go(s); showError(s, validate(s)); break; }
      }
    }
  });
  form.addEventListener('keydown', function (ev) {
    if (ev.key === 'Enter' && current < steps.length - 1 &&
        ev.target && ev.target.tagName !== 'TEXTAREA' && ev.target.tagName !== 'BUTTON') {
      ev.preventDefault();
      if (nextBtn) nextBtn.click();
    }
  });

  qa('input[name="wizard_preset"]').forEach(function (r) {
    r.addEventListener('change', function () { applyPreset(r.value); });
  });
  qa('input[name="wizard_media_kind"]').forEach(function (r) {
    r.addEventListener('change', function () { sync(); });
  });
  ['w-iso', 'w-img', 'w-template'].forEach(function (id) {
    var e = document.getElementById(id);
    if (!e) return;
    e.addEventListener('change', function () {
      var inferred = inferPreset(e.value);
      if (inferred) applyPreset(inferred); else sync();
    });
  });
  var low = document.getElementById('w-lowlatency');
  if (low) low.addEventListener('change', function () {
    if (low.checked) applyPreset('tokios'); else sync();
  });

  function bindPair(rangeId, numId) {
    var range = document.getElementById(rangeId);
    var num = document.getElementById(numId);
    if (!range || !num) return;
    range.addEventListener('input', function () { num.value = range.value; sync(); });
    num.addEventListener('input', function () {
      var v = parseInt(num.value || '0', 10) || 0;
      range.value = Math.max(parseInt(range.min, 10), Math.min(parseInt(range.max, 10), v));
      sync();
    });
  }
  bindPair('w-disk-size-range', 'w-disk-size-num');
  bindPair('w-ram-range', 'w-ram-num');

  qa('[data-step-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var target = document.getElementById(btn.getAttribute('data-step-target'));
      if (!target) return;
      var delta = parseInt(btn.getAttribute('data-delta') || '1', 10);
      var min = parseInt(target.min || '1', 10);
      var max = parseInt(target.max || '64', 10);
      target.value = Math.max(min, Math.min(max, (parseInt(target.value || '0', 10) || 0) + delta));
      sync();
    });
  });
  qa('[data-forward]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var f = document.getElementById('w-forwards');
      if (!f) return;
      var add = btn.getAttribute('data-forward');
      var parts = f.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
      if (parts.indexOf(add) < 0) parts.push(add);
      f.value = parts.join(', ');
      sync();
    });
  });
  qa('[data-size-preset]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var sizes = { small: [1, 512, 8], medium: [2, 2048, 16], large: [4, 4096, 32] };
      var s = sizes[btn.getAttribute('data-size-preset')];
      if (!s) return;
      setVal('w-cores', s[0]);
      setVal('w-ram-num', s[1]); setVal('w-ram-range', s[1]);
      if (mediaKind() !== 'img' && mediaKind() !== 'template') {
        setVal('w-disk-size-num', s[2]); setVal('w-disk-size-range', s[2]);
      }
      sync();
    });
  });
  form.addEventListener('input', function () { sync(); });
  form.addEventListener('change', function () { sync(); });

  go(0);
})();
