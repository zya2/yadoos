# YadoOS（宿OS）

[![CI](https://github.com/zya2/yadoos/actions/workflows/ci.yml/badge.svg)](https://github.com/zya2/yadoos/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**アップデートで吹っ飛ばない仮想化OS。** Proxmox VE のような仮想化基盤を、
最小 Linux ＋ 本物の QEMU/KVM ＋ 自作 Rust init/VMマネージャで作り直したもの。
名前は仮名で、改名しやすいよう `src/brand.rs` に集約してある。

ダウンロード（ISO / ディスクイメージ / Windows QEMU スターター /
A/B 更新パッケージ）は
[Releases](https://github.com/zya2/yadoos/releases) から。
変更履歴は [CHANGELOG.md](CHANGELOG.md)、設計は
[docs/DESIGN.md](docs/DESIGN.md)。

![本体GUI（デスクトップ）](docs/gui-screen.png)

| VM作成ウィザード | VM詳細設定 | リアルタイムコンソール |
|---|---|---|
| ![VM作成ウィザード](docs/gui-create-wizard.png) | ![VM詳細設定](docs/gui-settings.png) | ![リアルタイムコンソール](docs/gui-console.png) |

## なぜ作るか

海外自宅サーバー界隈で、Proxmox VE 8.x からドキュメント通りに 9.x へ
アップグレードしたら吹っ飛んで、仮想化基盤ごと乗り換える人が出ている。
根本原因は、Debian メジャーアップグレードで systemd / GRUB / カーネル /
リポジトリ構成を稼働中の OS その場で置き換える方式にある。

YadoOS の答えは単純で、**稼働中の OS を書き換えない**こと。

- OS 本体は ESP 上の A/B スロット（カーネル＋initramfs 丸ごと）。
  更新パッケージは非アクティブ側スロットにだけ書き、SHA-256 検証後に
  ブートローダーのデフォルトを切り替える。その場アップグレードは存在しない。
- 新スロットは Web GUI が listen するまで健康とみなされない。
  2 回健康到達に失敗したら自動で旧スロットへ戻して再起動する。
  カーネルパニックで init まで到達しない場合は回数を数えられないのが
  正直な限界で、その場合はブートメニューに両スロット＋fallback/nogui が残る。
- VM ディスク・テンプレート・ISO・設定・TLS 証明書は別データ
  パーティション（`YADODATA`）。更新もロールバックも一切触れない。
  OS スロットを両方消しても VM データは無傷で、新しい OS イメージから
  そのまま読み直せる。
- 設定は `yadoos.conf` 1 ファイル（ホスト＋VM＋テンプレート定義）の
  宣言的テキスト。Web GUI からエクスポート/インポートできる。
- 稼働中 VM があるとアップデート適用を拒否する。警告止まりではなく止める。

設計の詳細は [docs/DESIGN.md](docs/DESIGN.md)。

## できること（v0.13.1）

- **VM 管理（Web GUI）**: 落ち着いたエンタープライズ風の管理画面
  （ダークスレートのヘッダー、左ナビゲーター、データグリッド）。
  VM は素の ID（101 等）で一覧表示し、作成/編集/削除
  （削除は `DELETE` 入力確認）、起動 / ACPI 停止 / リセット / 強制停止 /
  一時停止 / 再開、自動起動フラグ。
- **VM 詳細設定**（Web GUI と本体 GUI の両方で編集可、ESXi の
  「設定の編集」風セクション構成）:
  CPU（ソケット/コア/スレッド構成、CPU モデル
  auto/host/qemu64/Nehalem/SandyBridge/Haswell）、
  メモリ（MiB 単位、バルーン on/off）、
  ハードディスク最大 8 台（容量拡大、virtio/IDE/SATA/SCSI、
  キャッシュモード、TRIM/discard、ブートディスク選択、追加/削除）、
  CD/DVD 最大 2 台（ISO/.img 装着）、
  ネットワーク最大 4 枚（virtio/e1000/rtl8139、MAC 自動/手動、
  接続 on/off、NIC ごとのポート転送）、
  ビデオ（std/virtio/cirrus/QXL/なし、VRAM、VNC on/off。
  QXLはSPICE向け、x86_64/i386のみ）、
  サウンド（なし/HDA/AC97）、USB（なし/UHCI/EHCI/xHCI）、
  RTC（UTC/localtime）、HPET、ファームウェア BIOS/UEFI、
  起動順（フロッピー起動含む）、ブートメニュー、ブート遅延、
  自動起動（順序・遅延）、ゲスト OS 種別、備考。
  v0.3.0 で追加: シリアルポート最大 4 個（RS-232C、後述）、
  フロッピードライブ最大 2 台（A:/B:、書込禁止、稼働中メディア交換）、
  音声出力先（なし/ホスト ALSA 既定/ALSA デバイス指定）、
  USB パススルー（vendor:product / @bus:addr、最大 8 台）。
  稼働中の VM は設定変更を拒否する。全設定は `yadoos.conf` に
  永続化され、エクスポート/インポートで往復する。
  v0.1.0 の設定ファイルはデフォルト補完でそのまま読める。
- **VM 作成ウィザード**（v0.3.4）: Proxmox VE 風の 7 ステップ
  （一般 → OS/メディア → ディスク → CPU → メモリ →
  ネットワーク → 確認）で、VM ID は空き番号を自動提案、
  既定値のまま「次へ」を押していくだけで作成できる。
  ゲスト OS プリセット（TokiOS / SabaOS / Linux / Windows /
  FreeBSD / レガシーBIOS / DOS / その他）がファームウェア・バス・
  ビデオ・CPU・メモリをおすすめ値にし、TokiOS では低遅延
  プロファイルもその場で有効化できる。メディアは ISO /
  .img 等のディスクイメージ / テンプレートクローン / なし
  から選び、.img 選択時はファイル名からゲスト種別を推定する。
  ディスク容量・メモリはスライダー＋数値、コア数は
  ステッパー、ポート転送は SSH/HTTP/HTTPS のクイック追加
  ボタン付き。確認ステップに要約表と「作成後に起動」、
  従来の詳細設定フォームは同ステップの「詳細設定」に
  折りたたんで全項目残してある（ウィザード入力と同期）。
  さらに名前＋メディア＋サイズ（小/中/大）だけの
  「クイック作成」も用意した。本体 GUI の新規作成も同じ
  7 ステップ（Tab で次へ、Shift+Tab で戻る、確認ステップ
  から詳細設定エディタへも入れる）。
- **リアルタイムコンソール**（v0.3.3）: 再読み込みもスクリーンショット
  ポーリングもなしで、ゲスト画面をそのまま操作できる。
  Web GUI は自前 RFB（VNC）クライアント（外部 JS ライブラリなし、
  Hextile/CopyRect/Raw/DesktopSize）を canvas に描画し、WebSocket
  プロキシ経由で QEMU の VNC へ接続する。PIN 認証はサーバー側で
  行うため PIN がブラウザへ渡ることはない（セッション＋CSRF 必須）。
  キーボード（日本語レイアウトはブラウザの文字をそのまま送信、
  IME 確定時はタイプ送信）、マウス（絶対座標・右/中ボタン・
  ホイール）、全画面、Ctrl+Alt+Del、貼り付け（タイプ送信）、
  自動再接続に対応。本体 GUI のコンソールウィンドウにも Rust 製
  RFB クライアントを内蔵し、画面クリックで入力をグラブ、
  Ctrl+Alt で解除（グラブ中は青枠表示）。**全画面表示**（v0.13.1、
  F11 または「全画面」ボタン）で表示メインの VM をディスプレイ
  全面に出せる（タスクバー・メーター等の背景再描画なし、Esc/F11
  で終了、グラブ中は Ctrl+Alt で先に操作解除）。従来のスクリーンショット＋
  キー送信はフォールバックとして残し、VNC 無効の VM ではその旨を
  表示する。**VNC は既定で localhost のみで待ち受ける**:
  その場合 VNC パスワード＝Web PIN のため、LAN へ出すと DES
  認証のオフライン総当たりで PIN が漏れる。VM ごとに
  **「外部VNCを許可」**（v0.5.5〜、既定 OFF）を有効化すると、
  ホスト IP（既定）または全インターフェース（明示選択時のみ
  0.0.0.0）で待ち受け、TigerVNC / RealVNC 等から
  `ホストIP:5901`（VM 101 の場合）のように直接接続できる。
  LAN 側ポートは認証プロキシが担当し（QEMU 自体は常時
  localhost のみ）、VM ごとに選んだ**許可アカウントの VNC
  専用パスワード**で識別して接続ログにアカウント名が残る
  （アカウント未割当の VM は従来の VM 専用パスワード方式）。
  同時接続は VM ごと 2 本まで、認証失敗は切断＋送信元
  レート制限。VNC プロトコルにユーザー名は無く、認証は DES で
  8 文字までしか効かず総当たりに弱いため、**LAN 内のみ**で
  使い、インターネットへポート転送しないこと。待ち受け変更は
  VM 再起動後に反映。
  設定エクスポートからはパスワードを除去し、インポート時に
  再生成する（バックアップ内 vm.conf には含まれるため、
  バックアップ自体を秘密として扱うこと）。
  音声は VNC では転送されない。
- **スナップショット**: qcow2 内部スナップショットの作成/一覧/ロールバック/削除。
  対象は**ディスク1のみ**で、複数ディスクの VM や、ディスク1が
  接続イメージ/読み取り専用の VM では作成・復元を拒否する
  （他ディスクとの不整合を黙って作らないため）。
  稼働中は一時停止して savevm、停止中は qemu-img で作成する。
  ロールバックは VM を停止してから適用し、停止状態になる。
  **RAM 状態は復元されない**（savevm が RAM を含んでいても、
  復元経路はディスクのみ）。バックアップの代替ではない。
- **テンプレート**: ディスクイメージ（.img/.qcow2/.vmdk 等）をアップロードして
  qcow2 に変換・登録し、新しい VM へクローンできる。
  SabaOS / TokiOS のイメージをそのまま住まわせるための機能。
- **イメージ（.iso / .img）**: .iso と .img/.qcow2/.vmdk/.raw を
  アップロードして一覧・ダウンロード・削除できる（数 GB 級も
  ストリーミング）。上限は固定値ではなく**データ領域の空き容量
  −256MiB**（最大 64GiB）で、送信前にブラウザ側・サーバー側の
  両方で判定して理由付きで拒否する。進捗バー付き。
  **ライブモードでは RAM 容量まで**しか入らない（空きと上限を
  フォームに表示）。大きいイメージは先に内蔵ディスクへ
  インストールしてからアップロードすること。ディスクイメージは「VMを作成」で
  起動ディスクとして VM を作れる（既定はコピーして VM 専用化し
  元ファイル保持、そのまま接続・読み取り専用も可、形式は
  qemu-img 自動検出、読み書き二重接続は拒否）。CD/DVD への
  .img 装着も可能だが、ハードディスク用 .img は CD から通常
  起動しないためハードディスク接続を推奨（UI でも案内）。
  SabaOS / TokiOS の .img を YadoOS の中で動かすのはこの経路。
- **解像度スケーリング**: ISO ライブは GRUB が gfxterm で
  1920x1080 等の最大 GOP/VBE モードを要求し（gfxpayload=keep）、
  インストール済みは systemd-boot の console-mode max で
  最大モードを使う。本体 GUI は通常解像度（1366x768〜
  1920x1080 等）では等倍（スケール100%）で描画し、変化した
  行だけをフレームバッファへ転送する（差分描画）。低解像度時は
  論理サイズを小さくして等倍近くで描く（800x600 は論理
  1067x800 を 75% で描画、固定小数点バイリニア）。1440p 以上は
  最大130%まで拡大。メーターは消えない。実解像度・UI スケール・
  描画ms/fps はホスト概要に表示（15秒ごとにシリアルログにも）。
- **デスクトップメーター**: 本体 GUI のデスクトップ右側に車の
  計器盤風ゲージ（CPU/RAM 大、SWAP/IO遅延 小）。針は減衰付きで
  滑らかに動き、起動時にフルスイープする。IO遅延は PSI
  （/proc/pressure/io の some avg10 = IO で止まっていた時間の割合。
  無い環境では iowait%）で、iowait%・ディスク R/W・load・
  コア別バー・CPU 履歴 60 秒も表示。SWAP が無ければ「SWAP なし」。
  スタートメニューで ON/OFF（既定 ON、永続化）。
- **低遅延プロファイル（TokiOS 向け）**: VM ごとに
  「TokiOS向け低遅延」プリセットと個別設定（Web GUI / 本体 GUI）。
  vCPU ピン留め（auto は最上位コアから割当、core0 はホスト用、
  全コア指定・他 VM との重複は拒否）、エミュレータスレッドは
  ピン留め外へ、nice -5 / SCHED_FIFO（prio10 上限）、
  バルーン無効、mem-prealloc+mem-lock、Hugepages（検出付き、
  無ければ通常メモリで起動し明示）、専用 IOThread、
  cache=none、AIO（threads/native/io_uring）、RTC driftfix=slew、
  自動起動最優先。メモリオーバーコミット時は起動を拒否する。
  ホスト CPU ガバナ（performance 等）はホスト設定で変更・永続化。
  VM ページの「遅延チェック」で判定リストを確認できる。
  正直な限界: 仮想化では USB ポーリング間隔（FTDI は通常 1ms
  フレーム）以下の PPS 精度は出ず、user-mode NAT はネットワーク
  遅延/ジッタを追加する（ブリッジ接続＋KVM では vhost-net が使える）。
  真の Stratum 1 精度が要るならベアメタルが最良で、YadoOS は
  追加ジッタを最小化する位置づけ。GPS/PPS はシリアル chardev
  ではなく FTDI 自体の USB パススルーを使うこと。
- **ネットワーク**: NIC ごとに NAT（user-mode＋ポート転送）と
  **ブリッジ接続**（TAP＋vhost-net、VLAN タグ 1〜4094 対応）を選択できる。
  ホスト側は Proxmox の vmbr0 方式: 物理 NIC をブリッジへ接続し、
  ホスト IP（DHCP/固定）はブリッジ側へ移る。作成・変更・削除は
  Web GUI ホストページ／本体 GUI ネットワーク画面から行い、
  適用後 **60 秒以内に確定**しないと自動で元に戻る（接続が切れた
  場合の安全装置）。設定は永続化され起動時に適用される。
  アップリンクなしの内部ブリッジ＋内蔵 DHCP サーバー（固定 IP 必須、
  .100〜.199 を配布）も作れる。ブリッジ VM は LAN 上の 1 台として
  見え、ポート転送は使わない（ゲスト IP へ直接接続）。
- **USB NIC（実機）**: 起動時に挿さっていなくても、起動後に挿せば
  自動認識する（2秒周期のホットプラグ監視。udevなし）。対応は
- **複数NIC**: リンクのある1枚だけがホストIP・経路を持つ
  （単一アクティブ方針）。リンク断のNICに残った古いIP・経路は
  自動削除され、リンク復帰で再DHCPする。本体GUIネットワーク
  画面の「ネットワーク診断」でリンク/IP/ゲートウェイping/ARPを
  自己診断できる。KVMが無効な場合は理由（BIOS設定・モジュール
  未ロード等）をホスト概要に表示する。
  **UGREEN CM648（RTL8156BG、2.5GbE、r8152ドライバ＋
  rtl8156b-2.fw同梱）** を含む Realtek RTL8152/8153/8155/8156系、
  ASIX AX88179系、CDC-ECM/NCM系など。RealtekのドライバCDモード
  （0bda:8151/1a2b）は自動イジェクトしてNICモードへ切り替え、
  CDC構成で列挙された場合はベンダー構成へ切り替えてr8152を
  バインドする。ホストIPが無い状態で挿せば自動DHCPし、ブリッジ
  アップリンクに設定済みのNICは再接続で自動復旧する。抜去も
  ログに残る。リンク速度（2.5Gbps等）・ドライバ・MTUはWeb GUI
  ホストページと本体GUIネットワーク画面に表示。2.5Gbpsには
  対向の2.5GbEスイッチとUSB 3.xポートが必要（USB 2.0では
  上限約480Mbps、MTUは既定1500でジャンボフレーム未設定）。
  USB NICもブリッジ（vmbr0）のアップリンクにできる。
- **GPU / PCI パススルー (VFIO)**: ホストページに PCI デバイス一覧
  （アドレス、vendor:device、クラス、ドライバ、IOMMU グループ、
  パススルー可否と理由）を表示。VM 設定で最大 4 デバイスを選択し、
  起動時に vfio-pci へバインド、停止時にホストへ戻す。GTX 1060 等は
  GPU (.0) と音声 (.1) を同じ VM へ、**q35 マシン**で渡すのが推奨
  （multifunction で同一スロット配置）。ROM ファイル（`roms/` 内）と
  x-vga（レガシー BIOS のみ）も指定可。NIC は役割をVM用/未使用に
  してブリッジから外した場合のみ、NVMe/USBコントローラはホスト
  未使用の場合のみ渡せる（管理用NIC・ホスト表示・使用中
  ストレージ・チップセットは拒否）。リセット可否とプリセット
  注意書きを両GUIに表示し、停止後はホストドライバへの復帰を
  確認してログに残す。IOMMU グループが不完全な場合は
  明示的に承知した場合のみ試行する。カーネル引数に
  `intel_iommu=on amd_iommu=on iommu=pt` を付与済み。BIOS で
  VT-d/AMD-Vi が無効、または入れ子 QEMU では IOMMU グループが無く、
  UI と起動エラーで正直に表示して拒否する（偽装しない）。
- **CPU 仮想化命令**: KVM 時は CPU モデル host が既定で、
  invtsc を付与。VM ごとに**ゲスト内仮想化**（+vmx/+svm、カーネル引数
  `kvm-intel.nested=1 kvm-amd.nested=1`）と Hyper-V 拡張
  （hv_relaxed/hv_vapic/hv_time 等、自動＝Windows ゲスト＋KVM）を
  設定できる。TCG や nested 無効環境では理由を表示して起動拒否。
  ホスト概要に VT-x/AMD-V、EPT/NPT、nested、IOMMU（VT-d/AMD-Vi）
  の実検出結果を表示する。マシンタイプは pc (i440FX) / q35 を選択可。
- **ホスト情報**: CPU/負荷/メモリ/データ容量、加速方式（KVM/TCG を正直に表示）、
  QEMU バージョン、IP、証明書フィンガープリント、稼働時間、ログ。
- **本体 GUI**: デスクトップ＋ウィンドウシステム（落ち着いた
  ダークスレート地、タスクバー、スタートメニュー、デスクトップ
  アイコンをダブルクリックで起動）。ウィンドウはドラッグ移動、
  右下リサイズ、最小化/最大化/閉じる、Alt+Tab 切替、タスクバー
  切替に対応し、位置・サイズ・開いていたウィンドウはデータ
  領域（`gui-windows.conf`）に保存され再起動後も復元される。
  アプリは 11 個: ホスト概要（Web GUI URL＋PIN、PIN 再生成）、
  仮想マシン（一覧、起動/停止/リセット/強制停止/一時停止、
  新規作成、削除確認）、VM 設定（詳細設定エディタ、F2/E）、
  コンソール（ゲスト画面の定期更新、キー/テキスト送信、VNC 案内）、
  スナップショット（作成/ロールバック/削除）、ストレージ
  （使用量、テンプレート/ISO/フロッピーライブラリ、空フロッピー
  作成と A: への装着）、ネットワーク（ホスト IP、DHCP 再取得、
  VM 別 NIC/転送、ホストシリアル/USB デバイス一覧）、ログ、
  インストーラー、バックアップ/運用（バックアップ・設定履歴・APIトークン・ヘルス）、バージョン情報（A/B スロット、ロールバック）。
  スタートメニューから再起動/シャットダウン（確認付き）。
  描画は DRM/KMS ダブルバッファ＋ページめくり（VSync 同期、
  ハードウェアカーソル対応ドライバでは使用）が使える環境では
  そちらを、使えない環境では従来のフレームバッファ直描画へ
  自動フォールバックする（どちらで動いているかはホスト概要の
  描画 ms/fps の横とログに表示。`YADOOS_GUI_FB=1` で直描画を
  強制できる）。
  従来キー（E/C/Enter/矢印/P/I/R/S）もそのまま使える。
  日本語テキスト入力は不可（ASCII のみ、既存の日本語は保持）。
- **シリアルポート（RS-232C）**: VM ごとに最大 4 個。バックエンドは
  なし / ホストシリアルデバイス（`/dev/ttyS*`・`/dev/ttyUSB*`・
  `/dev/ttyACM*` を列挙表示、USB 名付き）/ TCP 待ち受け / TCP 接続 /
  ファイルログ / PTY / null。同じホストデバイスの二重使用や
  Web GUI・VNC とのポート衝突は検証で拒否する。
  **TokiOS で GPS+PPS を使う場合の注意**: シリアル（chardev）接続では
  モデム信号線（DCD）の状態や PPS タイミングはゲストへ正確に
  伝わらない。FTDI アダプタ自体を **USB パススルー**でゲストへ
  渡すのが正解で、シリアル接続は NMEA 文やコンソール用。
  ホスト側ドライバ（usbserial/ftdi_sio/cp210x/ch341/pl2303/cdc-acm、
  EHCI/xHCI）は同梱済み。
- **フロッピー**: 720K/1.44M/2.88M イメージ（.img/.ima/.vfd）の
  ライブラリ（Web GUI でアップロード/ダウンロード/削除、
  空 FAT12 イメージ作成は Web・本体 GUI 両対応）。VM へ最大 2 台
  （A:/B:）装着、書込禁止トグル、起動順序でフロッピー起動、
  稼働中のメディア交換・取り出し（Web GUI / 本体 GUI ストレージ）。
- **音声出力**: ホスト側に ALSA ドライバ同梱（オンボード HDA
  `snd_hda_intel`＋主要コーデック、USB オーディオ `snd_usb_audio`、
  AC97 世代 `snd_intel8x0`/`snd_via82xx`）。検出デバイスは
  ホスト概要・設定画面に列挙表示。VM のサウンド（HDA/AC97）の
  出力先は なし（破棄）/ ホスト出力（ALSA `default`、dmix で
  複数 VM がミックス）/ ALSA デバイス指定（`hw:0,0` は排他、
  `plughw:`/`default` は共有）。VM ごとの音量調整は QEMU audiodev に
  ないためゲスト側ミキサーで。出力先デバイスが無い場合は
  VM 起動がエラーで止まる（黙って無音にはしない）。
- **バックアップ**（v0.5.0）: VMごと/全VM＋設定/設定のみを
  `backups/` へ通常の tar（`.yadobak.tar`）で保存。VM定義・
  全ディスク（qcow2圧縮変換。接続イメージもコピーして含み、
  マニフェストに由来を明記）・UEFI NVRAM・SHA-256マニフェスト入り。
  停止中は完全整合、稼働中は QMP drive-backup のライブ
  バックアップで**クラッシュ整合**（電源断直後と同等、メモリは
  含まない）と明記する。CD/フロッピーメディアの中身と
  テンプレートは含まない（定義の参照のみ）。復元は同一ID上書き
  （確認入力＋停止中のみ）/新IDクローン（MAC・転送は再生成/解除）、
  チェックサム検証で破損アーカイブを拒否、容量事前確認。
  ダウンロード/アップロード、保持数（VMごと最新N件、既定3）、
  毎日HH:MMの自動バックアップ（全VM）。同時実行は1つに直列化。
  Web GUI「バックアップ」と本体GUI「バックアップ/運用」両対応。
- **ウォッチドッグ**（v0.5.0）: VMごとにクラッシュ時の自動再起動。
  QEMU異常終了のみ対象で、手動停止・ゲスト正常シャットダウン
  では再起動しない（手動停止後は次回手動起動まで無効）。
  最大再試行回数・指数バックオフ（2倍、最大600秒）・10分安定で
  リセット、ヘルスチェック（プロセスのみ/QMP応答/TCPポート、
  起動60秒後から15秒ごと・3回失敗で強制停止して再起動）。
  状態（累計再起動・最終クラッシュ・次回再起動・諦め）は
  Web/本 GUIとAPIに表示、全アクションをログ記録。
  TokiOS/SabaOSプリセットと低遅延プリセットでは既定で有効。
- **設定履歴**（v0.5.0）: 設定保存のたびに変更前の
  `yadoos.conf` を `config-history/` へ最大50件自動保存
  （日時・変更元 web/gui/import/restore/api・行差分数）。
  一覧・差分表示（Web）・確認付き復元（稼働中VM定義や
  ブリッジが変わる復元は拒否、復元自体も履歴に残る）。
  起動時に設定が壊れていれば `.bak` の次に最新の正常な
  履歴から復旧を試みる。
- **ホストヘルス/アラート**（v0.5.0）: SMART（smartctl同梱。
  健康状態・温度・通電時間・代替セクタ。仮想ディスク等で
  取得できない場合はその旨を正直に表示）、hwmon/thermal温度、
  データ容量使用率をホスト概要・本体GUI・全ページ上部バナー・
  ログで警告。しきい値（容量%/温度℃）はホスト設定で変更可。
- **CD稼働中交換 / オンライン・ディスク拡張**（v0.5.0）:
  稼働中VMのCD/DVDメディア交換・取り出し（未装着ユニットは
  ホット追加、両GUI）。ディスク拡張は稼働中 virtio/scsi で
  QMP block_resize（ゲスト側パーティション/FS拡張は別途必要）、
  非対応バスは理由付きで拒否。停止中拡張は全バス可。
- **Wake-on-LAN**（v0.5.0）: VMごとに有効化すると、NICのMAC宛て
  マジックパケット（UDP 9/7）をホストが受けてVMを起動する。
  最終受信時刻を表示。パケットがホストNIC/ブリッジまで届く
  ネットワーク構成が必要（実LANブロードキャストは実機未検証）。
- **APIトークン / Prometheusメトリクス**（v0.5.0）:
  Bearerトークン（SHA-256ハッシュ保存、作成時に1回だけ表示、
  読み取り専用/読み書きの2権限、失効可、両GUIで管理）。
  読み取り: `GET /api/status`・`/metrics`・画面キャプチャ。
  読み書き: 加えて `POST /api/vm/action`。`/metrics` は
  Prometheus形式でホスト（稼働時間・負荷・CPU・メモリ・容量・
  温度・アラート数・バックアップ）とVM（稼働・vCPU・メモリ・
  ディスク実使用・ウォッチドッグ再起動数）の実値を出す。
- **virtioドライバISO取得**（v0.5.0）: Windowsゲスト用
  virtio-win ドライバはライセンスのため同梱せず、公式配布元
  （fedorapeople.org）からワンクリックでダウンロードして
  イメージ一覧へ入れる（TLS検証、SHA-256をログ記録）。
  CD/DVDへ装着して使う。
- **インストーラー**: 本体 GUI / Web GUI から実機ディスクへ導入。
  起動ディスクは除外、二重確認、データ移行の選択、書き込み後検証付き。
  レイアウトは ESP 1 GiB ＋ 残り全部データ、最低 8 GiB。
- **ISOイメージ**（v0.5.1）: UEFI＋レガシーBIOS両対応のハイブリッドISO
  （El Torito＋isohybrid）。CD/DVD、Rufus（DDモード推奨）/
  balenaEtcher / dd で書いたUSB、Ventoy上のファイルのいずれからも
  ライブ/インストーラー環境が起動する。ライブモードでは
  「ライブモード：再起動で消えます、インストールしてください」と
  本体GUI/Web GUIにバナー表示し、データはRAMのみ（既存の
  YADODATAは勝手に使わない）。起動に使ったCD/USB/Ventoyメディア
  自体はインストール先から除外される。


- **実機運用セット**（v0.12.0）: ダッシュボード／ホスト画面に
  セットアップ進捗（必須項目の完了数と次の一手へのリンク。
  KVMが使えない場合は原因別の有効化ガイド。TCGで運用する
  場合は確認済みにできる）。診断バンドル生成（ホスト情報・
  設定・ログ・VM一覧をzip化。パスワード／トークン／Webhook
  URL等の秘密情報はマスク、IP/MACマスクも選択可）で不具合
  報告にそのまま添付できる。
- **外部バックアップ＋通知**（v0.12.0）: バックアップ
  アーカイブをUSB等のブロックデバイス（自動マウント→
  SHA-256検証コピー→世代整理→アンマウント、ext4/exFAT/
  NTFS/FAT32）またはマウント済みフォルダへコピー。バック
  アップ作成後の自動コピー、定期バックアップとの連携、
  設定バックアップ同梱に対応。NFS/SMBはカーネルモジュール
  が無いため未対応（マウント済みフォルダ方式で代替）。
  通知はWebhook（汎用JSON／Discord／Slack形式、認証ヘッダ
  対応）とSMTPメール（STARTTLS／暗黙TLS、平文ではパス
  ワード送信不可）。イベント種別・最低レベル・クールダウン
  で絞り込み、保存してテスト送信で実経路を確認できる。
  Webhook URL・認証ヘッダ・SMTPパスワードは画面に再表示
  されず、設定エクスポート／診断バンドルからも除去される。
- **リソース履歴グラフ**（v0.12.0）: ホストCPU・メモリ・
  データ容量・負荷・温度・ネットワークIOとVM別CPU/RSSを
  定期記録（間隔10〜3600秒、保持1〜90日。直近24時間は全
  サンプル、それ以前は10分平均に圧縮）。Web GUI
  「リソース履歴」で1時間〜30日のグラフ表示、JSONは
  `GET /api/history?range=24h`（1h/6h/24h/7d/30d/all、
  from/to指定も可）。
- **VMファイアウォール**（v0.12.0）: VMごとに最大64ルール
  （方向／拒否・許可例外／プロトコル／送信元・宛先CIDR／
  宛先ポート／メモ）。既定は全許可で書いたルールだけが
  上から順に適用される。保存で即時適用（稼働中でも再起動
  不要、nftables）。適用はブリッジNICのみ（NAT=user-mode
  通信はホストのnftablesを通らないため、画面で警告する）。
- **Secure Boot / TPM**（v0.12.0、x86_64/i386ゲスト）:
  VM設定でSecure Boot有効化（q35＋SMM、Microsoftキー
  登録済みNVRAMを自動作成）とTPM 2.0（TIS/CRB）／
  TPM 1.2（swtpmでエミュレーション）を選択できる。
  WindowsプリセットはSecure Boot＋TPM 2.0有効が既定。
  NVRAMの変数数／PK・KEK・db・dbx／SecureBootEnableと
  TPM状態の有無をVM画面で確認でき、停止中のみRESET確認
  付きでリセット可能。TPM状態はVMフォルダに保存され
  バックアップに含まれる（クローン復元では継承しない）。
  なおこれはゲスト側の話で、YadoOSホスト自体の起動は
  従来どおりSecure Bootオフが前提。
- **レトロ機追加**（v0.12.0）: PC-98／X68000／MSXが
  ゲスト31種に加わった。詳細は下の「レトロ機」節。
- **ストレージプール**（v0.13.0）: 追加ディスクをbtrfs
  プール（単体／ミラーraid1）として登録し、VMごとに配置
  プールを選べる。既存データパーティションは既定プール
  として従来互換。単体プールはディスク追加で容量拡張、
  ミラーは追加後にraid1へ再配置（balance）。作成・追加は
  対象ディスク明示＋`FORMAT <プールID>`確認必須で、起動
  ディスク・既存データ（YADOESP/YADODATA）・マウント中・
  swap使用中は拒否する。プール定義は宣言的設定
  （`pools=`）に保存され、VM自前ディスク実体はプール側に
  置いてVMフォルダからリンクする。バックアップはプール
  上のディスクも含めて取得し、復元は復元先VMの配置
  プールに従う。設定だけ別ホストへ移してもプール
  ディスク自体は付いてこない。
- **ライブマイグレーション／レプリケーション**
  （v0.13.0）: 別YadoOSホストをピア登録（アドレス＋
  相手のrw APIトークン、HTTPS、自己署名証明書は初回
  フィンガープリント固定）すると、稼働中VMを止めずに
  移せる。共有ストレージ不要でディスク転送込み
  （QMP migrate blk=true）。移行前チェック（互換性・
  相手のメモリ/空き容量・同一ID稼働）で理由付き拒否、
  進捗表示、失敗時は元VM継続（ロールバック）。成功
  すると元VMは移行済みマーク付きで停止し二重起動を
  防ぐ。x86_64/i386のみで、PCI/USBパススルー・TPM・
  Secure Boot・レトロ機等は理由付きで不可。
  レプリケーションはバックアップを相手へ送って停止
  状態の複製を保持（定期実行可）。障害時は相手側で
  手動起動する（元VMが止まっている確認が必要で、
  両方起動するとディスクが壊れる）。移行ストリーム
  自体は平文のため管理LAN内のみ。ピアトークンは
  設定エクスポート・診断バンドルから除去/マスクされる。
- **SPICEコンソール**（v0.13.0、x86_64/i386）: QXL
  ビデオ＋SPICEサーバー。既定はlocalhostのみで、Web
  GUIの認証済み画面から同梱spice-html5（LGPLv3+）で
  接続する。ゲストにspice-vdagentがあればクリップ
  ボード共有・解像度同期、音声出力先「なし」時は
  SPICE音声再生（Opus）。USBリダイレクトとマイクは
  ブラウザ版では使えない（USBリダイレクト用デバイスは
  用意するので外部クライアントでは使える）。外部公開は
  VMごと明示オプトイン＋専用パスワード（既定OFF）で、
  virt-viewer等から直接接続できるが平文セッションの
  ため管理LAN内のみ。本体GUIのコンソールは従来どおり
  VNC（本体はフレームバッファ直描画でSPICEクライアント
  描画基盤を持たず、同一画面はVNCで操作できるため）。
  閲覧のみロールはSPICE不可（読み取り専用が無いため）。

## ゲスト多アーキテクチャ（v0.13.0、全31種）

VM作成ウィザード／詳細設定（Web・本体GUI）でゲスト
アーキテクチャを選べる。FM TOWNS／X68000／MSXは同梱MAME、PC-98は同梱DOSBox-X、
それ以外はQEMUで、x86_64以外は
**TCGエミュレーション**（実機の概ね1/5〜1/20速度。保存・検証・
旧OS起動用で、常用サーバー用途ではない）。アーキを選ぶと
マシンタイプ／CPU／ファームウェア／ディスクバス／NIC／
ビデオへプリセットが適用され、不適合な設定（x86用CPU
モデル、UEFI非対応アーキへのUEFI、PCIパススルー等）は
理由付きで拒否される。コンソールはVNC＋シリアルログ、
スナップショット／バックアップはアーキ非依存（qcow2＋
設定の `arch=` をそのまま保持）。

| アーキ | マシン | ファームウェア | ディスク | NIC | ビデオ |
|---|---|---|---|---|---|
| x86_64 | pc/q35 | SeaBIOS/edk2 UEFI | virtio/IDE/SATA/SCSI | virtio/e1000/rtl8139 | std/virtio/cirrus |
| aarch64 | virt (Cortex-A72) | edk2 UEFI | virtio/SATA/SCSI、CDはscsi-cd（稼働中交換可） | virtio/e1000 | virtio-gpu |
| arm | virt (Cortex-A15) | edk2 UEFI | virtio-mmio、CDはscsi-cd（稼働中交換可） | virtio-mmio | virtio-gpu-mmio |
| ppc64 | pseries (POWER9、BE/LE両対応) | SLOF | SCSI/virtio | virtio | std |
| ppc | mac99 (G4) | OpenBIOS | IDE | sungem | std |
| sparc64 | sun4u | OpenBIOS | IDE/SCSI | sunhme | std |
| sparc | SS-5（RAM上限256MiB） | OpenBIOS | SCSI | lance（内蔵） | 内蔵 |
| riscv64 | virt,acpi=off | edk2 UEFI（OpenSBI+edk2） | virtio/SATA/SCSI、CDはAHCI | virtio | virtio-gpu |
| mips64/mips | malta | YAMON互換 | IDE | pcnet | std |
| s390x | s390-ccw-virtio | IPL | virtio-ccw/SCSI | virtio-ccw | なし（シリアル） |
| alpha | clipper | PALcode | IDE | e1000 | std |
| m68k | virt (68040) | 直接起動等 | virtio-mmio | virtio-mmio | なし（シリアル） |
| loongarch64 | virt | edk2 UEFI | virtio/SATA/SCSI、CDはscsi-cd（稼働中交換可） | virtio | virtio-gpu |
| i386 | pc/q35 | SeaBIOS/edk2 UEFI32 | virtio/IDE/SATA/SCSI | virtio/e1000/rtl8139 | std/virtio/cirrus |
| riscv32 | virt | OpenSBI | virtio | virtio | virtio-gpu |
| mipsel/mips64el | malta（LE） | YAMON互換 | IDE | pcnet | std |
| hppa | C3700 | SeaBIOS PA-RISC | SCSI | rtl8139 | std |
| sh4 | r2d | 直接起動等 | IDE | rtl8139 | 内蔵SM501 |
| microblaze | petalogix-ml605 | 直接起動等 | なし（カーネル直接） | onboard | なし（シリアル） |
| xtensa | virt | 直接起動等 | virtio | virtio | virtio-gpu |
| rx | gdbsim-r5f562n7 | 直接起動等 | なし | なし | なし（シリアル） |
| tricore | KIT_AURIX_TC277_TRB | 直接起動等 | なし | なし | なし（シリアル） |
| avr | mega2560 | -bios実行 | なし | なし | なし（シリアル） |
| hexagon | virt | 直接起動等 | なし | なし | なし（シリアル） |
| or1k | virt | 直接起動等 | virtio | virtio | virtio-gpu |
| fmtowns | FM TOWNS（MAME） | システムROM（持ち込み） | SCSI HDD（FMT-121、.hd） | なし | 内蔵（800x440等） |
| pc98 | PC-98（DOSBox-X pc98） | 内蔵BIOS（ROM任意） | HDI/NHD等 | なし | 内蔵（640x400等） |
| x68000 | X68000（MAME x68kxvi/x68000） | IPL/CG-ROM（持ち込み） | SCSI/SASI HDD | なし | 内蔵 |
| msx | MSX2（MAME nms8250） | C-BIOS同梱（実BIOS持ち込み可） | FDD/カートリッジ | なし | 内蔵 |

m68kのQuadra 800（q800）はMac ROM（著作権物）が必要なため
同梱せず、ROM不要のvirtマシンを採用した。

v0.9.0〜v0.10.0は実OSイメージで全アーキを起動検証し
（[docs/ARCH-VERIFY.md](docs/ARCH-VERIFY.md)）、判明した不具合を
直した。主なもの: aarch64/arm/loongarch64のCDはvirtio-scsi＋
scsi-cd接続（edk2にAHCIドライバが無く、virtio-blk CDは稼働中
交換不可だった。scsi-cdで稼働中交換・イジェクト可。ゲストが
マウント中でも強制イジェクトして交換する）、armは全デバイス
virtio-mmio化、riscv64はedk2 UEFI化、ppcはUSB既定なし、
ppc/sparc64はバルーンなし、sparcはRAM上限256MiB。
sparc64はOpenBIOSへ正式なboot-deviceパスを渡すよう修正し
OpenBSD/NetBSDのCD自動起動・pingを実証（Debian 13 ISOは
同方式でも未確認）。alpha e1000 ping、mips64 IDE認識
（Linuxでは認識、NetBSD pciideとは相性問題）も切り分け済み。
組み込み系アーキ（sh4/microblaze/xtensa/rx/tricore/avr/
hexagon/or1k）は公式OSイメージが無いためファームウェア/
ベアメタル実行までの実証。nios2/microblazeelはAlpineに
QEMUパッケージが無く未対応。

### カーネル直接起動（alpha / mips / mips64 / m68k等）

ブートファームウェアが無い（またはISO単体では起動しない）
アーキは、カーネルを直接渡す必要がある。手順:

1. メディアライブラリへカーネルファイル（拡張子なしELF、
   `.elf`/`.fs`/`.gz`等）と、必要ならinitrdをアップロードする。
   種別「カーネル/initrd（直接起動用）」として受け付ける。
2. VM詳細設定（Web・本体GUI）の「カーネル直接起動 / レガシー」で
   カーネル／initrdを選び、カーネル引数（`-append`、1行512文字
   まで。例: m68k NetBSDは `root=md0a`）を設定する。
3. 起動時に `-kernel`/`-initrd`/`-append` が渡る。ファイルの
   存在は起動時に確認し、無ければ理由を表示して起動しない。
   カーネルがgzip形式（NetBSDの `.gz` 配布等）の場合は起動時に
   自動展開して渡す（QEMUの `-kernel` が圧縮ファイルを読めない
   アーキがあるため。展開後256MiBまで、CRC検証あり）。

旧設定ファイルは空欄として読み込まれる（後方互換）。設定
エクスポート／バックアップの `vm.conf` にも保持される
（カーネルファイル自体はISOと同様メディアライブラリ側で管理）。

### レガシーDOS（プリセット「DOS」）

FreeDOS等で実証した構成のプリセット: BIOS / 1コア / RAM
64MiB / IDEディスク / NE2000 ISA（0x300/IRQ9）/ Cirrus /
Sound Blaster 16（0x220/IRQ5/DMA1,5）＋PCスピーカー /
USBなし / RTC localtime / HPET off / バルーンなし /
CPU Pentium II。フロッピードライブが無ければ空ドライブを
追加し、起動順はフロッピー→CD→ディスク。ファイル名に
`freedos`/`msdos`/`dos` を含むメディアはDOSプリセットを推定する。

- **MS-DOSは同梱しない**（著作権物）。正規に入手した自分の
  メディア（ISO/フロッピー/ディスクイメージ）をメディア
  ライブラリへアップロードして持ち込む。無償で使える
  [FreeDOS](https://freedos.org/) のLiveCD/Floppy Editionが
  そのまま起動することを実証済み（LiveCDフル使用はRAM
  256MiB目安、HDDインストールは64MiBで足りる）。
- CPUモデルに 486 / Pentium / Pentium II / Pentium III /
  qemu32 を追加。レガシーCPUモデルと icount（`-icount
  shift=N,sleep=on`、詳細設定で off/4/5/6/7）はTCG専用のため、
  指定時はKVMが使えるホストでもTCGで起動し、理由をログと
  起動結果に明記する。CPUモデルだけでは速度は落ちない
  （機能範囲のみ）。当時の速度に寄せるならicountを使う。
- サウンド選択肢に sb16 を追加（PCスピーカー同時有効）。
  **AdLibは提供しない**: QEMU 11.1.4で `adlib` デバイスが
  assertion crashすることを実証したため。FM音源はSB16内蔵で代替。
- NICに NE2000 ISA / NE2000 PCI を追加（ISAはx86のみ、
  I/O・IRQ固定のため1枚まで。他アーキでは理由付きで拒否）。
- パラレルポート（LPT1）をファイル出力にできる
  （詳細設定「パラレルポート」、`<VMフォルダ>/parallel.log`）。
- RAM下限は16MiB、フロッピーは1.2MB（1,228,800バイト）も可
  （アップロード・空イメージ作成とも）。
- **CGA/EGA専用デバイスは無い**（QEMUに存在しない）。
  VGA互換モードのみで、EGA/CGAレジスタ直叩きの一部は再現されない。
- **PC-98は不可**: QEMUにPC-98機種・デバイスが無く、IBM PC
  互換でもない。PC-98ソフトにはDOSBox-X（machine=pc98）等の
  専用エミュレータを使うこと。

### FM TOWNS（v0.11.0、プリセット「FM TOWNS」）

QEMUにFM TOWNS機種が無いため、同梱したMAME 0.285の
`fmtowns` ドライバで実行する。VM作成でプリセット
「FM TOWNS」またはアーキテクチャ `fmtowns` を選ぶと、
RAM 4MiB（1〜6MiB）/ CD-ROM 1台 / フロッピー2台 /
SCSI HDD（FMT-121、最大5台、raw `.hd`）/ FM・PCM音源
（ホスト音声出力へ）の構成になる。画面・キーボード・
マウスは既存コンソール（Web GUI／本体GUI／外部VNC）に
そのまま出る（MAMEにVNCが無いため、YadoOSが画面を
RFB化して通常のVNCポートで配信する）。

- **システムROM・TOWNS OSは同梱しない**（著作権物）。
  持ち込み手順: Web GUI「イメージ」へROMセットzip
  （`fmtowns.zip`等。中に `fmt_sys.rom` / `fmt_dos.rom` /
  `fmt_fnt.rom` / `fmt_dic.rom`、任意で `fmt_f20.rom`。
  `fmtowns/` フォルダ入り・大文字名も可）をアップロードし、
  VM設定（Web・本体GUI）の「FM TOWNS ROM」で選ぶ。
  不足ROMがあるzipはアップロード時に名前を挙げて拒否される。
  ROM未設定のまま起動すると、案内付きエラーで止まる
  （黒画面にはならない）。無償の互換ROM FreeTOWNS
  （`ROMS.zip`）も同じ手順で使えるが、実機ROMとは異なり
  全ソフトの動作は保証されない。
- CD-ROMは `.iso/.cue/.chd` 等、フロッピーは
  `.d88/.hdm/.xdf` 等と2HD 1232K raw、HDDは `.hd/.hdi/.chd`
  をメディアライブラリへアップロードして接続する。
  VM専用HDDはraw `.hd`（スパース）で作られる。
- 設定（`towns_rom=`含む）は通常どおり保存・復元・
  エクスポートされる。バックアップには設定・HDDに加え
  ROM zip自体も含める（復元だけで起動できるようにするため。
  アーカイブには著作権物が入るので取り扱いに注意）。
  内部スナップショットはraw HDDのため使えない（理由付き拒否。
  バックアップを使う）。稼働中のCD/フロッピー交換も未対応
  （停止してから設定で交換）。
- サイズ影響: MAMEバイナリ約409MB（圧縮後約120MB）を
  同梱するため、ISOはv0.10.0の約206MBから約267MBに増える。
  initramfsがRAM常駐のため、ホストRAMは4GiB以上を推奨
  （2GiBでは展開しきれず一部ライブラリが欠ける）。
  Alpineにmameパッケージが無く（edge/testingのみ）、
  必要ドライバだけの自前ビルドは検証範囲を超えるため、
  公式バイナリ同梱を選んだ。libGL/libpulseはヘッドレス
  実行で呼ばれないためスタブ化し、Mesa/LLVM一式は入れていない。
- 実ROM・実TOWNS OS/ソフトでの動作は未検証（入手できないため）。
  互換ROM FreeTOWNSでの画面表示まで実証済み
  （docs/fmtowns-freetowns.png）。

### レトロ機 PC-98 / X68000 / MSX（v0.12.0）

FM TOWNSと同じく、VM作成のプリセット／アーキテクチャ
`pc98` / `x68000` / `msx` で作る。画面・キー・マウスは
既存コンソール（Web GUI／本体GUI／外部VNC）にそのまま
出る。起動/停止/リセット/一時停止/スクリーンショット/
キー・テキスト送信対応。内部スナップショットはraw
メディアのため使えない（理由付き拒否。バックアップを
使う）。ROM zip・カートリッジはバックアップに含める。

- **PC-98**: DOSBox-X 2026.12.01（Alpine musl/SDL2向けに
  ソースからビルドして同梱）の `machine=pc98`。内蔵BIOS＋
  内蔵DOSで**ROMなしで起動**する。FONT.ROM／SOUND.ROM／
  BIOS.ROM／ITF.ROMは任意の精度向上用で、ROM zipで
  持ち込める（不足があっても起動可）。フロッピー
  （.fdi/.d88/.hdm等）2台、HDD（.hdi/.nhd等）、CD-ROM
  （.iso/.cue等）接続可。N88-BASIC ROMアプリは不可
  （DOSアプリ専用）。コンソールはXvfb＋x11vnc経由。
- **X68000**: MAME `x68kxvi`（16MHz/SCSI）優先、IPL V1.0
  のみのセットは `x68000`（SASI）に自動フォールバック。
  **システムROMは同梱しない**（著作権物）。ROM zip
  （`iplromxv.dat` または `iplrom.dat`、`cgrom.dat`、
  XVI用 `scsiinco.bin` 等）を「イメージ」へアップロード
  しVM設定で選ぶ。不足ROMは名前を挙げて拒否／案内付き
  エラーになる。Human68k等のOS・ソフトはディスク
  イメージ（.xdf/.d88/.hdi等）で持ち込む。
- **MSX**: MAME `nms8250`（MSX2、FDD＋カートリッジ
  2スロット）。フリーの互換BIOS **C-BIOS 0.29を同梱**
  しているため、ROMなしで起動してカートリッジ
  （.rom/.mx1/.mx2等、VM設定「MSXカートリッジ」で選択）
  が実行できる。C-BIOSにはMSX-BASICと実用的なディスク
  BIOSが無いため、BASIC/FDDソフトには実機BIOS ROM zip
  の持ち込みが必要（持ち込むとそちらを優先）。

## 構成

- 借り物: Linux カーネル（Alpine `linux-lts`、ドライバと KVM）、
  QEMU 11.1（`qemu-system-*` / `qemu-img`）、MAME 0.285
  （FM TOWNS／X68000／MSX用、Alpine edge/testingバイナリ）、
  DOSBox-X（PC-98用、ソースビルド）、swtpm（TPM用）、
  Xvfb＋x11vnc（PC-98コンソール用）、C-BIOS 0.29（MSX用）、
  systemd-boot の EFI バイナリのみ。
- 自作: Rust 単一バイナリが PID 1（マウント、モジュール modalias autoload、DHCP）と
  VM マネージャ（QMP ソケット直接制御）、本体 GUI、Web GUI。
- systemd・libvirt・シェル・DB なし。VM 定義は宣言的テキスト、状態は QMP から取得。
- 実機では `/dev/kvm` が実際に使える場合だけ KVM を使い、使えなければ
  TCG と正直に表示する（KVM のふりはしない）。想定実機は
  Dell PowerEdge R320（Xeon E5-2470 v2 / 32 GB）級の汎用 x86-64。

データパーティション上の配置:

```
/data/yadoos.conf            宣言的設定（ホスト＋VM＋テンプレート）
/data/vms/<VM ID>/disk.qcow2（2台目以降 disk2.qcow2 …）
/data/vms/<VM ID>/nvram.fd      UEFI VM のみ
/data/templates/<slug>.qcow2
/data/iso/<file>.iso（.cue/.chd等も）
/data/roms/<file>.zip        レトロ機ROM zip（持ち込み）
/data/floppy/<file>.img      フロッピーイメージ
/data/backups/               VM/設定バックアップ（.yadobak.tar）
/data/config-history/        設定履歴（最大50件）
/data/api-tokens.conf        APIトークン（SHA-256ハッシュのみ）
/data/gui-windows.conf       本体GUIのウィンドウ配置
/data/tls/                   Web GUI 自己署名証明書
```

## 試し方（Windows QEMU スターター）

1. `yadoos-v0.13.0-qemu-windows.zip` を展開する。
2. QEMU が無ければ `winget install -e --id SoftwareFreedomConservancy.QEMU`。
3. `run-qemu-windows.bat` をダブルクリック（空きポート自動選択、
   エラー時はウィンドウが残る）。
4. QEMU ウィンドウのコンソール画面に PIN が出る。コンソールに表示された
   `https://127.0.0.1:<port>/` を開き（自己署名証明書の警告は想定内）、
   PIN でログインする。
5. VM を作るか、SabaOS/TokiOS のイメージをテンプレートとして取り込んで
   クローンする。ゲスト VNC は VM 101 → `127.0.0.1:15901`（以降連番）。
   VM の詳細設定は Web GUI でも本体 GUI（F2）でも編集できる。

QEMU の中では入れ子仮想化が効かないため、ゲストは TCG エミュレーションで
遅い。テスト用ゲスト RAM は 256–512 MiB 程度が無難。実機では KVM になる。
全データは `yadoos-v0.13.0.img` の中に入るので、コピーすればバックアップ、
差し替えればリセット。

## 実機への導入

配布物は3種類ある。用途で選ぶ:

| 配布物 | 用途 |
|---|---|
| `yadoos-v0.13.0.iso` | 実機導入用。UEFI/BIOS両対応ライブ/インストーラー |
| `yadoos-v0.13.0.img` | 永続ディスクイメージ（QEMU / USBへDD書き込みしてそのまま使う） |
| `yadoos-v0.13.0-qemu-windows.zip` | WindowsでQEMU試用するスターター |
| `yadoos-v0.13.0-update.zip` | 導入済みYadoOSのA/B更新パッケージ |

ISOはCD/DVDに焼くか、Rufus（**DDモード推奨**。ISOモードでも
isolinux/BOOTX64.EFIから起動できる構成だが、ハイブリッド構造を
そのまま書くDDモードが確実）、balenaEtcher、`dd` でUSBメモリへ
書くか、VentoyのUSBへファイルとして置く。**Secure Bootはオフ**に
して、ブートメニューからそのメディアを選ぶ（UEFIでもレガシー
BIOSでも可）。

ISO起動はライブモードで、VM・設定はRAMのみで再起動で消える
（バナー表示）。ライブモードのアップロードは RAM 容量までで、
空きを超えるファイルは送信前に理由付きで拒否される
（v0.5.3 では転送途中でページが死ぬ不具合があった）。
大きい ISO/イメージを持ち込む場合は先にインストールすること。
OS アップデートのアップロードもライブモードでは受け付けない。本体 GUI か Web GUI のインストーラーで対象
ディスク（8 GiB 以上、起動メディア以外）を選ぶ。起動に使った
CD/USB/Ventoyメディア自体はインストール先から除外される。
対象ディスクは全消去される。二重確認（チェック＋`INSTALL` 入力 /
本体画面の確認ダイアログ）を通過しないと実行されない。
ライブモードで作ったデータを移行するかも選べる。インストール
後は対象ディスクからUEFIブートする（systemd-boot＋A/Bスロット）。

## NICの役割と攻撃面の分離（v0.6.0）

物理NICごとに役割を割り当てられる（Web GUI「ホスト設定＞
NICの役割」、本体GUIネットワーク画面の役割ボタン。MACアドレス
基準で保存され、再起動・USB抜き差し後も同じNICに適用される）:

- **管理用**: Web GUI / API / メトリクス / 外部VNC / Wake-on-LAN を
  受け付けるのはこのNICのIPだけ。
- **VMネットワーク用**: ブリッジ/NATのアップリンク専用。ホストIPを
  持たず（ブリッジ収容してもIPなしが強制される）、管理ポートは
  nftables ファイアウォールでも遮断される。VMゲストやVM側LANから
  ホスト管理IPへ到達する経路も、ゲスト用tap/内部ブリッジ入力での
  管理ポート遮断で塞ぐ。
- **兼用**（既定）: 従来通り管理＋VM両方。1枚しか無い環境向け。
- **未使用**: リンク停止、IPなし、ブリッジ収容不可。

防御は二重: 管理サービスは管理用IPにだけ bind し（接続受付時も
ローカルアドレスを再確認）、加えて nftables が管理ポート
（Web/HTTPS、VNC 5900-5999、WoL UDP 7/9）をVM用・未使用NIC、
内部ブリッジ、ゲストtapへの入力で drop する。役割変更は
ブリッジ変更と同じく60秒以内に確定しないと自動で戻る
（管理接続を失う変更からの復旧）。管理可能なNICが1枚も
残らない役割設定は拒否される。

実機構成例（オンボード tg3 ×2 + UGREEN CM648）: CM648 を
管理用、tg3 の1枚をVMネットワーク用（vmbr0アップリンク、
ホストIPなし）、もう1枚は未使用、のように分けると、VM側
ネットワークから管理画面は一切見えない。

正直な限界: 兼用NICをアップリンクにしたブリッジにゲストを
収容した場合、そのゲストは管理用と同一L2のためIP層では
区別できない（管理用NICはゲストとブリッジ共有しないこと）。
NAT（ユーザーネット）でVMを外へ出す場合、その出口が管理用
NICなら実質兼用になる。シリアルTCP待ち受けは利用者が明示
設定するゲスト露出として対象外。

## 対応NIC（v0.7.0）

ドライバは modalias で自動ロードされ、起動後のホットプラグ
（USB NIC・PCIe）でも認識する。ファームウェアは平文 .fw/.bin で
同梱（zstd圧縮のままでは読めない経路があるため）。
未対応NICは両GUIのネットワーク画面とホストページに
「ドライバなし: vendor:device」と表示される（VFIOでゲストへ
直接渡すことは可能）。リンク速度は 2.5/5/10/25/40/100Gbps まで表示。

| ベンダー | ドライバ | 代表例 |
|---|---|---|
| Intel | e100/e1000/e1000e/igb/igc/ixgbe/i40e/ice (+VF: igbvf/ixgbevf/iavf) | PRO/100〜I225/I226、X520/X540/X550、XL710、E810 |
| Realtek | r8169 (r8125/r8126含む) / r8152 (USB) | RTL8111/8125 2.5GbE、UGREEN CM648 (RTL8156BG) |
| Broadcom | tg3/bnx2/bnx2x/bnxt_en/b44 | NetXtreme、NetXtreme II 10GbE、NetXtreme-E |
| Mellanox/NVIDIA | mlx4_en/mlx5_core | ConnectX-3/4/5/6（ファームウェアファイル不要） |
| Marvell/Aquantia | atlantic/sky2/qede | AQtion 10GbE、Yukon、FastLinQ |
| Chelsio / QLogic | cxgb4/qlcnic | Terminator T4/T5/T6、QLCNIC |
| 仮想/クラウド | virtio_net/ena/gve/mana/enic | virtio、Amazon ENA、Google gVNIC、Azure MANA、Cisco VIC |
| その他 | sfc/be2net/amd_xgbe/ngbe/txgbe/tehuti/alx/atl1系/forcedeth/jme/sis190/via_velocity | Solarflare、Emulex、AMD 10GbE、Wangxun、Tehuti、Atheros、NVIDIA、JMicron |
| USB | r8152/asix/ax88179_178a/cdc_ether/cdc_ncm/cdc_eem/rndis_host/smsc95xx/smsc75xx/lan78xx/lan743x/rtl8150/dm9601/sr9700/mcs7830/pegasus/catc/kaweth/plusb/zaurus | 各種USB Ethernetドングル |

Wi-Fi は非対応（有線専用）。Mellanox の mlxsw スイッチ
ファームウェア（106MB）は同梱していない。bnxt_en はカード内
NVRAM ファームウェアで動く機種が対象。

## PCIeパススルー（v0.7.0強化）

- プリセット表示: GPU（GTX 1060 は .0+.1 同一VM・q35推奨）/
  NIC / NVMe / USBコントローラごとに注意書きとリセット可否を表示。
- IOMMUグループ単位が原則。グループに他デバイスが含まれる場合は
  まとめて同じVMへ渡すか、スロット変更、または「グループ不完全を
  承知」（ACSオーバーライド相当）で試行。ホスト必須デバイスが
  グループに含まれる場合は承知でも不可。
- NICは役割（管理用/兼用）・ブリッジ収容・ホストIPとの競合を
  検査し、競合時は理由を表示して拒否。役割をVM用/未使用にして
  ブリッジから外せば渡せる。
- NVMe/ストレージはマウント中・YadoOSパーティション保持時のみ
  拒否し、予備ディスクは渡せる。USBコントローラはキーボード/
  マウス接続時のみ拒否し、予備コントローラは配下ごと渡せる。
- VM停止後はホストドライバへの復帰を確認（再試行付き）して
  ログに残す。復帰失敗も警告ログで見える。
- IOMMUグループが無い場合は BIOS/UEFI で VT-d（Intel）/
  IOMMU・AMD-Vi（AMD）の有効化を案内する。

## セキュリティの正直な話

- Web GUI は **LAN 専用**。ユーザー名＋パスワード（管理者/操作者/
  閲覧のみロール、PBKDF2 ハッシュ保存、失敗ロックアウト、監査
  ログ）＋ HTTPS 自己署名。本体画面の 6 桁 PIN は管理者
  アカウント未作成時の初回セットアップ用で、管理者作成後は
  PIN 単独ログイン無効（ロックアウト時は本体 GUI のアカウント
  リセットで復旧）。
  （フィンガープリントを本体画面と Web GUI に表示）＋ セッション/CSRF/
  ログイン試行制限（同一送信元 5 回・全体 20 回失敗で 60 秒ロック）。
  PIN はログにも URL にも出さない（本体画面のみ）。
- VNC は既定で **localhost のみ**（パスワード＝PIN）。
  VM ごとの「外部VNCを許可」で LAN へ出す場合は PIN とは別の
  専用パスワードになるが、DES 認証は 8 文字上限で弱い。
  LAN 内のみ・ポート転送禁止。Web GUI 自体もインターネットへ
  公開しないこと。
- Web GUI は VM 作成・削除・実機インストールまでできる強い権限を持つ。
  PIN が漏れたらホストを乗っ取られたのと同じ。

## 正直な限界・未検証

- 実機（R320）での導入・KVM 性能・実 NIC は未検証。QEMU 入れ子（TCG）で検証済み。
  ISOの実機起動、実際のRufus/balenaEtcher/Ventoyでの書き込み・起動も
  未検証（QEMUのCD-ROM/USB接続とISO構造検査で確認）。レガシーBIOS
  起動時の画面はファームウェアのフレームバッファ次第で、実GPUでは
  未検証。ホスト起動のSecure Bootには対応しない（オフ必須。
  ゲスト側Secure Boot/TPMはv0.12.0で対応、実Windows 11での
  インストール完走は未検証）。
- ブリッジ接続は入れ子 QEMU 内で検証済み（内部ブリッジ＋DHCP 配布、
  物理 NIC 役の virtio NIC を vmbr0 へ接続してホスト IP 移行・確定・
  削除まで）。実 LAN・実 NIC での確認は実機待ち。
- PCI パススルー（GTX 1060 / VFIO）は実装済みだが、入れ子環境に
  IOMMU が無いため実 GPU での動作は未検証（列挙・可否判定・
  IOMMU 無し環境での起動拒否まで確認）。R320 実機＋BIOS で
  VT-d 有効化が前提。ゲスト内仮想化も実機 KVM での確認待ち。
  USB パススルーは実装済みだが、実 FTDI アダプタでの DCD/PPS 伝達は
  実機未検証（入れ子 QEMU では列挙・検証・vendor:product の
  ホットプラグ待ち・@bus:addr 不在時の起動失敗まで確認）。
- オンボード音声出力は実機未検証（入れ子環境にサウンドカードが
  無いため、ALSA audiodev 配線と不在デバイス時の起動失敗まで確認）。
  ALSA ユーザーランド＋音声モジュールで initramfs は約 2.8 MB 増えた。
- コンソールは自前 RFB 実装（Hextile/CopyRect/Raw）。ZRLE/Tight 非対応、VNC 音声なし。
- ライブラリイメージをそのまま接続したディスクの容量拡大は
  拒否する（v0.5.4〜、元イメージを壊さないため。VM 専用コピーに
  してから拡大する）。バックアップ中は対象 VM の起動/編集/削除/
  停止やホスト電源操作・更新・インストールが拒否される
  （競合防止。終わるまで待つ）。
- クラスタ/HA、LXC 風コンテナは当面やらない
  （単一ホストの堅さ優先）。ライブマイグレーション／
  レプリケーションはv0.13.0で対応したが、自動フェイル
  オーバー（HA）は無い。複製の起動は手動で、元VMの
  停止確認は運用者の責任。
- Windows スターターのダブルクリック経路は、bat の構文とポート選択ロジックを
  検証済みだが、実 Windows での最終確認は利用者側。
- A/B 健康判定は init 到達後のみ数えられる（上記の通り）。
  pending スロットはちょうど 2 回の試行を持ち、Web GUI が
  120 秒 listen しなければ watchdog が再起動して試行を数える。
- SMART・温度アラートは実ディスク/実センサーでは未検証
  （入れ子環境では取得不可表示と容量アラート経路を確認）。
  Wake-on-LAN は入れ子環境のUDP転送経由で確認済みだが、
  実LANのブロードキャスト到達は実機・実ネットワーク待ち。
  virtio-win ISO の実ダウンロードはv0.10.0で実取得を実証済み
  （837MiB、SHA-256記録はdocs/ARCH-VERIFY.md）。
- 設定ファイルが壊れた場合は最後に正常だった `.bak`（次に設定履歴）で起動し、
  Web/本 GUI に警告バナーを出す。壊れた原本は退避され、
  黙って上書きされない。データディスクが見つからず RAM のみで
  動作する場合は警告＋確認なしに VM を作成できない。

- v0.13.0新機能の未検証: 実機2台でのライブ移行・
  実ディスクでのプール運用（メンバー故障・degraded）、
  実SPICEクライアント／ブラウザでのspice-html5実接続、
  ゲストvdagentのクリップボード・解像度同期・音声、
  外部SPICE・USBリダイレクト。入れ子QEMU 2台では
  ミラープール作成・ディスク追加・プール配置VM起動・
  SPICE認証・ライブ移行・複製起動まで実証済み
  （docs/v0130-*.png、scripts/test-v0130-evidence.py）。
- v0.12.0新機能の未検証: 実機、実Windows 11のSecure Boot/
  TPMインストール完走、X68000/PC-98/MSX実機ROM・実ソフト、
  実USB外部バックアップ（実デバイスのマウント/取り外し）、
  実Webhook（Discord/Slack）・実SMTPサーバー、ブリッジ
  NICでのVMファイアウォール実通信遮断。入れ子QEMU内では
  セットアップ進捗・診断バンドル生成/ダウンロード・
  ローカルWebhook受信・履歴JSON・FWルール保存とVM起動・
  MSX（C-BIOS）/PC-98（DOSBox-X）起動画面・X68000 ROM
  なしエラー・Secure Boot+TPM VMのUEFI画面とNVRAM/TPM
  状態まで実証済み（docs/v0120-*.png、scripts/
  test-v0120-evidence.py）。

## ビルドとテスト

```sh
python3 build.py --zip   # .img＋.iso＋更新パッケージ＋Windowsスターターzip
python3 scripts/test-iso.py         # ISO起動（UEFI/BIOS/USB）＋ISOから導入テスト
cargo test --offline     # ユニットテスト
python3 scripts/test-yadoos.py      # QEMU 統合テスト（入れ子TCG、時間がかかる）
python3 scripts/test-multiarch.py   # 全ゲスト種の起動検証（31件）
python3 scripts/test-ab-v0120-v0130.py  # A/B更新 v0.12.0→v0.13.0
python3 scripts/test-v0130-evidence.py  # v0.13.0新機能の実動作証拠（2ホスト）
python3 scripts/test-installer.py   # インストーラー統合テスト
python3 scripts/test-multinic.py    # 2NIC単一アクティブ回帰
python3 scripts/test-nicroles.py    # 3NIC役割分離・自動復旧
python3 scripts/bench-gui.py <img>  # GUI負荷計測（アイドル/カーソル/ドラッグ）
```

ビルドには Alpine パッケージ取得のためのネットワーク、`mkfs.vfat`＋mtools、
`mkfs.ext4`、clang（ring の musl ビルド用）、zstd（NICファームウェア展開用）、
Rust（musl ターゲット）が必要。ISO生成用の xorriso / GRUB /
syslinux は Alpine パッケージから取得して使う（ホストへのインストール不要）。
`--no-iso` でISO生成を省略できる。root・マウント・ループデバイスは不要
（ファイルシステムはファイル内に構築する）。

Ubuntu 22.04 の場合:

```sh
sudo apt-get install -y python3 clang dosfstools mtools e2fsprogs zstd ovmf
rustup target add x86_64-unknown-linux-musl
python3 build.py --zip
```

成果物はプロジェクトの1つ上の階層に
`yadoos-v<版>.iso` / `.img` / `.img.gz` / `-update.zip` /
`-qemu-windows.zip` として出る。GitHub Actions でも同じビルドが回る
（CI は単体テスト必須・フルビルドは手動実行、タグ `v*` で
Release に成果物＋SHA-256 を添付）。

## ライセンス

MIT（[LICENSE](LICENSE)）。同梱する Linux カーネル、QEMU 等は各々のライセンスに従う。
