# 実OS検証結果（2026-12-20、v0.9.0の根拠）

YadoOS同梱QEMU 11.1.4（TCG）で、各ゲストアーキテクチャの
プリセット構成のまま実OSイメージを起動し、ログイン／シェル到達・
ディスク認識・DHCP/ping・コンソールを確認した記録。
検証ホストは共有サンドボックス（1.5 CPU、他検証と競合）なので、
時間は「競合下のTCG実測」であり性能ベンチマークではない。
実機（KVM、x86_64のみ）や単独TCGではこれより速い。

使用イメージはすべて公式配布物でSHA-256照合済み。
**著作権物は一切使用していない**（MS-DOS、Mac ROM、Solaris等の
商用OS/ROMは未使用。FreeDOS/Alpine/NetBSD/OpenWrt/Debian portsと
FreeBASICのみ）。

証拠ファイルは検証時の `build/archverify/`（ログ・スクリーン
ショット・サマリ3件）。本書はその統合表である。

## 結果表

| アーキ | イメージ | 到達段階 | 時間（競合下TCG） | ディスク | ネットワーク | コンソール | 失敗原因とv0.9.0の修正 | 証拠 |
|---|---|---|---|---|---|---|---|---|
| x86_64 | （既存検証: TokiOS/SabaOS/Linux等） | ログイン○ | KVM実機速度／TCGは分単位 | virtio/IDE/SATA/SCSI○ | virtio/e1000/rtl8139○ | VNC+シリアル | — | 統合テスト |
| aarch64 | Alpine 3.25.1 standard aarch64 ISO | ログイン・シェル○ | 121.1s（再走） | vda 512MiB + CD vdb○ | eth0 DHCP・ping○ | シリアル+VNC | 旧プリセットはAHCI CDがedk2に見えずUEFI Shell落ち → **CDをvirtio-blk-pci（media=cdrom）化** | archverify-aarch64-virtiocd.log/.png |
| arm | Alpine 3.25.1 standard armv7 ISO | ログイン・シェル○ | 171.9s | CD vda + disk vdb○ | DHCP・ping○ | シリアル+VNC（640x480） | AHCI不可に加えAlpine armv7カーネルにPCIホスト無し → **全デバイスvirtio-mmio化**（disk/net/gpu/balloon/CD、USBなし） | archverify-arm-mmio.log/.png |
| ppc64 | Alpine 3.25.1 ppc64le ISO | ログイン○ | 292.7s | SCSI○ | virtio DHCP・ping○ | シリアル | —（プリセットのまま○） | archverify-ppc64.log |
| ppc | Debian 13.0.0 powerpc NETINST ISO | ログイン・uname ppc7400○ | GRUB約60s、言語選択約290s（手動操作込み） | sda 4GiB + sr0○ | sungem DHCP○ | VNC（OpenBIOS） | 旧プリセットのpiix3-usb-uhci+usb-kbdでキーボード死亡 → **usb既定none**。balloonもOpenBIOS未知PCIのため付けない | archverify-ppc.log、shot-ppc-*.png |
| sparc64 | OpenBSD 8.0 cd80.iso／NetBSD 11.1 sparc64 ISO（Debian 13 NETINSTは黒画面のまま） | インストーラ・シェル○ | OpenBSDインストーラ60.3s・ping63.4s、NetBSD sysinst97.8s・シェル100.0s・ping123.9s（競合下TCG） | wd0 4GiB + cd0○ | sunhme（hme0）静的IP ping○ | VGA／シリアル（ttya）両可 | `-boot order=d`ではOpenBIOSがCDのFCodeブートブロック評価で停滞（3OS共通）。**`-prom-env boot-device=/pci@1fe,0/pci@1,1/ide@3/ide@0/cdrom@1:f`（正式パス）で起動**するよう修正（下記再検証）。sun4vはfatal trapで不可。balloonは付けない | archverify-sparc64-openbsd-autoboot.log、archverify-sparc64-netbsd-autoboot.log、archverify-sparc64-openbsd-autoboot-vga.png |
| sparc | NetBSD 11.1 sparc ISO | sysinst・シェル○ | シェル37.9s、ping完了44.7s | sd0 512MiB + cd0○ | lance静的IP ping○ | シリアル+VGA | SS-5のRAM上限256MiB。旧max 512はQEMU起動拒否 → **max_ram 256化** | archverify-sparc.log |
| riscv64 | Alpine 3.25.1 riscv64 ISO | ログイン・シェル○ | 170.0s | vda + CD sr0/sr1（AHCI）○ | DHCP・ping○ | シリアル+VNC | 旧構成はOpenSBIのみでペイロード無し停止。edk2-riscvがビルドで剪定されていた → **edk2-riscv同梱＋UEFI化＋machine virt,acpi=off＋pflash unit0/1**。CDはAHCI維持（実証済み） | archverify-riscv64-edk2-ahci.log/.png |
| mips64 | NetBSD 11.1 evbmips-mips64eb INSTALLカーネル／OpenWrt 24.10.2 malta-be64 | sysinst・シェル○／rootシェル○ | NetBSD言語3.4s・シェル5.1s、OpenWrtシェル13.6s・ping30.6s | NetBSDではIDE未認識（pciide相性）、Linuxでは/dev/sda 512MiB○ | pcnet静的IP ping○（両OS） | シリアル | MaltaにブートFW無し → **カーネル直接起動必須**。CPUはNetBSD用既定（20Kc系）とLinux be64用MIPS64R2が両立せず既定維持＋注記（下記再検証） | archverify-mips64-netbsd.log、archverify-mips64-openwrt-be64.log |
| mips | OpenWrt 24.10.2 malta-be initramfs ELF | rootシェル○ | 19.6s | /dev/sda 512MiB○ | pcnet DHCP・ping○ | シリアル | 同上、**カーネル直接起動必須** | archverify-mips.log |
| s390x | Alpine 3.25.1 s390x ISO | ログイン○ | 約470s | vda 4GiB + sr0○ | eth0 DHCP・ping○ | シリアル | —（プリセットのまま○） | archverify-s390x.log |
| alpha | NetBSD 11.1 alpha ISO＋instkernel | sysinst・/bin/sh○ | 起動待ち込み約78s、再検証ping163.3s | wd0/cd0○ | e1000（wm0）静的IP ping○、rtl8139はre0認識・link active | VGA+キーボード必須（シリアル不可） | ISO単体はPALcodeプロンプトで停止（SRM無し）→ **カーネル直接起動必須**。旧ping不通はifconfig書式エラーでIP未設定が原因（下記再検証） | archverify-alpha.log、archverify-alpha-net-recheck.log、archverify-alpha-recheck-wm0ping.png |
| m68k | NetBSD 11.1 virt68k GENERIC＋inst-ramdisk | sysinst・シェル○ | 言語18.2s、シェル20.0s | virtio-blk ld0○ | virtio-net静的IP ping○ | シリアル（画面なし） | virtにブートFW無し → **カーネル+initrd直接起動必須**（-append root=md0a） | archverify-m68k.log |
| loongarch64 | Alpine 3.25.1 loongarch64 ISO | ログイン・シェル○ | 453.3s（GRUB約140s） | vda + CD vdb○ | DHCP・ping○ | シリアル+VNC | aarch64と同じAHCI不可 → **CDをvirtio-blk-pci化** | archverify-loongarch64-virtiocd.log/.png |
| DOS（x86_64） | FreeDOS 1.4 LiveCD/Floppy Edition＋FreeBASIC 1.10.1 DOS | CD/FDDブート・プロンプト・BASIC描画/音/マウス○、HDDインストール完走（Plain）・HDDブート○、日本語表示○、SB16 DMA再生○、CGA/EGA互換モード描画○、シリアル/パラレル出力○ | CDプロンプト約34.5s、FDDプロンプト手動込み29.3s | IDE HDD/CD○、FDD 1.44M○、512MiB HDDへFAT16インストール○ | NE2000 ISA＋mTCP DHCP・ping○（10.0.2.15取得、ゲートウェイ/DNS各4/4） | VNC（Cirrus） | 旧legacyプリセットはDOSに不向き → **dosプリセット新設**（下記） | dos-*.png/.log、dos2-*.png/.log、SUMMARY-dos.md、SUMMARY-dos2.md |

## DOS検証の要点

- 共通レガシー構成で実証: i440FX/BIOS、Cirrus、NE2000 ISA
  （0x300/IRQ9）、SB16（0x220/IRQ5/DMA1,5）＋PCスピーカー
  （`-machine pcspk-audiodev`、audiodev明示必須）、RTC
  localtime、HPET off、IDE HDD/CD、PS/2キーボード/マウス。
- FreeBASIC: SCREEN 13描画、PIT直叩き音階（WAV記録で周波数
  一致）、CTMOUSE+GETMOUSE、INKEY$を確認。`SOUND`/`PLAY`文は
  FreeBASIC 1.10.1非対応（PIT直叩きで代替）。CWSDPMI必須。
- JEMMEXでEMS 32MB/XMS、CTMOUSE PS/2、NE2000.COM初期化を確認。
- **AdLibは追加しない**: `adlib,iobase=0x388`単体でもQEMU
  11.1.4がassertion crash（sb16+adlib併用も同様）。SB16内蔵FMで
  代替する。
- CPUモデル（486/pentium等）は機能範囲のみで速度は落ちない。
  速度調整は `-icount shift=N,sleep=on`（TCGのみ）。
- CGA/EGA専用デバイスはQEMUに無い（VGA互換モードのみ）。
- PC-98は不可（QEMUに機種/デバイス無し、IBM PC互換でない）。
  代替はDOSBox-X（machine=pc98）等、別エミュレータの領分。
- 第2回追試（`SUMMARY-dos2.md`、証拠 `dos2-*`）で未実証項目を実証:
  - NE2000 ISA（Crynwr 11.4.3、0x60/IRQ9/0x300）＋mTCP DHCPで
    10.0.2.15取得、ゲートウェイ10.0.2.2/DNS 10.0.2.3へping各4/4。
  - 512MiB IDE HDDへLiveCDインストーラでパーティション作成→
    再起動→FAT16フォーマット→Plain DOS system導入完走
    （「Installation of FreeDOS 1.4 is now complete.」）、
    HDDのみで `C:\>` ブート・`ver`/`dir`確認。
    Full installationは競合下TCGで極端に遅く中断しPlainに切替
    （Full完走は未実証、互換性問題は観測されず）。
  - 日本語表示はDOS/V互換フリーウェアで実証:
    $FONTX.SYS＋DISPV.EXE /JP＋VGON16フォント＋COUNTRY=081,932で
    Shift_JISの漢字・かな・全角記号が描画○（640x480モード）。
    純正$DISP.SYS/$FONT.SYSは著作権物のため不使用。
    ドライバ/フォントは検証用取得でYadoOS同梱ではない
    （VGONは非商用無償・商用要連絡）。日本語入力（FEP）は未検証。
  - SB16 DMA再生○: DSPリセット応答0xAA、DMA1で8bit PCM
    約445Hz→約889Hzを再生し、WAV記録（1.978秒、ピーク25,600）で
    周波数成分を確認。FM/OPL実音は試行したがWAVに現れず未実証。
  - シリアルCOM1/パラレルLPT1出力○: DOSリダイレクトと直接
    ポートI/Oの両方でホスト側ファイルへ正確に出力。
    シリアル入力・パラレル入力は未検証。
  - CGA/EGA互換モード描画○: BIOSモード04h/06h/0Dh/0Eh/10h/12hで
    カラーバー描画確認。FreeBASIC SCREEN 8だけ図形が描画されない
    （BIOS 0Ehは○のためFreeBASIC gfxドライバ側の癖）。

## YadoOS経由（Web GUI/API実経路）検証

上表は同梱QEMU単体TCGでの実証。加えて、YadoOS v0.9.0イメージ
自体を外側QEMU（TCG、`qemu64,-svm`、4コア/3072MiB）で起動し、
Web GUI/API経由（ISO/カーネルアップロード→VM作成→起動→
画面API・シリアルTCP・テキスト送信）で実OSを起動した。
サンドボックスにKVMが無いため**二重TCG**であり、時間は単体
TCGの概ね10倍以上かかる。実機（KVMホスト）では内側は単体
TCG速度になる。証拠は `build/archverify/yadoos-*`、
駆動は `scripts/archverify-yadoos.py`。

| ゲスト | 経路 | 到達段階 | 時間（二重TCG） |
|---|---|---|---|
| mips OpenWrt 24.10.2（カーネル直接） | カーネルアップロード→作成→起動、シリアルTCP | カーネル起動→`Please press Enter to activate this console.` 到達（コマンド送信はpreinit中に早すぎ、ログイン未完） | プロンプトまで約380秒以内 |
| m68k NetBSD 11.1（カーネル+initrd直接） | `.gz`カーネル+ramdiskアップロード→作成→起動、シリアルTCP | sysinst言語選択到達、ld0/vioif0認識 | 335.1秒 |
| sparc NetBSD 11.1 ISO | ISOアップロード（83.8秒）→作成→起動、画面API | OpenBIOS→カーネル→microroot「Installation medium」プロンプト、sd0 1024MB/cd0認識 | 約407秒で観測打切り（プロンプト到達済み） |
| DOS FreeDOS 1.4 LiveCD | ISOアップロード（65.1秒）→dos構成→起動、画面API+テキスト送信 | isolinux→`D:\>`プロンプト、CTMOUSE PS/2、`ver`実行（FreeCom 0.86） | プロンプト約456秒、`ver` 550秒送信で応答 |
| aarch64 Alpine 3.25.1 ISO | ISOアップロード（245.1秒）→作成→起動、シリアル+画面 | edk2→GRUB「Linux lts」→`Booting 'Linux lts'`、表示はカーネルへ移行。ログインは1200秒打切りで未到達（二重TCGの遅さ。単体TCGでは121.1秒でログイン） | 1212.4秒打切り |
| riscv64 Alpine 3.25.1 ISO | ISOアップロード（20.1秒）→作成→起動、シリアル+画面 | OpenSBI→edk2→GRUB「Linux lts」→`Booting 'Linux lts'`。ログインは1200秒打切りで未到達（単体TCGでは170.0秒でログイン） | 1211.2秒打切り |

この経路で見つけた不具合と修正:

- **gzipカーネルが起動不可だった**: m68kで
  `could not load kernel '...GENERIC.gz'`。NetBSDはカーネルを
  `.gz`で配布するため、起動時に自動展開する純Rust inflateを
  追加（CRC検証、256MiB上限）。修正後は上表のとおりsysinst
  到達。alpha instkernel.gzでも展開結果が参照実装と一致する
  ことを確認。
- aarch64/riscv64とも旧構成の失敗（UEFI Shell落ち／OpenSBI
  停止）は再現せず、GRUBからカーネル起動まで進むことを実経路
  で確認。ログイン到達は単体TCG実証（上表）が根拠で、二重
  TCGでは時間内に届かなかったことを明記する。

## 未実証3件の再検証（sparc64 / alpha / mips64、2026-12-20）

同梱QEMU単体TCG、プリセット構成。イメージは公式配布物で
ハッシュ照合済み（NetBSD sparc64 ISOは公式SHA512一致、
SHA-256 `a782b26b…f4e` 694,026,240B。OpenBSD 8.0 cd80.isoは
公式SHA256 `b76fc71f…68e` 一致。OpenWrt malta-be64は公式
sha256sums `00cb3df6…bb3f` 一致）。証拠は
`build/archverify/archverify-{sparc64,alpha,mips64}-*` と
駆動スクリプト `build/archverify/recheck-*.py`。

### sparc64: boot-device正式パスでOpenBSD/NetBSD起動○

- 従来方式（`-boot order=dc`、IDE CD）ではNetBSD 11.1
  sparc64 ISO・OpenBSD 8.0 cd80.isoともOpenBIOSが
  「Evaluating FCode...」で停滞（各約7〜8分観測、CPU busy）。
  DebianのGRUB黒画面も同段階。`boot-device=cdrom`エイリアスは
  IDE CDに解決されず「Not a bootable FCode image」。
  LSI SCSI CDはOpenBIOSが「Cannot manage SCSI bus controller」。
  カーネル直接起動はNetBSD INSTALLがOpenBIOSプロンプト落ち
  （No valid state）、OpenBSD bsd.rdが例外0x30。
  sun4vはISO・直接とも即fatal trap 0x10（QEMU側）。
- OpenBIOSプロンプトで `show-devs` した正式パス
  `/pci@1fe,0/pci@1,1/ide@3/ide@0/cdrom@1:f` を
  `-prom-env boot-device=...` で渡すと自動起動する。
  OpenBSD 8.0: インストーラ60.3s、(S)hell、wd0 4096MB/cd0/
  hme0認識、静的IP ping○（63.4s）。ttya指定なしでもVGA画面に
  インストーラ表示○（スクリーンショット）。
  NetBSD 11.1: カーネル起動後root deviceに `cd0a` 回答が
  必要（空HD優先のため）で、sysinst言語97.8s、シェル100.0s、
  uname sparc64、hme0静的IP ping○（123.9s）。
- 修正: sparc64は `-boot order` の代わりにboot_order先頭から
  正式パスを生成して `-prom-env boot-device=` を渡す
  （`sparc64_boot_device`、CDは`:f`・ディスクは`:a`・
  ネットワークは`/pci@1fe,0/network@0`、単体テスト付き）。

### alpha: e1000 ping○（旧不通はifconfig書式エラー）

- e1000（wm0）とrtl8139（re0）を同時接続し再検証。
  `ifconfig wm0 inet 10.0.2.15/24 up` で1000baseT link、
  ping 2/2成功（163.3s、スクリーンショット）。
  rtl8139はre0として認識・100baseTX link active
  （旧スクリプトは存在しないrtk0名＋区切り漏れで未実行）。
- 旧ping不通の原因は、旧検証のifconfigがusageエラーとなり
  IPアドレスが設定されていなかったこと（当時スクリーン
  ショットにusage表示）。NIC/QEMU側の問題ではない。
  プリセット（e1000）変更なし。

### mips64: LinuxでIDE認識○、CPUは両立せず注記

- OpenWrt 24.10.2 malta-be64（Linux 6.6.93 mips64）を
  `-cpu MIPS64R2-generic` で起動: シェル13.6s、
  IDEディスクはata_piix経由 `/dev/sda` 512MiB認識○、
  pcnet静的IP ping○（30.6s）。NetBSDでIDE未認識なのは
  NetBSD pciideとMalta IDEの相性（Linux側・QEMU側ではない）。
- ただしCPUが両立しない: プリセット既定CPUではLinux be64が
  無出力（180s超）。MIPS64R2-generic/5KEcではNetBSD
  INSTALL_MALTA64が「panic: CPU type not supported」。
  5KcはNetBSD○・Linux無出力、Loongson-2F/I6400もNetBSD不可。
  共通CPUが無いためプリセットはNetBSD実証済みの既定CPUを
  維持し、noteにIDE未認識（NetBSD時）とLinux be64無出力を
  明記した。mips64elがMIPS64R2-generic固定なのと非対称だが、
  BE側はNetBSD実証を優先した判断。

## 既知の未実証・制限

- sparc64 Debian ISOはGRUB黒画面のまま（boot-device正式パスでも未確認。
  OpenBSD/NetBSDは同方式で起動実証、下記再検証）。sun4vはfatal trapで不可。
- mips64はCPU両立不可: 既定CPU（NetBSD用）ではLinux be64無出力、
  MIPS64R2系ではNetBSDがpanic。プリセットは既定維持＋注記。
- DOS: KVMでの動作、SB16 FM/OPL実音、日本語入力（FEP）、
  Full installation完走（Plain完走は実証済み）、シリアル入力・
  パラレル入力は未実証。NE2000 DHCP/ping、CGA/EGA互換モード描画、
  シリアル/パラレル出力、日本語表示、SB16 DMA再生、
  HDDインストール完走・HDDブートは第2回追試で実証済み。
- ~~virtio CD（aarch64/arm/loongarch64）はメディア交換不可~~
  → 下記「CD稼働中交換」検証でvirtio-scsi+scsi-cd化し解消。

## CD稼働中メディア交換（aarch64/arm/loongarch64、2026-12-20）

旧構成（virtio-blk-pci/device、media=cdrom）は起動できるが
QEMU仕様でメディア交換不可（HMP change/ejectが
"not removable"）。代替を同梱QEMU 11.1.4＋Alpine 3.25.1
公式ISOで実験した:

| アーキ | 代替構成 | 起動 | 稼働中交換（実測） |
|---|---|---|---|
| aarch64 | virtio-scsi-pci＋scsi-cd | edk2 VirtioScsiDxe→GRUB→ログイン119.3s、/dev/sr0 | eject -f→changeでラベル aarch64→armv7、ejectで空、changeで復帰○ |
| arm | virtio-scsi-device（mmio）＋scsi-cd | edk2→ログイン165.3s、/dev/sr0 | 同上 armv7→aarch64→空→復帰○ |
| loongarch64 | virtio-scsi-pci＋scsi-cd | edk2→ログイン339.7s、/dev/sr0 | 同上 loongarch64→armv7→空→復帰○ |

- AHCIは従来どおり不可（aarch64/loongarch64 edk2にAHCI
  ドライバ無しでUEFI Shell落ち、armはAlpineカーネルにPCI
  ホスト無し）。usb-storageもarmではPCI xhciがゲストから
  見えず起動メディアをマウントできない（既存ログ
  archverify-arm-usbcd/scsicdはPCI版で同様に失敗）。
- ゲストが起動メディアをマウント中だと通常のchange/ejectは
  "Device 'cd0' is locked..." で失敗する。製品側
  `change_cd` はlocked時に `eject -f` でトレイを強制開放
  してからchangeする（実ディスク引き抜き相当、ゲストには
  メディア変更イベントが届く）。
- 実装: `cd_bus_for_arch` のaarch64/arm/loongarch64を
  `scsi` 化（armのコントローラはvirtio-scsi-device）。
  CDは常時2ユニット提示（空ユニットが交換先）、稼働中交換の
  拒否は撤廃。arm/loongarch64の証拠ログは検証時の `build/cdverify/*-scsi.out`（aarch64は同手順・同結果）。

## virtio-win ISO実ダウンロード検証（2026-12-20）

製品コード `ops::download_virtio_win` を実際に走らせて
公式配布元から取得した（ignoredテスト
`virtio_win_real_download`、取得後に削除）。

- 旧URL `.../groups/virtio/virtio-win/...` は404だった
  （正: `groups/virt/virtio-win`）。修正済み。
- stable-virtioは301で `http://.../archive-virtio/
  virtio-win-0.1.302-1/virtio-win.iso` へリダイレクトする。
  旧コードはhttpリダイレクトを拒否していたため、同一
  ホスト/パスのhttpsへ格上げして追従するよう修正
  （平文ダウンロードはしない、TLS検証維持）。
- プロキシ必須環境向けに環境変数HTTPS_PROXY等の
  HTTP CONNECT（Basic認証含む、TLSは起源サーバと終端）
  に対応。遅いプロキシ経由ではCONNECT+TLSだけで60秒を
  超えたため、停滞タイムアウトを180秒化し、失敗時は
  最大3回まで再試行する。
- 結果: **成功**。877,373,440バイト（837MiB）、
  SHA-256 `303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d`、
  所要395秒（CONNECTプロキシ経由の実測、回線依存）。
  qemu-img検証・ISO判定を通過し、メディアライブラリへ
  保存される経路まで確認した。

## ゲストアーキ拡張検証（Alpine qemu-system-* 残り全部）

Alpine v3.25 community の `qemu-system-*` を全数確認し、未同梱だった
13種（i386 / riscv32 / mipsel / mips64el / hppa / sh4 / microblaze /
xtensa / rx / tricore / avr / hexagon / or1k）を追加した。
ゲストアーキは x86_64 を含め27種。

見送り（理由明記）:

- **nios2 / microblazeel**: Alpine に `qemu-system-nios2` /
  `qemu-system-microblazeel` パッケージが無い（上流QEMUには
  ターゲットがあるがAlpine未ビルド）。microblaze は
  petalogix-ml605（リトルエンディアン構成）で代替。
- **ppc64 BE**: 別バイナリは不要。`qemu-system-ppc64` はBE
  ターゲットで、pseriesゲストはBE/LE両対応（エンディアンは
  ゲストOSが決める）。LE（Alpine ppc64le、上表）とBE
  （Debian ppc64、下表）の両方を実証し、プリセット表示を
  「PowerPC64 BE/LE」に改めた。
- **sh4eb / xtensaeb / sparc32plus**: Alpineにパッケージはあるが
  BE変種・派生ターゲットで、対応ゲストOSがほぼ無くISOが
  各約4MB増えるため見送り。

### 結果表（追加分）

| アーキ | プリセット | イメージ | 到達段階 | 時間（競合下TCG） | ディスク | ネットワーク | コンソール | 備考・修正 | 証拠 |
|---|---|---|---|---|---|---|---|---|---|
| i386 | pc / qemu32 / virtio disk・NIC / std / SeaBIOS（UEFI32可）/ uhci | Alpine 3.25.1 standard x86 ISO | ログイン・シェル○（uname i686） | ログイン121.7s、ping129.8s | vda 2GiB○、CDはAHCI○ | virtio-net DHCP・ping○ | VGA+シリアル | フロッピー/サウンド/パラレル/レガシーCPUはx86系として許可。KVM経路も有効化（実機KVM未実証）。edk2-i386 UEFI32でも同ISOがGRUB起動（35sで「Booting 'Linux lts'」） | archverify-i386.log/.png、archverify-i386-uefi.png |
| riscv32 | virt / OpenSBI / virtio / virtio-gpu / xhci | 自作ベアメタルELF（SBI putchar） | OpenSBIバナー＋ペイロード実行○ | 即時 | virtio-blk-pci接続○ | virtio-net-pci接続○ | シリアル+VNC | 公式配布のriscv32 OSイメージが無いため実OS未検証。32bit edk2は無くカーネル直接起動必須 | archverify-riscv32-hello.log |
| mipsel | malta / IDE / pcnet / std | OpenWrt 24.10.2 malta-le initramfs ELF | rootシェル○ | シェル11.2s、ping80.8s | /dev/sda○ | pcnet link up・静的IP ping○ | シリアル | カーネル直接起動必須 | archverify-mipsel.log |
| mips64el | malta / MIPS64R2-generic / IDE / pcnet / std | OpenWrt 24.10.2 malta-le64 initramfs ELF | rootシェル○（uname mips64） | シェル18.7s、ping96.9s | /dev/sda○ | pcnet link up・静的IP ping○ | シリアル | **Malta既定CPUは32bitで64bitカーネルが無出力** → プリセットCPUをMIPS64R2-genericに固定 | archverify-mips64el.log |
| hppa | C3700 / SeaBIOS PA-RISC / SCSI（if=scsi）/ rtl8139 / 内蔵画面 | Debian 13.0.0 hppa NETINST ISO | インストーラUI○ | 235.7s | sda 2GiB○、sr0○ | rtl8139 PCI認識○（ドライバ未確認） | シリアル（インストーラ描画） | **空ディスクを先に起動してHALTしCDを試さない** → `-boot order` をhppaにも適用。SCSIバスは-device不可のためlegacy -drive if=scsi（CDはindex2） | archverify-hppa.log |
| ppc64（BE） | pseries / POWER9 / SCSI / virtio-net / std（既存） | Debian 13.0.0 ppc64 NETINST ISO | GRUB→インストーラUI○ | GRUB29.1s、インストーラ139.6s | virtio-scsi認識○ | virtio-net認識○ | シリアル | BE/LE両対応の実証（LEは上表Alpine ppc64le） | archverify-ppc64be.log |
| sh4 | r2d / IDE / rtl8139 / 内蔵SM501、RAM64MiB固定 | — | ファームウェア無し・生存確認○ | — | IDE接続○ | rtl8139接続○ | シリアル | 公式配布のr2d用OSイメージが無い（Debian sh4は現行portsに無く、NetBSD landiskはsh4eb別機種）ため実OS未検証。カーネル直接起動必須 | test-multiarch |
| microblaze | petalogix-ml605 / ディスク無し / オンボードNIC / 画面無し | — | 生存確認○ | — | 無し（バス無し） | オンボードAXI Ethernetを`-nic`で接続○ | シリアル | 公式配布の無料OSイメージが無い（PetaLinuxはベンダ配布）ため実OS未検証。カーネル直接起動必須 | test-multiarch |
| xtensa | virt / virtio / virtio-gpu / xhci | — | 生存確認○ | — | virtio-blk-pci接続○ | virtio-net-pci接続○ | シリアル+VNC | 公式配布のxtensa OSイメージが無いため実OS未検証。カーネル直接起動必須 | test-multiarch |
| rx | gdbsim-r5f562n7 / 全て無し | — | 生存確認○ | — | 無し | 無し | シリアルのみ | RX62Nマイコン用シミュレータ。OSは無くELF直接実行のみ | test-multiarch |
| tricore | KIT_AURIX_TC277_TRB / 全て無し | — | 生存確認○ | — | 無し | 無し | シリアルのみ | AURIX車載マイコン用。OSは無くELF直接実行のみ | test-multiarch |
| avr | mega2560 / 全て無し | 自作ベアメタルELF（USART0） | シリアル出力○ | 即時 | 無し | 無し | シリアル（USART） | **-kernelでは実行されず-bios（フラッシュ）が必要** → avrのカーネル欄は-biosとして渡すよう修正。initrd/appendは理由付き拒否 | archverify-avr-hello.log |
| hexagon | virt / 全て無し | — | 生存確認○ | — | 無し（virtioバス無し） | 無し | シリアルのみ | 公式配布のhexagon OSイメージが無いため実OS未検証。カーネル直接起動必須 | test-multiarch |
| or1k | virt / virtio / virtio-gpu / xhci | — | 生存確認○ | — | virtio-blk-pci接続○ | virtio-net-pci接続○ | シリアル+VNC | 公式配布のor1k OSイメージが無いため実OS未検証。カーネル直接起動必須 | test-multiarch |

使用イメージは公式配布物でSHA-256照合済み（Alpine x86、
OpenWrt malta le/le64、Debian ports snapshot 2025-12-06の
hppa/ppc64）。ベアメタルELFは検証用に自作したもので、
リポジトリには含めていない。

### 設計上の扱い

- ディスク/NIC/CDバスが無い組み込みボード（microblaze / rx /
  tricore / avr / hexagon）は、ディスクバス`none`・NICモデル
  `none`（microblazeは`onboard`）を新設し、プレースホルダ定義を
  接続しない。CD装着・接続イメージ・ブリッジ/転送は理由付き拒否。
  スナップショットも理由付き拒否。
- カーネル直接起動必須アーキ（既存alpha/mips/mips64/m68k＋
  riscv32/mipsel/mips64el/sh4/microblaze/xtensa/rx/tricore/avr/
  hexagon/or1k）は、カーネル未指定で起動すると劣化メッセージで
  明示する（無言ハングに見せない）。
- シリアルポート数は実機UART数で制限（単一UARTボードは1個、
  avrは4ch）。
- 設定保存は既存の`arch=`キーそのまま（旧設定はx86_64として
  読める。往復テストで全27種確認）。
- 両GUIともアーキ選択はARCHES表駆動のため自動で選択可能。
  ディスクバス/NICモデルの選択肢に`none`/`onboard`を追加。

### サイズ影響

追加バイナリ13本＋ファームウェア（edk2-i386-code /
hppa-firmware / opensbi-riscv32）の実測（build.py完走）:
initramfs 177,984,831バイト、ISO 205,877,248バイト
（v0.9.0の151,930,880バイトから+53,946,368バイト、約+54MB）。
同梱qemu-system-*は27本。`scripts/test-multiarch.py` は
全26アーキ（x86_64除く）＋qcow2スナップショットで27/27合格、
`cargo test` 107件合格。

## FM TOWNS（v0.11.0、MAME fmtowns）

QEMUにFM TOWNS機種が無いため、同梱MAME 0.285のfmtowns
ドライバで実行する28種目のゲスト。システムROMは著作権物の
ため未同梱（持ち込み）。検証は互換ROM FreeTOWNS
（ROMS.zip、検証用に取得、リポジトリ・成果物には含めない）
で行った。

| 項目 | 結果 |
|---|---|
| ROMなし起動 | MAMEが `fmt_sys.rom NOT FOUND` 等を出し exit 2。YadoOS側は起動前に案内付きエラーで拒否（黒画面にしない） |
| ROM zip検証 | 不足ROM名を挙げてアップロード拒否。deflate/stored、fmtowns/接頭辞、大文字名対応 |
| 画面表示 | FreeTOWNSで800x440フレーム取得、互換ROM警告画面を表示（docs/fmtowns-freetowns.png）。Lua `screen:pixels()` → 自前RFBサーバ → 既存VNCコンソール |
| 入力 | ioportフィールド列挙済み（キーボード/PF1-20/パッド/マウス）。RFBキー・マウス→Luaブリッジ |
| メディア | CD .iso/.cue/.chd、フロッピー .d88等、SCSI HDD（-scsislot fmt121 -hard1、.hd）接続経路実装 |
| 音声 | SDL ALSA経路（-sound sdl）。実機音声出力は未検証 |
| 実ROM/実TOWNS OS | **未検証**（入手できないため）。互換ROMは実機ROMと異なり全ソフト動作は保証されない |

注意: Alpine GroovyMAMEは `-video soft`＋SDL dummyで
switchres probingにハングするため `-video none -noswitchres`
必須。RAMオプションは1M/2M/3M/4M/5M/6Mのみ。

## レトロ機 PC-98 / X68000 / MSX（v0.12.0、29〜31種目）

| 機種 | エンジン | ROM | 検証結果 |
|---|---|---|---|
| PC-98 | DOSBox-X 2026.12.01（musl/SDL2ソースビルド同梱）＋Xvfb＋x11vnc | 内蔵BIOSでROMなし起動可。FONT.ROM/SOUND.ROM等は任意持ち込み | 入れ子QEMU内YadoOSで起動し、RFB経由スクリーンショット取得（docs/v0120-pc98-dosbox.png、1280x800）。専用HDDはraw .img＋IMGMOUNT -sizeジオメトリ指定 |
| X68000 | MAME `x68kxvi`（XVI優先）/`x68000` | 持ち込み必須（cgrom.dat＋iplromxv.dat等）。CG-ROMは著作権物のため未同梱 | ROMなし起動を不足案内付きで拒否（docs/v0120-x68000-norom.txt）。multiarchでもROMなしexit 2確認。実ROM・実ソフト未検証 |
| MSX | MAME `nms8250`＋C-BIOS 0.29同梱（BSD系ライセンス同梱） | ROMなしでカートリッジ起動可。MSX-BASIC/FDDは実機BIOS持ち込み | C-BIOS画面544x466取得（docs/v0120-msx-cbios.png）。実BIOS・実ソフト未検証 |

multiarchは既存26 QEMUアーキ＋FM TOWNS＋レトロ3種＋
qcow2スナップショットで31/31合格。

PC-98表示経路の注意（実証で判明・修正済み）:
- Xvfbはキーマップ生成にxkbcompをpopen()するため
  `/bin/sh`が必須。YadoOSはシェルを持たないので、
  `/bin/sh`→`/init`シンボリックリンク＋initのargv0分岐で
  最小`sh -c`（単一コマンドexecのみ、シェル構文拒否）を
  提供する（src/minish.rs）。`/var/lib/xkb`も必要。
- SDL2 X11ドライバはlibXcursor/libXssをdlopenするため
  両パッケージを同梱し、SDL_VIDEODRIVER=x11を明示。
- x11vnc `-rfbauth`ファイルは固定鍵のビット反転が必須
  （`x11vnc -storepasswd`と一致する単体テスト付き）。

## ストレージプール／移行／SPICE（v0.13.0）

ゲスト種は31種のまま（新規アーキなし）。x86_64/i386ゲストに
QXLビデオ＋SPICEコンソールが追加され、ホスト側にbtrfs
ストレージプール（単体／ミラーraid1）とピアホストへの
ライブマイグレーション（QMP migrate blk=true、ディスク
転送込み）／レプリケーションが入った。検証は
scripts/test-v0130-evidence.py（YadoOS 2台入れ子QEMU）で、
ミラープール作成・プール配置VM起動・SPICE WebSocket
REDQ認証・ライブ移行後のゲスト画面・複製起動を確認する。
実機・実SPICEクライアント・ゲストvdagent実動作は未検証。
