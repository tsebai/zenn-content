---
title: "Root済みQualcomm Androidから5G SA/NSAの3GPP RRC・NASを標準Wireshark 4.x（PCAPNG）で直接解析する"
emoji: "📡"
type: "tech"
topics: ["5g", "wireshark", "android", "network", "telecom"]
published: true
---

## はじめに：商用スマホ実機での 5G 無線レイヤ（L1/L2/L3）解析の課題

5G SA（Standalone）や NSA（EN-DC：LTE アンカー + NR n77/n78/n79）、キャリアアグリゲーション（CA）、VoLTE/VoNR の現場切り分けにおいて、Android 標準の公開 API（`TelephonyManager` / `CellInfo`）だけでは以下の限界があります。

1. RSRP/SINR が 1〜2 Hz の丸め平均値に制限され、キャリア別の RB（Resource Block）数、MCS、256QAM 比率、BLER、PUSCH 送信電力が見えない。
2. アンカー LTE 局の `SIB2` が `upperLayerIndication-r15` を報知しているだけで、実際には NR 側の RB 割当が `0` でも画面上は 5G アイコンが点灯する。
3. 従来の専用ログツールは独自バイナリ形式（`.dlf` 等）や高額な専用デスクトップ環境へのロックインが発生しやすい。

本記事では、**Root 済み 64 ビット Qualcomm Snapdragon 端末**で取得した 3GPP Layer 3（NR-RRC / LTE-RRC / NAS-5GS / NAS-EPS / IMS SIP）を、**カスタム DLL やプラグインを一切使わず標準の Wireshark 4.x（`LINKTYPE_WIRESHARK_UPPER_PDU = 252`）で直接デコードする手法**と、MIT ライセンスで公開した Wireshark 4.x 用 3GPP カラープロファイル [`wireshark-5g-nr-lte-profile`](https://github.com/tsebai/wireshark-5g-nr-lte-profile) の使い方を解説します。

---

## 1. DLT 252（`exported_pdu`）によるプラグイン不要の Wireshark 4.x 連携

Wireshark 4.x には標準で `nr-rrc`、`lte_rrc`、`nas-5gs`、`nas-eps`、`sip` のディセクタが組み込まれています。PCAPNG のインターフェース記述ブロック（IDB）に `LinkType = 252`（`WIRESHARK_UPPER_PDU`）を指定し、各パケット先頭に `EXP_PDU_TAG_DISSECTOR_NAME`（Tag 12）と方向識別用 IPv4 タグ（例：`10.0.0.1` = UE Uplink、`10.0.0.2` = Network Downlink）を付与することで、素の Wireshark 4.6 でそのまま ASN.1 ツリーが展開されます。

### Wireshark 4.x 用 5G/LTE プロファイルの導入（MIT Open Source）

実現場では `PCCH Paging` や `BCCH MIB/SIB` が大量に流れるため、専用プロファイルを用意しました。

```bash
git clone https://github.com/tsebai/wireshark-5g-nr-lte-profile.git
# macOS / Linux
bash ./wireshark-5g-nr-lte-profile/install.sh
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\wireshark-5g-nr-lte-profile\install.ps1
```

既存の `Default` プロファイルは変更せず、`5G-NR-LTE-Field` プロファイルのみを追加します。ツールバーにワンクリック用のフィルタボタン（`No Idle/Paging`、`5G NR`、`EN-DC / HO`、`NAS`、`UE Caps`、`SIP`、`Failures`）が自動配置されます。

> **Wireshark 4.x の LTE RRC フィルタ記述の注意点**：プロトコル名単体はアンダースコア（`lte_rrc`）ですが、個別の ASN.1 フィールド名はハイフン（例：`lte-rrc.rrcConnectionReconfiguration_element`、`lte-rrc.mobilityControlInfo_element`）になります。リポジトリ内の全ルールは `tshark 4.6.10` で構文検証済みです。

---

## 2. 実機キャプチャ検証①：5G SA（Standalone）Registration フロー

リポジトリ内の [`traces/01_5g_nr_sa_registration_rrc_nas5gs_uecap.pcapng`](https://github.com/tsebai/wireshark-5g-nr-lte-profile/blob/main/traces/01_5g_nr_sa_registration_rrc_nas5gs_uecap.pcapng)（テスト網 `PLMN 001-01` で OnePlus 8T `KB2003` から実測した 78 フレーム）を Wireshark 4.6.10 で開いた実画面です。

![Wireshark 4.6.10 5G SA Registration Request decoding](https://raw.githubusercontent.com/tsebai/wireshark-5g-nr-lte-profile/main/screenshots/01-wireshark-5g-sa-registration-profile.png)

`MIB` -> `SIB1` -> `RRCSetupRequest` -> `RRCSetup` -> `RRCSetupComplete`（内包された `NAS-5GS Registration request (0x41)`）-> `SecurityModeCommand` -> `UECapabilityInformation`（508 bytes）までを一気通貫で追跡できます。

---

## 3. 実機キャプチャ検証②：5G NSA（EN-DC B20 + n78 80 MHz）SCG 追加

次に、商用 5G NSA 環境（LTE B20 アンカー + 5G NR n78 80 MHz）での端末側 L1/L2 実測画面と、同時に記録した [`02_5g_nsa_endc_scg_addition_lte_nr_rrc.pcapng`](https://github.com/tsebai/wireshark-5g-nr-lte-profile/blob/main/traces/02_5g_nsa_endc_scg_addition_lte_nr_rrc.pcapng)（フレーム #8：1,180 バイトの `RRCConnectionReconfiguration`）です。

![OnePlus 8T 5G NSA n78 80 MHz L1/L2 Telemetry](https://raw.githubusercontent.com/tsebai/wireshark-5g-nr-lte-profile/main/screenshots/03-monitor-5g-nsa-n78-80mhz-dl.png)

![Wireshark 4.6.10 EN-DC nr-SecondaryCellGroupConfig spCellConfig](https://raw.githubusercontent.com/tsebai/wireshark-5g-nr-lte-profile/main/screenshots/02-wireshark-5g-nsa-endc-reconfig-profile.png)

LTE `RRCConnectionReconfiguration` 内の `nr-Config-r15: setup` -> `nr-SecondaryCellGroupConfig-r15` -> `spCellConfig` -> `reconfigurationWithSync` が色分け表示され、PSCell 同期失敗（`SCGFailureInformationNR`）や T304 RACH タイムアウトの切り分けが数秒で行えます。

また、手元に Wireshark がない環境では、16進数ペイロードをブラウザ上で即座に展開できる無料の **[Web 版 3GPP RRC / NAS デコーダー](https://hicelltek.com/ja/decoder/?utm_source=zenn_jp&utm_medium=article&utm_campaign=asia_launch)** でも同じフレームを検証できます。

---

## 4. 日本で中古測定用 Qualcomm 端末を選ぶ際の重要な注意点

上記キャプチャの取得に使用している Android アプリ **[HiCellTek Monitor](https://hicelltek.com/ja/network-signal-guru-alternative-5g/?utm_source=zenn_jp&utm_medium=article&utm_campaign=asia_launch)**（毎日 24時間ごとに累計 15分無料・カード登録不要）をはじめ、Qualcomm `/dev/diag` を利用するツールには端末選定の鉄則があります。

* **国内キャリア版（ドコモ `SC-xx` / `SO-xx`、au `SCGxx` / `SOGxx`、ソフトバンク版）は避ける**：SIMロック解除済みであっても `Bootloader unlock allowed: No` に固定されており、公式 OEM アンロックができません。
* **Google Pixel 6〜9（Tensor）は非対応**：Samsung 系モデムのため Qualcomm `/dev/diag` が存在しません。
* **推奨**：国内公開市場向け SIMフリー Xperia（`XQ-CQ44` / `XQ-BQ42` 等、購入前に `*#*#7378423#*#*` で `Bootloader unlock allowed: Yes` を確認でき n79 にも対応）、SIMフリー版 Motorola、またはグローバル版 OnePlus（`CPH2449` 等 ※国内利用時は技適・実験試験局等の法令要件を確認）の**測定専用サブ端末**を用意してください。

型番（SKU）別の対応モデム（X55 / X60 / X65 / X70）と中古相場は **[2026年版 Root ＆ DIAG 対応 Qualcomm 端末マトリクス](https://hicelltek.com/ja/qualcomm-smartphones-root-5g-layer3-diag-2026/?utm_source=zenn_jp&utm_medium=article&utm_campaign=asia_launch)** にまとめています。

---

## まとめ（個人検証からローカル5G 複数台運用まで）

* Wireshark 4.x 用プロファイル＆実測 `.pcapng`（MIT）：https://github.com/tsebai/wireshark-5g-nr-lte-profile
* 単一端末での現場調査・バンド固定・PCIロック・PCAPNG 出力：[HiCellTek Monitor 技術比較ページ](https://hicelltek.com/ja/network-signal-guru-alternative-5g/?utm_source=zenn_jp&utm_medium=article&utm_campaign=asia_launch)
* 工場・スマート施設の**ローカル5G（n79 / 4.7 GHz）**エリア構築やSIer向け屋内DWGウォークテスト・1〜6台同時制御・署名付き `HLOG` 竣工証跡：[ローカル5G (n79) 屋内ウォークテスト・竣工検査ガイド](https://hicelltek.com/ja/local-5g-n79-indoor-walk-test-alternative/?utm_source=zenn_jp&utm_medium=article&utm_campaign=asia_launch)
