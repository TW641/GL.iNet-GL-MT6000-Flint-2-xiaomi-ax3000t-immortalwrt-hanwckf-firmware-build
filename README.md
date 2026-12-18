# [TW641 — GL.iNet GL-MT6000 (Flint 2) ImmortalWrt 自動化雲端編譯專案（純血 `mt_wifi v7.6.7.2` + SAEnguine 資安修復）](https://tw641.github.io/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/)

> [!IMPORTANT]
> **商務與技術合作洽談（僅限研發與商務合作）：** 如果您有樣機寄送、樣機實測、外部研發、開發協作、開箱測試、深入評測、業務合作、商業合作或夥伴關係等相關需求，可透過我於 GitHub 公開之 Email 聯絡我（組織：[https://github.com/TW641](https://github.com/TW641)｜個人：[https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)）。
>
> **Business & Technical Collaboration Inquiries (R&D & Commercial Only):** If you have needs related to hardware sample shipping, hands-on sample testing, external R&D, development collaboration, unboxing tests, in-depth technical reviews, business or commercial cooperation, or strategic partnerships, please reach out via the public email listed on my GitHub profiles (Organization: [https://github.com/TW641](https://github.com/TW641)｜Personal: [https://github.com/TWShiyuLiou1997](https://github.com/TWShiyuLiou1997)).

**[繁體中文說明](#專案特色與架構設計)** | **[原廠實戰修補實績 (GL.iNet v4.11.5)](#原廠實戰修補實績與時間軸)** | **[English Guide](#english-overview-glinet-gl-mt6000-flint-2)** | **[模組化 SAEnguine 補丁倉庫](https://github.com/TW641/MediaTek-MTK-SAEnguine-Wi-Fi-vulnerabilities-mt_wifi-backport-patches)** | **[原作者 Xiaomi AX3000T 說明（原樣保留於頁尾）](#original-upstream-repository-readme-xiaomi-ax3000t)**

> 本倉庫保留原作者的 **Xiaomi AX3000T** 編譯腳本與設定檔原樣不動，並額外建立一套 **100% 獨立隔離的 GL.iNet GL-MT6000 (Flint 2) 雲端自動化編譯架構**，同時支援 **`hanwckf` (`21.02`)**、**`Yuzhii0718` (`21.02`)** 與 **`chasey-dev` (`25.12` / Linux 6.12)** 三大開發者分支。

---

## 原廠實戰修補實績與時間軸

本專案所連動之 **`mt_wifi` SAEnguine 資安修補方案** 不僅完成開源社群雙核心實編驗證，更實際協助硬體原廠於最短時間內完成量產韌體資安修補與發版：

| 日期（UTC+8） | 關鍵里程碑與可驗證紀錄 |
|---|---|
| **2026-12-16 ~ 12-17** | 完成 MediaTek 閉源 `mt_wifi v7.6.7.2` SAEnguine 補丁之雙核心向下移植與 `0 fuzz / 0 offset / diff -ruN` 位元級驗證，公開提交 **[Yuzhii0718 PR #11](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/pull/11)**（Linux `5.4`）與 **[chasey-dev PR #161](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/pull/161)**（Linux `6.12.118`），並於 **[chasey-dev Issue #157](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/issues/157)** 同步技術驗證進度。 |
| **2026-12-17** | 主動將經過雙核心驗證之完整修補程式碼與 `v7.6.7.2` / `v7.6.7.3` 穩定性及射頻功率分析報告交付予 **GL.iNet 管理層與研發團隊**；同日獲原廠高層確認研發團隊正基於所提供之程式碼推進驅動修補並規劃於本週發版。 |
| **2026-12-18** | GL.iNet 正式發布 **GL-MT6000 (Flint 2) 穩定版韌體 `v4.11.5`**，完成 `mt_wifi` WPA2/WPA3 安全性漏洞修補（**[官方韌體下載頁](https://dl.gl-inet.com/router/mt6000/stable)**｜**[v4.11.5 Release Notes](https://dl.gl-inet.com/release/router/release/mt6000/4.11.5)**）。 |

---

## 專案特色與架構設計

1. **與原倉庫 AX3000T 設定 100% 徹底隔離**
   - 所有 GL-MT6000 Workflow **絕不載入** 原倉庫給小米 AX3000T (`mt7981`) 使用的 `.config`、`diy-part1.sh`、`diy-part2.sh` 與 `files/`。
   - 改為直接拉取三家開發者各自官方的 **`defconfig/mt7986-ax6000.config`**，並自動偵測子目標（`mt7986` / `filogic`）鎖定單機編譯 `glinet_gl-mt6000`，徹底消除 `mt7981` 殘留、舊版 `21.02` 套件污染與 LAN IP 誤改問題。
2. **純血 SDK `v7.6.7.2` 無線驅動三件套 + 滿血 `mt7986-fw-20240823`**
   - 編譯前強制清除 `dl/` 中與本次建置無關的歷史舊版（`7.6.6.1`）與 `7.6.7.3` 壓縮包，於 `make download` 後以白名單與**精確數量 `== 3`** 雙重斷言驗證，確保全程僅使用純血三件套：
     - `mt79xx_20231229-4012a0.tar.xz`（`mt_wifi v7.6.7.2`）
     - `mt79xx_conninfra_20231229-f2fa25.tar.xz`（`conninfra 20231229`）
     - `warp_20231229-5f71ec.tar.xz`（`warp 20231229`，`chasey-dev` 另可於執行時自選保留上游 `20250408`）
   - 同步鎖定滿血射頻韌體 `mt7986-fw-20240823`、`CONFIG_WARP_CHIPSET="mt7986"`，並關閉 `CONFIG_MTK_MEMORY_SHRINK` 低記憶體壓縮。
3. **連動模組化 SAEnguine 資安補丁（雙層 SHA256 強制校驗）**
   - 自動從 **[TW641/MediaTek-MTK-SAEnguine-Wi-Fi-vulnerabilities-mt_wifi-backport-patches](https://github.com/TW641/MediaTek-MTK-SAEnguine-Wi-Fi-vulnerabilities-mt_wifi-backport-patches)** 拉取對應 Commit 與核心版本的 `dry quilt refresh`（`0 fuzz / 0 offset`）補丁包，完成壓縮包與每支 `.patch` 雙層 SHA256 驗證後套用。
   - 完整涵蓋 **SAEnguine 全套修補**、**Fortify RSNXE 邊界檢查 (`037-3`)**、**RRM `snprintf` 溢位 (`038`)**、**QoS 幀驗證 (`039` / `023-qos`)** 與 **Header-Translated RX 埠安全綁定 (`041`)**。
4. **全程可追溯與 RootFS 自動實測偵測**
   - 編譯完成後自動解析產出的 RootFS，於 Release 頁面直接列出實測預設 **LAN IP、帳號密碼與 2.4G / 5G Wi-Fi 狀態**。
   - 每次發版皆隨附完整 `audit_trace.txt`（含與官方 `defconfig` 差異比對與 `warp` 實證比對）、`modular_patch_sha256.txt`、`build.log` 與 `md5sum.txt`。

---

## 支援的三大家開發者分支與 4 支 Workflow 對照表

| Workflow 檔案 | 開發者分支 | ImmortalWrt 系列 | 預設鎖定基準 Commit (`pinned`) | Linux 核心 | 無線驅動與補丁目錄 |
|---|---|---|---|---|---|
| [`https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-hanwckf-mt7986_glinet_gl-mt6000.yml`](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-hanwckf-mt7986_glinet_gl-mt6000.yml) | **[hanwckf](https://github.com/hanwckf/immortalwrt-mt798x)** | `openwrt-21.02` | [`07a9d298`](https://github.com/hanwckf/immortalwrt-mt798x/commit/07a9d298f2bba66b1e274bf4b8b1949d920ad8d1) | `5.4.284` | 純血 `7.6.7.2` 三件套（`patches-7673/` 殼） |
| [`https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-Yuzhii0718-mt7986_glinet_gl-mt6000.yml`](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-Yuzhii0718-mt7986_glinet_gl-mt6000.yml) | **[Yuzhii0718](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf)** | `openwrt-21.02` | [`8539f125`](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/commit/8539f125f69c7b29d50e1e0067b0acddd6833014) | `5.4.302` | 純血 `7.6.7.2` 三件套（`patches-7673/` 殼） |
| [`https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-chasey-dev-25.12-mt7986_glinet_gl-mt6000.yml`](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-chasey-dev-25.12-mt7986_glinet_gl-mt6000.yml) | **[chasey-dev](https://github.com/chasey-dev/immortalwrt-mt798x-rebase)** | `25.12` | [`6b6cb497`](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/commit/6b6cb49719cc3ec228ee373fe767ddf48c525a70) | `6.12.118` | 原生 `7.6.7.2`（`patches-7672/`，可選 `warp` `20231229` 或 `20250408`） |
| [`https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-all-matrix-mt7986_glinet_gl-mt6000.yml`](https://github.com/TW641/GL.iNet-GL-MT6000-Flint-2-xiaomi-ax3000t-immortalwrt-hanwckf-firmware-build/blob/master/.github/workflows/build-immortalwrt-all-matrix-mt7986_glinet_gl-mt6000.yml) | **All-in-One 三合一矩陣** | `21.02` + `25.12` | 上述三家同步鎖定 | `5.4` + `6.12` | 一鍵同時編譯三家（`target=all`）或任選單一家 |

> **如何選擇版本？**
> - 追求 **最高成熟度與長期穩定**：優先選 **`hanwckf` (`5.4.284`)** 或 **`Yuzhii0718` (`5.4.302`)**（後者附帶較新 5.4 LTS 小版核心更新）。
> - 想要 **Linux 6.12 新核心、`firewall4` / `nftables` 與最新 25.12 套件生態**：選 **`chasey-dev` (`6.12.118`)**。

---

## GL-MT6000 專屬可選擴充檔（零污染機制）

若您 Fork 本倉庫後想為 GL-MT6000 額外加裝套件或微調設定，無需修改原作者檔案，只需於倉庫根目錄建立以下**獨立命名檔案**即可由 Workflow 自動載入：

| 檔案 / 資料夾名稱 | 作用範圍 | 用途說明 |
|---|---|---|
| `.config.mt6000` | `hanwckf` / `Yuzhii0718` (`21.02`) | 追加自訂套件設定（附加於官方 `defconfig/mt7986-ax6000.config` 之後） |
| `.config.mt6000.2512` | `chasey-dev` (`25.12`) | 追加 `25.12` 專屬自訂套件設定 |
| `diy-part1-mt6000.sh` | 全部 GL-MT6000 Workflow | 於 `feeds update` 之前執行的自訂 feeds 腳本 |
| `diy-part2-mt6000.sh` | 全部 GL-MT6000 Workflow | 於 `make defconfig` 之前執行的客製化腳本 |
| `files-mt6000/` | 全部 GL-MT6000 Workflow | 覆蓋至韌體 RootFS 的自訂檔案目錄 |

---

## 刷機與首次登入安全須知

1. **升級刷機**：下載對應版本的 `*-squashfs-sysupgrade.bin`，於 LuCI「系統 → 備份/升級」刷入。
2. **跨大版本務必清空設定**：由 `21.02`（Linux 5.4）升級至 `25.12`（Linux 6.12）或由原廠 GL.iNet 韌體轉刷時，請務必**取消勾選「保留設定」**（或透過 U-Boot Web 刷入），避免舊版 UCI 設定衝突。
3. **首次登入與 Wi-Fi 加密**：請依該次 Release 頁面自動偵測顯示的預設 LAN IP 與帳密登入後台，並於首次開機後立即設定 `root` 密碼與 2.4G / 5G Wi-Fi WPA2/WPA3 加密密碼。

---

## English Overview: GL.iNet GL-MT6000 (Flint 2)

This repository preserves the original upstream **Xiaomi AX3000T** workflow untouched while adding a **fully isolated, reproducible cloud-build pipeline for GL.iNet GL-MT6000 (Flint 2)** across **`hanwckf` (`openwrt-21.02` / Kernel `5.4.284`)**, **`Yuzhii0718` (`openwrt-21.02` / Kernel `5.4.302`)**, and **`chasey-dev` (`25.12` / Kernel `6.12.118`)**.

- **Real-world vendor security impact (`GL.iNet v4.11.5`)**: Following verified dual-kernel backport PRs ([Yuzhii0718#11](https://github.com/Yuzhii0718/immortalwrt-mt798x-hanwckf/pull/11) & [chasey-dev#161](https://github.com/chasey-dev/immortalwrt-mt798x-rebase/pull/161)), the complete `mt_wifi` SAEnguine patch set and stability analysis were shared directly with GL.iNet leadership & R&D on **2026-12-17**, who confirmed active driver integration based on the provided code the same day. On **2026-12-18**, GL.iNet shipped official **GL-MT6000 Stable Firmware `v4.11.5`** addressing the `mt_wifi` WPA2/WPA3 security vulnerabilities ([Download Page](https://dl.gl-inet.com/router/mt6000/stable) | [Release Notes](https://dl.gl-inet.com/release/router/release/mt6000/4.11.5)).
- **Zero cross-device config pollution**: Builds directly from each upstream maintainer's official `defconfig/mt7986-ax6000.config` and locks single-device compilation to `glinet_gl-mt6000`.
- **Pure SDK `v7.6.7.2` driver trio + `mt7986-fw-20240823`**: Physically strips unrelated `7.6.6.1` and `7.6.7.3` tarballs from `dl/` before `make download` and asserts exact 3-tarball purity afterward (`mt79xx_20231229-4012a0`, `mt79xx_conninfra_20231229-f2fa25`, and `warp_20231229-5f71ec`; `chasey-dev` also allows opting into upstream `warp 20250408` via workflow input).
- **Verified SAEnguine security backports**: Pulls SHA256-verified, `0-fuzz / 0-offset` modular patch bundles directly from [TW641/MediaTek-MTK-SAEnguine-Wi-Fi-vulnerabilities-mt_wifi-backport-patches](https://github.com/TW641/MediaTek-MTK-SAEnguine-Wi-Fi-vulnerabilities-mt_wifi-backport-patches) and publishes full audit traces (`audit_trace.txt`, `modular_patch_sha256.txt`, `build.log`, `md5sum.txt`) alongside auto-detected default LAN/Wi-Fi parameters in every Release.

---

## Original Upstream Repository README (Xiaomi AX3000T)

> 以下為原作者（Xiaomi AX3000T 原始倉庫）之完整 `README.md` 內容，與其原版 AX3000T Workflow 一併完整保留。

### Project Overview  

This project utilizes GitHub Actions to compile [Hanwckf's ImmortalWrt](https://github.com/hanwckf/immortalwrt-mt798x) firmware and the corresponding [U-Boot](https://github.com/hanwckf/bl-mt798x). 
It is primarily configured for building the Xiaomi AX3000T router firmware, providing a convenient firmware building process.  

本项目利用 GitHub Actions 编译 [Hanwckf's ImmortalWrt](https://github.com/hanwckf/immortalwrt-mt798x) 固件及相应的 [U-Boot](https://github.com/hanwckf/bl-mt798x)。 
其主要配置用于构建小米 AX3000T 路由器固件，提供便捷的固件构建过程。

### Default Configuration  

- **Default LAN IP**: `192.168.31.1`  

- **默认 LAN IP**: `192.168.31.1`  

### Custom Build  

If you need to customize the firmware configuration, feel free to fork this repository and modify it according to your requirements. 

如果您需要自定义固件配置，请 Fork 项目并根据您的需求进行修改。

### License  

This project is licensed under the Apache 2.0 License. Please see the [LICENSE](LICENSE) file for details.

该项目依据 Apache 2.0 许可证进行授权。有关详细信息，请参阅 [LICENSE](LICENSE) 文件。
