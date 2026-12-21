# 硬體驗證矩陣

[English](HARDWARE_VERIFICATION.md) | **繁體中文**

最後更新：2026-12-20（Framework Crate 0.9.11）

本文件區分「已在實體硬體驗證」、「僅有單元測試」與「尚未驗證」的行為。它記錄
驗證證據，不代表對所有 Framework 機型、韌體版本或 Windows 設定皆成立。

## 狀態定義

- **實機已驗證**：透過已安裝的程式在實體 Framework 筆電上操作，並觀察到
  EC／UI 行為。
- **僅單元測試**：以模擬 EC 或純邏輯測試涵蓋；未進行真實硬體寫入或感測器
  失效注入。
- **尚未驗證**：本輪驗證沒有實機證據。

## 驗證矩陣

| 路徑 | 狀態 | 證據／備註 |
|---|---|---|
| 手動風扇模式、單風扇（duty 設定與滑桿調整） | 實機已驗證 | 2026-12-20，已安裝的 Framework Crate 0.9.11，Framework Laptop（Intel Core Ultra Series 1／Meteor Lake，單風扇）。以提權自動化滑鼠／鍵盤操作驗證 Manual 92%，以及滑桿調整 29% 與 79%。 |
| 還原 Auto／韌體風扇控制 | 實機已驗證 | 同一輪：托盤 **Exit** 顯示手動模式警告；**Restore Auto & Exit** 將風扇控制還原給韌體。 |
| 手動模式跨重新啟動保留 | 實機已驗證 | 同一輪：重新啟動後恢復儲存的 Manual 模式。 |
| Curve 設定還原與穩定執行狀態 | 實機已驗證 | 同一輪：還原 Curve 設定後讓程式以 Curve 模式執行，當日 `app.log` 有 0 筆 WARN／ERROR。未另外量測溫度追蹤精度。 |
| 95°C 熱保護下限（非電池溫度高於 95°C 時至少 90% duty） | 僅單元測試 | 由單元測試涵蓋，包括高於 90% 的 duty 不會被壓低。未在實機測試；未進行熱測試。 |
| 過期、缺失、僅電池或無效溫度的 failover | 僅單元測試 | unified 與 per-fan 路徑皆有單元測試。未在實機進行感測器移除／失效注入。 |
| 速率限制、30 秒重送與 failover throttling | 僅單元測試 | 由單元測試涵蓋。本輪未在實機另行觀察。 |
| 多風扇 per-fan duty 與逐風扇曲線（Unified off） | 僅單元測試 | 僅模擬 EC 測試。沒有 Framework 16 或 Framework Desktop 多風扇硬體可用。 |
| Intel CPU Power PL1／PL2 套用、讀回、驗證與 rollback | 本輪尚未驗證 | 既有單元測試涵蓋解碼／驗證路徑，但 0.9.11 實機驗證流程未重測 MSR 寫入或 PawnIO 載入。 |
| AMD RyzenSMU 唯讀診斷與實驗性寫入 | 尚未驗證 | 沒有 AMD 硬體可用。請依 [Ryzen_Power_Testing.zh-TW.md](Ryzen_Power_Testing.zh-TW.md) 的清單進行。 |
| PawnIO 模組下載、handle-relative 驗證、promotion、rollback 與崩潰復原 | 僅單元測試 | 新的 handle-relative promotion／recovery 行為有單元測試，包含目錄路徑被替換後仍錨定原 handle。需網路與提權的端到端模組測試仍為 ignored，未執行。 |
| 登出 SYSTEM 交接工作與登出行為 | 本輪尚未驗證 | 0.9.11 手動測試未執行。工作無法執行時，依文件使用 **Restore Auto & Exit** 作為 fallback。 |
| 崩潰／強制終止行為與睡眠／休眠 resume | 本輪尚未驗證 | 文件中的限制仍存在；本輪未進行強制終止或睡眠／休眠測試。 |
| Installer 建置、升級與卸載守衛 | 部分檢查 | 版控中的 installer 來源已用 Inno Setup 6 在本機編譯成功（未安裝）。提權安裝／升級／卸載與 DACL 守衛情境本輪未執行。 |

## 手動驗證檢查清單

未來進行實機驗證時使用本清單。任何 EC／MSR 寫入、模組安裝、排程工作註冊或
熱失效測試都須先取得維護者核准；請使用可拋棄硬體或可復原設定。

1. 記錄日期、Framework 機型、CPU／平台、Windows 組建、Framework Crate 版本與
   執行檔 hash；備份 `%APPDATA%\framework-crate\config.toml`。
2. 從 Program Files 以管理員權限執行已安裝程式，先從 Auto 模式開始並確認風扇
   由韌體控制。
3. 切換到 Manual，設定 92%，再依序調整 79% 與 29%；確認 UI 與風扇反應跟隨
   每次變更且沒有錯誤。
4. 開啟托盤 **Exit** 並確認出現手動模式警告；選擇 **Restore Auto & Exit**，
   確認韌體風扇控制已還原。
5. 重新啟動程式，確認儲存的 Manual 模式恢復；再切回 Auto 並還原預期的 Curve
   設定。
6. 讓程式以 Curve 模式持續執行，檢查當日 `%APPDATA%\framework-crate\app.log`
   是否有非預期的 WARN／ERROR。
7. 僅在明確核准且具備安全測試方案的環境下，驗證 95°C 下限與過期／缺失／僅電池／
   無效溫度的 failover。不要在正式機器上刻意加熱，或在沒有可復原方案時注入不安全
   的感測器數值。
8. 在多風扇硬體（Framework 16 或 Framework Desktop）關閉 Unified，設定不同的
   per-fan duty 與曲線，逐一確認每個風扇。
9. 在 AMD 硬體上，先依 [Ryzen_Power_Testing.zh-TW.md](Ryzen_Power_Testing.zh-TW.md)
   的階段式清單驗證，再嘗試任何實驗性寫入。
10. 記錄實際結果、截圖或日誌片段與任何失敗；回報前移除序號、token 與其他私人
    資料。

只有當對應步驟已在實體硬體執行並記錄觀察結果後，該路徑才能標記為
**實機已驗證**。
