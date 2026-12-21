# strace 改用 eBPF：即時可行性與成本先導驗證

2026-12-21，在既有 Ubuntu 22.04／Linux 6.8.0-138-generic 隔離 VM 的同一次開機完成。三版本共 120 筆計時，另保留 36 筆暖機，每個大小／狀態／版本暖機三次，再測十次，三版本每一輪以固定種子打亂順序。這是受控程式的先導結果。

## 實測結果

表列就緒後完整檢查時間中位數，單位 ms，包含資料取得、解析、既有指紋／IBLT、差異還原與核對。每個目錄為一般檔案另加 16 個目標，S/L 記錄還包含 . 與 ..。

| 一般＋目標 | 狀態 | strace 收 S，程式記 L | eBPF 收 S，程式記 L | eBPF 收 S 與最外層 L |
|---|---|---:|---:|---:|
| 64＋16 | 正常 | 12.838 | 9.537 | 11.535 |
| 64＋16 | 過濾 16 項 | 13.579 | 9.977 | 11.557 |
| 512＋16 | 正常 | 51.081 | 41.214 | 49.994 |
| 512＋16 | 過濾 16 項 | 49.799 | 41.539 | 49.353 |

三版本的 S、L 原始項目及差異逐輪完全相同。60 筆正常計時均未告警，60 筆受控過濾計時皆告警並核對還原 16 項。所有 eBPF 計時與暖機樣本的讀取／提交失敗、配對錯誤、perf lost 計數均為零。另由保存的 strace 文字、C 程式輸出及 eBPF payload 離線重播核對。

512＋16 項時，只替換 strace 的就緒後時間中位數約降低 19.3%（正常）與 16.6%（過濾）。連 L 端改為逐項返回探針時，本原型成本回到約 49～50 ms，與原版接近。未將單開機十次重複宣稱為多開機統計證據。

## 計時與實作範圍

- eBPF 編譯、附掛系統呼叫探針與建立 perf 通道共 990.251 ms，只有一次測量，另計，不含 Python/BCC 匯入與 C 編譯。探針不是零成本。
- 每次檢查從受控程式已輸出 PID 且在閘門等待、探針準備好之後開始，至比較與還原核對完成。新程序建立至閘門及完整請求時間另保存在 CSV，原始輸出與 JSON 的落盤在計時外。
- L 返回探針的附掛在閘門前另計，不能把這項成本當成消失。每筆 L 附掛時間與中位數見 measurements.csv／VERIFICATION.json。本原型每次重新附掛，沒有宣稱已實作觀測器／符號快取。
- 三版本都保留同一個 C 程式的完整 readdir64 輸出作 oracle。eBPF L 版本另外從真正交還程式的外層返回點取得相同項目，沒有為此移除 oracle 輸出成本。
- strace 版沿用 scan_library.py 的命令、解碼及相同比較流程。S eBPF 以 sys_enter/sys_exit_getdents64 讀取實際返回緩衝，沒有改為讀目錄真值。
- eBPF L 正常時掛 libc readdir64，受控過濾時掛 fixture_filter.so 的 readdir64 返回點，符合此測試程式的實際符號解析。符號由測試設定提供，尚未實作任意程式的自動定位。
- S tracepoints 在 strace 基準期間仍附掛，但選擇 PID=0，不收集基準程序事件。這會給基準額外的空篩選成本，未作數值扣除。
- 一次只選取一個單執行緒子程序，32 KiB 暫存用全域 array map。這個配置不能直接當成多執行緒、全系統實作。S 超過 32 KiB、讀取失敗、事件遺失或項目不相符均拒絕這次測量。
- 過濾僅為測試子程序 LD_PRELOAD 的 fixture_filter.c，固定略過 sl_pilot_hidden_ 前綴的 16 個測試項目。不是 Medusa 實測，不修改系統預載設定，未載入隱藏核心模組。

## 觀測位置的額外對照

同一個受控過濾程式，S 與 libc 返回探針都看到 530 項，但程式實際僅收到 514 項。把 libc 當成 L 時不會告警；改用真正外層或程式實收結果則會告警。這筆對照不納入成本分母，見 results/location_control/SUMMARY.json。

## 原始記錄

- [逐筆時間](measurements.csv)與[離線核對及完整摘要](VERIFICATION.json)。
- results/paired_r1 保存 156 次全部記錄，含每筆 application.txt、perf_records.json 或 getdents64.trace、result.json。
- [完整結果封存](evidence.tar.gz)包括先導、暖機、計時與位置對照，來源快照在 sources/。
- smoke、smoke2、smoke3 分別記錄 per-CPU map 大小上限、perf alignment 解析與舊 BCC 有號長度 verifier 問題。錯誤輸出保留，修正後 smoke4 通過，再完整收集 paired_r1，沒有沿用失敗先導的分母。

## 公開套件的離線核對

本目錄公開逐筆 CSV、完整原始結果封存、收集程式快照、各次先導的 stdout／stderr 以及離線核對程式。先前的三方法成本比較維持原結果，這是另一次 S–L 收集器先導。海報與簡報尚未加入本次結果。

Python 3.12 以上即可解壓並重播保存的資料，不需 root、eBPF 或第三方 Python 套件。在本目錄執行：

```sh
python3 verify_saved.py --extract
```

它先核對 PUBLIC_FILES_SHA256.json、封存與來源雜湊，再重播 156 筆保存的觀測（120 筆計時＋36 筆暖機），核對三版本的 52 組逐項資料，重算表中時間、全部比較與還原結果，並驗證 libc 位置對照。

Linux 上重新收集需要可使用 BCC 的核心、Python BCC、gcc、strace 與權限。使用已審閱的 sources/pilot.py，在隔離測試環境執行 `sudo python3 -B sources/pilot.py new_run`，程式會使用新的 sources/results/new_run 目錄並拒絕覆寫已有結果。其來源是本次收集版本，不是任意程式的全系統監控工具。sources/diagnostic.py 是獨立的位置對照來源快照。

[公開檔案雜湊](PUBLIC_FILES_SHA256.json)與[封存收據](EVIDENCE_RECEIPT.json)可供核對。sources/src/kicba 保留本次使用的原比較與還原程式。原始紀錄路徑 results/paired_r1 及 results/location_control 在解壓後才會出現。
