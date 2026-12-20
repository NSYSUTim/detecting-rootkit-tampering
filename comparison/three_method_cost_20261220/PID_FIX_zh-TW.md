# 第一次正式嘗試的固定 PID 排除錯誤

第一次正式嘗試在 boot_01、512+16 項、第 14 批正常校正停止。十個 reserve failure 計數器皆為零、已觀測程序的作用函式皆相配，但 100 個目標 PID 只觀測到 99 個；缺少的恰為 PID 12345。

原 kernel.c 有 `if (pid == 12345) return 0`。上游 probing.py 原意以 `program_enter_src.replace("12345", str(os.getpid()))`／return 版替換偵測器自身 PID，但沒有保存 replace 的回傳字串，故原探針排除了字面上的 12345。本次第一次正式嘗試的品質門檻如實攔下此錯誤，沒有將該批用於正常模型。

修正僅在介接載入 BPF 原始碼時，將唯一的 PID 佔位符替換成當前偵測器 PID，實現原註解及原 replace 的意圖。成功事件、ring 大小、觀測函式、特徵、shift 判定、固定 alpha 和共同測試條件不變。當 collector PID 不等於 12345 時，PID 12345 應被保留；collector 自身才被排除。若 collector 自己剛好為 12345，正常替換仍成立，且其子程序不會共用該 PID。

先前正式 lock、來源、環境及全部逐筆資料保存在 attempts/formal_r1；它是完整保留的失敗嘗試，不與新正式分母混用。修正後先做功能確認，再重新凍結並從三個新 boot ID 完整收集，不以個別補樣本取代第一次失敗。
