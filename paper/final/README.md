# 結案成品公開整理版

## 2026-12-21 中英文更新，最新

中文以 2026-12-20 版為底稿，英文以 2026-12-07 版為底稿，兩版內容一致。英文版補入與中文相同的 7.5.5 節、表 7-10 至 7-12，以及 6.3、6.4、7.6、8.6、9.1 節與參考文獻 [52] 的對應修改。兩版另更正 7.6 節末句與 9.2 節第 1 項，原寫法只在 libc 的 readdir 返回點量測，看不到預先載入的包裝函式在 libc 回傳之後才做的過濾，改為量測各程式實際呼叫的 readdir。8.6 節的驗證範圍一項原本整段粗體，改為只有標題粗體。中文版全文不含分號。目錄與表目錄依本版 PDF 重算。

| 成品 | 下載 |
|---|---|
| 中文結案報告 2026-12-21 | [Word](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.docx)，[PDF](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.pdf) |
| 英文結案報告 2026-12-21 | [Word](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.docx)，[PDF](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-21.pdf) |

以下保留先前版本。

## 2026-12-20 中文公平成本比較更新

以 2026-12-07 中文版為底稿，新增 7.5.5 節與表 7-10 至 7-12，將三方法的啟動、Trace 正常基準建立與就緒後檢查分開，保留告警／有效檢查分母。結論與限制同步更新。Decloaker 在完整路徑仍可存取的列舉隱藏情境未告警，4,096＋16 的 Trace 先導漏記事件，未列速度排名，這不是本方法的容量上限。原書面的大目錄及其他比較保持原實驗範圍。目錄與表目錄按 Word 實際頁碼更新。

- 中文 [Word](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-20.docx)、[PDF](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-20.pdf)
- [比較資料與核對](../../comparison/three_method_cost_20261220/README.md)
- [本次更新雜湊與來源](COST_UPDATE_20261220.json)

英文仍為下方 2026-12-07 版，先前版本保留供追溯。


## 2026-12 更新版

這一版依作者要求，將書面更新到與最終版簡報、海報與倉庫驗證資料一致，主要新增第二套作業系統 Ubuntu 26.04.1、核心 Linux 7.0 的主矩陣，七個公開 rootkit 樣本的結果與三個未能執行的樣本，檔案內容取回的核對，以及經查證後補正的相關方法比較。此版另依作者要求移除團隊貢獻表頁。中文版全文不含分號。

2026-12-07 再更新一次。題目改為「Linux Rootkit 目錄項隱藏與竄改行為偵測：基於 eBPF 的跨層一致性檢查與 IBLT 差異還原」，英文為「Detecting Directory Entry Hiding and Tampering by Linux Rootkits: Cross-Layer Consistency Checking with eBPF and Difference Recovery Using IBLT」。圖 2-1 與圖 5-1 換成最終版，新增函式庫層延伸比對與名稱、檔案內容還原兩節，表 7-4 改列偵測率、觀測還原率與誤報率，緒論補上經查證的實際入侵報告，參考文獻 [44] 補齊作者。

| 成品 | 下載 |
|---|---|
| 中文結案報告更新版 | [Word](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.docx)，[PDF](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.pdf) |
| 英文結案報告更新版 | [Word](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.docx)，[PDF](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang_Updated_2026-12-07.pdf) |

以下保留先前 2026-11 的結案成品與其雜湊記錄。

## 2026-11 結案成品

本頁沿用作者於 2026-11-09 提供的四份結案成品。2026-11-17 依作者要求移除一項未發表工具的比較及引用，並依整理後的英文 Word 重新輸出 PDF。2026-11-19 更新英文海報的結果區。公開樣本表列告警率與完整目標還原率，並標明 Singularity 和 brokepkg 的還原分母。右表使用同批輸入比較告警率。

| 成品 | 下載 |
|---|---|
| 中文結案報告 | [Word](Project_Final_Report_ZH_B123245021_Wei-Ting_Chiang.docx) |
| 英文結案報告 | [Word](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang.docx) |
| 英文結案報告 PDF | [PDF，48 頁](Project_Final_Report_EN_B123245021_Wei-Ting_Chiang.pdf) |
| 英文海報 | [PowerPoint，1 張投影片](Poster_EN_B123245021_Wei-Ting_Chiang.pptx) |

[來源對應與本次公開檔案雜湊](SOURCE_FILES.json)分別保留作者提供檔案的雜湊及本次整理後的雜湊。根目錄 [FILE_SHA256.csv](../../FILE_SHA256.csv)列出目前公開檔案。

