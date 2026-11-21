# 小型組織 3 分鐘上手指南（繁體中文）

本工具專為沒有專職資安團隊的小型公益團體、身障協會、社區診所、地方獨立媒體與學校資源教室設計：**免費、MIT 開源、全程在你的電腦本機離線運行、絕不上傳個案資料到雲端。**

## 適用情境
當社工、行政人員或記者用 AI 代理（例如支援 MCP 的桌面代理或本機小模型）幫忙整理補助 PDF、會議紀錄或公開資料時，防止外部檔案裡藏的惡意文字（間接提示詞注入）偷讀個案名冊、寄信或刪檔。

## 三步驟啟用
1. **選擇符合組織的共享政策包**：
   - `ngo-beneficiary-pii`：身障與社福組織（保護個案名冊、身障證明、捐款人名單）
   - `newsroom-source-guard`：地方獨立媒體（保護線民聯絡簿、機密訪談、爆料檔案）
   - `clinic-intake-guard`：社區診所（保護病歷、處方、初診表）
   - `school-student-data`：學校與資源教室（保護 IEP、輔導紀錄、學生名冊）
   ```bash
   node bin/civicairlock.mjs init --profile ngo-beneficiary-pii
   ```
2. **開啟白話文人類否決頁（支援螢幕閱讀器 WCAG 2.2 AA）**：
   ```bash
   node bin/civicairlock.mjs arbiter --port 8791
   ```
   用瀏覽器打開 `http://127.0.0.1:8791`。日常範圍內操作會自動靜默完成；明顯越權會直接攔截；只有刪檔或寄信等高風險動作才會跳出白話卡片等你按「拒絕」或「僅允許這一次」。
3. **把 MCP 工具包進氣閘，並在結束後匯出稽核回執**：
   ```bash
   node bin/civicairlock.mjs export-receipt \
     --audit ~/.civicairlock/audit.jsonl \
     --profile ngo-beneficiary-pii \
     --out audit-receipt.json
   ```
   產出的 `audit-receipt.json` **不含任何個案姓名、檔案內文或電子郵件**，可安心交給理事長、補助單位或社群，在離線驗證頁一鍵核對 AI 行為未被竄改。
