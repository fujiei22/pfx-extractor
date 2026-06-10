# pfx-extractor — PFX 解檔小工具

把 `.pfx`（PKCS#12）憑證打包檔解成伺服器設定用的三個檔案：

| 產出 | 內容 | 對應 Apache 設定 |
|------|------|------------------|
| `<名稱>.crt` | 網站憑證 | `SSLCertificateFile` |
| `<名稱>.key` | 私鑰（未加密） | `SSLCertificateKeyFile` |
| `<名稱>.ca`  | 中繼／CA 憑證（依鏈順序） | `SSLCertificateChainFile` |

用 Windows 內建的 .NET 加密庫解析，**不依賴 OpenSSL**——舊式加密
（RC2-40 等）的 PFX 也能直接解，不會遇到 OpenSSL 3 的 `-legacy` 模組問題。

## 使用方式

**方式一（拖檔）**：把 `.pfx` 拖到「拖PFX到這裡解檔.bat」圖示上，
輸入密碼，三個檔案就出現在 `.pfx` 旁邊。

**方式二（指令）**：

```powershell
.\Extract-Pfx.ps1 .\mysite.pfx              # 互動式輸入密碼
.\Extract-Pfx.ps1 .\mysite.pfx -OutDir D:\out  # 指定輸出目錄
```

## 內建檢查

解完會自動顯示並檢查：

- 憑證主體、發行者、效期（過期會標紅）
- **私鑰與憑證是否配對**（公鑰指紋比對，不一致會警告）
- `.ca` 內含的每張中繼憑證主體

PFX 裡沒包私鑰或中繼憑證時，會明確提示略過了哪個檔。

## 需求

- Windows + PowerShell 7（`pwsh`），沒有的話：`winget install Microsoft.PowerShell`

## 安全注意

- `.key` 是**未加密私鑰**：上傳伺服器後刪除本機副本、權限設嚴
  （Linux 上 `chmod 600`）、不進 git、不用通訊軟體傳
- 密碼只在記憶體中使用，不寫入任何檔案或紀錄
- 私鑰以 Ephemeral 模式載入，不會殘留到 Windows 憑證庫
