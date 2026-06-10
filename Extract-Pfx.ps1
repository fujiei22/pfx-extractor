<#
.SYNOPSIS
把 .pfx 憑證打包檔解成 .crt / .key / .ca 三個檔案。

.DESCRIPTION
用 Windows 內建的 .NET 加密庫解析 PFX（PKCS#12），完全不依賴 OpenSSL，
所以舊式加密（RC2-40 等）的 PFX 也能直接讀，不會遇到 legacy 模組問題。

產出（放在 .pfx 同目錄、同檔名）：
  <名稱>.crt  網站憑證（leaf）
  <名稱>.key  私鑰（未加密 PKCS#8，注意保管）
  <名稱>.ca   中繼／CA 憑證（依鏈順序排列；PFX 沒包就不產此檔）

.PARAMETER PfxPath
要解的 .pfx 檔路徑。

.PARAMETER OutDir
輸出目錄；不給就放在 .pfx 旁邊。

.PARAMETER Password
PFX 密碼（SecureString）；不給會跳互動式提示輸入。

.EXAMPLE
.\Extract-Pfx.ps1 .\avalue.us_FullChain.pfx
#>
param(
    [Parameter(Position = 0)]
    [string]$PfxPath,

    [string]$OutDir,

    [SecureString]$Password
)

$ErrorActionPreference = 'Stop'

function ConvertTo-PemBlock {
    <#
    把 DER 位元組包成 PEM 文字區塊（64 字元斷行）。
    用 64 字元是 PEM 慣例寬度，所有工具（Apache / openssl）都吃。
    #>
    param(
        [string]$Label,
        [byte[]]$Bytes
    )
    $b64 = [Convert]::ToBase64String($Bytes)
    $lines = for ($i = 0; $i -lt $b64.Length; $i += 64) {
        $b64.Substring($i, [Math]::Min(64, $b64.Length - $i))
    }
    return "-----BEGIN $Label-----`n" + ($lines -join "`n") + "`n-----END $Label-----`n"
}

function Export-PrivateKeyPem {
    <#
    從憑證物件取出私鑰、輸出未加密 PKCS#8 PEM。
    支援 RSA 與 ECDSA 兩種金鑰類型（網站憑證 99% 是這兩種）。
    #>
    param($Cert)

    $alg = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    if (-not $alg) {
        $alg = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Cert)
    }
    if (-not $alg) {
        throw '私鑰不是 RSA 也不是 ECDSA，此工具不支援這種金鑰類型。'
    }
    return @{
        Pem    = ConvertTo-PemBlock 'PRIVATE KEY' $alg.ExportPkcs8PrivateKey()
        PubKey = [Convert]::ToBase64String($alg.ExportSubjectPublicKeyInfo())
    }
}

# ── 1. 取得輸入 ──────────────────────────────────────────────
if (-not $PfxPath) {
    $PfxPath = Read-Host '請輸入 .pfx 檔路徑（或把檔案拖進這個視窗再按 Enter）'
    $PfxPath = $PfxPath.Trim('"').Trim("'").Trim()
}
$pfxFull = (Resolve-Path -LiteralPath $PfxPath).Path
if (-not $OutDir) { $OutDir = Split-Path -Parent $pfxFull }
$baseName = [IO.Path]::GetFileNameWithoutExtension($pfxFull)

if (-not $Password) {
    $Password = Read-Host '請輸入 PFX 密碼（輸入過程不會顯示）' -AsSecureString
}
# Collection.Import 只收明文字串，密碼只在記憶體內短暫存在、不落檔不顯示
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
$plainPwd = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)

# ── 2. 解析 PFX ──────────────────────────────────────────────
# EphemeralKeySet：金鑰只留在記憶體，不殘留到 Windows 金鑰庫
$flagsEphemeral = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable -bor
                  [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
$flagsPersisted = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable

$pfxBytes = [IO.File]::ReadAllBytes($pfxFull)
$collection = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
try {
    $collection.Import($pfxBytes, $plainPwd, $flagsEphemeral)
}
catch [System.Security.Cryptography.CryptographicException] {
    Write-Host "`n❌ 解不開：密碼錯誤，或檔案不是有效的 PFX。" -ForegroundColor Red
    exit 1
}

# 同一張憑證可能被重複打包（實務上看過），先以指紋去重
$certs = @(); $seen = @{}
foreach ($c in $collection) {
    if (-not $seen.ContainsKey($c.Thumbprint)) { $seen[$c.Thumbprint] = $true; $certs += $c }
}

# PFX 解得開但裡面一張憑證都沒有：極少見（通常是只裝金鑰、沒裝憑證的畸形包）
# 先攔下來給友善訊息，否則後面取 leaf 會 null 參考、丟難懂的錯。
if ($certs.Count -eq 0) {
    Write-Host "`n❌ 這顆 PFX 解得開，但裡面沒有任何憑證，無法產出 .crt／.key／.ca。" -ForegroundColor Red
    Write-Host '    請向發證機構確認 PFX 內容，或重新匯出一份完整的憑證包。' -ForegroundColor Yellow
    exit 1
}

# ── 3. 分類：leaf（網站憑證）vs CA／中繼 ─────────────────────
# leaf 優先認「帶私鑰的那張」；萬一都沒帶，退而認「不是任何其他憑證簽發者」的那張
$leaf = $certs | Where-Object { $_.HasPrivateKey } | Select-Object -First 1
if (-not $leaf) {
    $issuerSubjects = @($certs | ForEach-Object { $_.Issuer })
    $leaf = $certs | Where-Object { $_.Subject -notin $issuerSubjects } | Select-Object -First 1
    if (-not $leaf) { $leaf = $certs[0] }
}
$caCerts = @($certs | Where-Object { $_.Thumbprint -ne $leaf.Thumbprint })

# 中繼憑證依鏈順序排（leaf 的簽發者最前、一路往根），Apache 慣例順序
$ordered = [System.Collections.Generic.List[object]]::new()
$cursor = $leaf
while ($true) {
    $next = $caCerts | Where-Object { $_.Subject -eq $cursor.Issuer -and $_ -notin $ordered } | Select-Object -First 1
    if (-not $next) { break }
    $ordered.Add($next)
    $cursor = $next
}
foreach ($c in $caCerts) { if ($c -notin $ordered) { $ordered.Add($c) } }   # 接不上鏈的也保留

# ── 4. 輸出三個檔 ────────────────────────────────────────────
$crtPath = Join-Path $OutDir "$baseName.crt"
$keyPath = Join-Path $OutDir "$baseName.key"
$caPath  = Join-Path $OutDir "$baseName.ca"

[IO.File]::WriteAllText($crtPath, (ConvertTo-PemBlock 'CERTIFICATE' $leaf.RawData), [Text.Encoding]::ASCII)

if ($leaf.HasPrivateKey) {
    try {
        $keyResult = Export-PrivateKeyPem $leaf
    }
    catch [System.Management.Automation.MethodInvocationException] {
        # Windows 已知限制：Ephemeral（不落地）金鑰禁止明文匯出。
        # 退路：改用「暫存到金鑰庫」模式重新載入，匯出後立刻 Dispose 清掉暫存金鑰。
        $col2 = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        $col2.Import($pfxBytes, $plainPwd, $flagsPersisted)
        try {
            $leaf2 = $col2 | Where-Object { $_.Thumbprint -eq $leaf.Thumbprint } | Select-Object -First 1
            $keyResult = Export-PrivateKeyPem $leaf2
        }
        finally {
            foreach ($c in $col2) { $c.Dispose() }   # Dispose 連暫存的金鑰容器一併刪除
        }
    }
    [IO.File]::WriteAllText($keyPath, $keyResult.Pem, [Text.Encoding]::ASCII)
}
else {
    Write-Host '⚠️  這顆 PFX 不含私鑰，略過 .key。' -ForegroundColor Yellow
    $keyPath = $null
}

if ($ordered.Count -gt 0) {
    $caPem = ($ordered | ForEach-Object { ConvertTo-PemBlock 'CERTIFICATE' $_.RawData }) -join ''
    [IO.File]::WriteAllText($caPath, $caPem, [Text.Encoding]::ASCII)
}
else {
    Write-Host '⚠️  這顆 PFX 不含中繼／CA 憑證，略過 .ca（需要的話得另外向發證機構下載）。' -ForegroundColor Yellow
    $caPath = $null
}

# ── 5. 結果摘要 + 自我檢查 ───────────────────────────────────
Write-Host ''
Write-Host '════════════════ 解檔完成 ════════════════' -ForegroundColor Green
Write-Host ''
Write-Host "輸出目錄：$OutDir" -ForegroundColor Cyan
Write-Host ''

Write-Host "【網站憑證】 $([IO.Path]::GetFileName($crtPath))" -ForegroundColor White
Write-Host "    主體    　$($leaf.Subject)"
Write-Host "    發行者  　$($leaf.Issuer)"
Write-Host "    效期    　$($leaf.NotBefore.ToString('yyyy-MM-dd')) ～ $($leaf.NotAfter.ToString('yyyy-MM-dd'))"
if ($leaf.NotAfter -lt (Get-Date)) {
    Write-Host '    ⚠️  此憑證已過期！' -ForegroundColor Red
}
Write-Host ''

if ($keyPath) {
    # 配對檢查：憑證內公鑰 vs 私鑰推導出的公鑰，一致才是同一對
    $certPub = [Convert]::ToBase64String($leaf.PublicKey.ExportSubjectPublicKeyInfo())
    $match = if ($certPub -eq $keyResult.PubKey) { '✅ 與憑證配對一致' } else { '❌ 與憑證不配對！請勿使用' }
    Write-Host "【私鑰】　　 $([IO.Path]::GetFileName($keyPath))" -ForegroundColor White
    Write-Host "    配對    　$match"
    Write-Host ''
}

if ($caPath) {
    Write-Host "【中繼／CA】 $([IO.Path]::GetFileName($caPath))" -ForegroundColor White
    foreach ($c in $ordered) {
        Write-Host "    內含    　$($c.Subject)"
    }
    Write-Host ''
}

if ($keyPath) {
    Write-Host "⚠️  $([IO.Path]::GetFileName($keyPath)) 是未加密私鑰：上傳伺服器後請刪除本機副本、" -ForegroundColor Yellow
    Write-Host '    不要進 git、不要用通訊軟體傳送。' -ForegroundColor Yellow
}

$plainPwd = $null
foreach ($c in $collection) { $c.Dispose() }
