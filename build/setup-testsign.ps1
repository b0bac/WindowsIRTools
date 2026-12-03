<#
.SYNOPSIS
    为 WinHunter 内核驱动 (WinHunterDrv.sys) 生成测试签名证书并对驱动签名。

.DESCRIPTION
    本脚本仅在您手动调用对应参数时才会修改系统证书存储或 BCD 启动配置：
      1. 仅生成本地测试证书并对驱动签名（不修改系统受信任根证书或启动配置）：
           .\build\setup-testsign.ps1
      2. 同时将测试证书安装到本机受信任根证书与受信任发布者（需管理员）：
           .\build\setup-testsign.ps1 -InstallCert
      3. 同时启用 Windows 测试签名模式（需管理员，需先关闭 Secure Boot，重启生效）：
           .\build\setup-testsign.ps1 -InstallCert -EnableTestSigning
      4. 排查结束后还原（卸载测试证书并关闭测试签名模式，需管理员）：
           .\build\setup-testsign.ps1 -Revert
#>
[CmdletBinding()]
param(
    [switch]$InstallCert,
    [switch]$EnableTestSigning,
    [switch]$Revert,
    [string]$DriverPath = "",
    [string]$CertPassword = "WinHunterTestCertPassword"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$CertDir = Join-Path $Root ".deps\testcert"
$PfxPath = Join-Path $CertDir "WinHunterTest.pfx"
$CerPath = Join-Path $CertDir "WinHunterTest.cer"
$PassFile = Join-Path $CertDir "WinHunterTest.pass"
$Subject = "CN=WinHunter Test Signing"

if ([string]::IsNullOrWhiteSpace($DriverPath)) {
    $DriverPath = Join-Path $Root "out\driver\WinHunterDrv.sys"
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $found = Get-ChildItem -Path $kitsRoot -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                 Sort-Object FullName -Descending |
                 Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

if ($Revert) {
    if (-not (Test-IsAdmin)) {
        throw "执行 -Revert 需要以管理员身份运行 PowerShell。"
    }
    foreach ($store in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\TrustedPublisher", "Cert:\CurrentUser\My")) {
        Get-ChildItem $store | Where-Object { $_.Subject -eq $Subject } | ForEach-Object {
            Write-Host "[testsign] 正在从 $store 移除证书 $($_.Thumbprint)"
            Remove-Item $_.PSPath -Force
        }
    }
    Write-Host "[testsign] 正在关闭测试签名模式 (bcdedit /set testsigning off)..."
    & bcdedit /set testsigning off
    Write-Host "[testsign] 已还原。请重启计算机使启动配置生效。"
    exit 0
}

if (($InstallCert -or $EnableTestSigning) -and -not (Test-IsAdmin)) {
    throw "使用 -InstallCert 或 -EnableTestSigning 需要以管理员身份运行 PowerShell。"
}

if (-not (Test-Path $CertDir)) {
    New-Item -ItemType Directory -Path $CertDir -Force | Out-Null
}

if (-not (Test-Path $PfxPath)) {
    Write-Host "[testsign] 正在生成自签名代码签名证书 ($Subject)..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(5)

    $secPass = ConvertTo-SecureString -String $CertPassword -Force -AsPlainText
    Export-PfxCertificate -Cert $cert -FilePath $PfxPath -Password $secPass | Out-Null
    Export-Certificate -Cert $cert -FilePath $CerPath | Out-Null
    Set-Content -Path $PassFile -Value $CertPassword -NoNewline -Encoding ASCII
    Write-Host "[testsign] 证书已导出至: $PfxPath"
} else {
    Write-Host "[testsign] 复用已有测试证书: $PfxPath"
    if (Test-Path $PassFile) {
        $CertPassword = (Get-Content -Path $PassFile -Raw).Trim()
    }
}

if ($InstallCert) {
    Write-Host "[testsign] 正在将测试证书安装至 LocalMachine\Root 与 LocalMachine\TrustedPublisher..."
    Import-Certificate -FilePath $CerPath -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    Import-Certificate -FilePath $CerPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
}

if ($EnableTestSigning) {
    Write-Host "[testsign] 正在启用测试签名模式 (bcdedit /set testsigning on)..."
    Write-Host "[testsign] 注意：若 BIOS/UEFI 开启了 Secure Boot，此命令会失败，请先关闭 Secure Boot。"
    & bcdedit /set testsigning on
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit /set testsigning on 执行失败（退出码 $LASTEXITCODE）。请确认 Secure Boot 已关闭。"
    }
    Write-Host "[testsign] 已启用测试签名模式，请重启计算机后加载内核驱动。"
}

if (Test-Path $DriverPath) {
    $signTool = Find-SignTool
    if ($signTool) {
        Write-Host "[testsign] 使用 signtool 对驱动执行 SHA-1 + SHA-256 双签名: $DriverPath"
        & $signTool sign /v /fd SHA1 /f $PfxPath /p $CertPassword $DriverPath
        if ($LASTEXITCODE -ne 0) { throw "signtool SHA-1 签名失败" }
        & $signTool sign /v /as /fd SHA256 /f $PfxPath /p $CertPassword $DriverPath
        if ($LASTEXITCODE -ne 0) { throw "signtool SHA-256 追加签名失败" }
        Write-Host "[testsign] 驱动签名完成。重新运行 build.cmd 即可将已签名驱动内嵌进 WinHunter.exe。"
    } else {
        Write-Host "[testsign] 未找到 signtool.exe，回退使用 Set-AuthenticodeSignature (SHA-256)..."
        $pfxCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $PfxPath, $CertPassword, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)
        $res = Set-AuthenticodeSignature -FilePath $DriverPath -Certificate $pfxCert -HashAlgorithm SHA256
        if ($res.Status -ne "Valid" -and $res.Status -ne "UnknownError") {
            throw "Set-AuthenticodeSignature 失败: $($res.StatusMessage)"
        }
        Write-Host "[testsign] 驱动签名完成（状态: $($res.Status)）。重新运行 build.cmd 即可内嵌进 WinHunter.exe。"
    }
} else {
    Write-Host "[testsign] 未找到 $DriverPath，请先运行 build.cmd 构建驱动，构建脚本会自动使用该证书签名。"
}
