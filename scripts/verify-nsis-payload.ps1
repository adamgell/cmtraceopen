#Requires -Version 7.3
# Inspect shipped NSIS payload bytes without executing the installer or app.
. (Join-Path $PSScriptRoot 'verify-windows-release-signatures.ps1')

function Expand-NsisVerificationPayload {
    param([string]$InstallerPath, [string]$ExtractionRoot, [string]$LogPath)
    $tool = Join-Path $env:ProgramFiles '7-Zip/7z.exe'
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw 'Hosted image 7-Zip is missing.' }
    $process = Start-Process -FilePath $tool -ArgumentList @(
        'x', '-y', "-o`"$ExtractionRoot`"", "`"$InstallerPath`"") -PassThru -NoNewWindow `
        -RedirectStandardOutput $LogPath -RedirectStandardError "$LogPath.stderr"
    if (-not $process.WaitForExit(120000)) {
        $process.Kill($true)
        $process.WaitForExit()
        throw 'NSIS payload extraction exceeded 120 seconds.'
    }
    if ($process.ExitCode -ne 0) { throw "NSIS payload extraction failed: $($process.ExitCode)" }
}

function Assert-WindowsUpdaterMarker {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('NSS', 'UNK', IgnoreCase = $false)][string]$Expected
    )
    # Tauri uses this stamp to choose the updater target. Latin-1 preserves every byte.
    $image = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($Path))
    $prefix = '__TAURI_BUNDLE_TYPE_VAR_'
    $ordinal = [StringComparison]::Ordinal
    $offset = $image.IndexOf($prefix, $ordinal)
    if ($offset -lt 0 -or $image.LastIndexOf($prefix, $ordinal) -ne $offset -or
        $image.IndexOf($prefix + $Expected, $ordinal) -ne $offset) {
        throw "Expected exactly one $Expected updater marker in $Path"
    }
}

function Get-VerifiedNsisPayload {
    param(
        [Parameter(Mandatory)][string]$InstallerPath,
        [Parameter(Mandatory)][string]$ExtractionRoot,
        [Parameter(Mandatory)][string]$LogPath,
        [Parameter(Mandatory)][ValidateSet('cmtrace-open.exe', 'cmtrace-open-nightly.exe')][string]$PayloadName
    )
    $ErrorActionPreference = 'Stop'
    if (Test-Path -LiteralPath $ExtractionRoot) { throw 'NSIS extraction directory already exists.' }
    Expand-NsisVerificationPayload -InstallerPath $InstallerPath -ExtractionRoot $ExtractionRoot -LogPath $LogPath
    $candidates = @(Get-ChildItem -LiteralPath $ExtractionRoot -Filter $PayloadName -File -Recurse)
    if ($candidates.Count -ne 1) { throw "Expected exactly one NSIS application payload; found $($candidates.Count)." }
    $payload = Get-ReleaseFileEvidence -Path $candidates[0].FullName
    Assert-WindowsUpdaterMarker -Path $payload.path -Expected NSS
    return $payload
}

function Write-NsisPayloadReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$InstallerPath,
        [Parameter(Mandatory)][string]$ExtractionRoot,
        [Parameter(Mandatory)][string]$ReceiptRoot,
        [Parameter(Mandatory)][ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')][string]$Target
    )
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $installer = Get-ReleaseFileEvidence -Path $InstallerPath
    [void][IO.Directory]::CreateDirectory($ReceiptRoot)
    $receiptPath = Join-Path $ReceiptRoot 'nsis-bundled-payload.json'
    if (Test-Path -LiteralPath $receiptPath) { throw 'NSIS payload receipt already exists.' }
    $context = Get-WindowsReleaseContext -Target $Target
    $payload = Get-VerifiedNsisPayload -InstallerPath $installer.path -ExtractionRoot $ExtractionRoot `
        -LogPath (Join-Path $ReceiptRoot 'nsis-extraction.log') -PayloadName 'cmtrace-open.exe'
    $signatureReceipt = Join-Path $ReceiptRoot 'nsis-payload-signature.json'
    Write-WindowsReleaseSignatureReceipt -Paths @($payload.path) -ReceiptPath $signatureReceipt -Target $Target
    Assert-VerifiedReleaseBytes @($installer, $payload)
    $document = [ordered]@{ schemaVersion = 1; evidenceKind = 'bundled-payload-signature'; nativeAcceptance = $false }
    foreach ($key in $context.Keys) { $document[$key] = $context[$key] }
    $document.installer = $installer
    $document.payload = $payload
    $document.signatureReceipt = $signatureReceipt
    $document | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $receiptPath -Encoding utf8
}
