$ErrorActionPreference = 'Stop'

# Sign the final Authenticode-signed bytes for the Tauri updater.
foreach ($installer in @($env:NSIS_PATH, $env:MSI_PATH)) {
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        throw "Missing installer at $installer"
    }
    $sigPath = "$installer.sig"
    if (Test-Path -LiteralPath $sigPath) {
        throw "Unexpected existing signature at $sigPath"
    }
    npx tauri signer sign "$installer"
    if ($LASTEXITCODE -ne 0) {
        throw "Updater signing failed for $installer (exit $LASTEXITCODE)"
    }
    if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf) -or
        [string]::IsNullOrWhiteSpace((Get-Content -LiteralPath $sigPath -Raw))) {
        throw "Missing or empty updater signature at $sigPath"
    }
}
