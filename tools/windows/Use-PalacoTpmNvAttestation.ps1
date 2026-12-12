#requires -Version 5.1
# Verify and record one use in a caller-owned local ledger; no TPM/network calls.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ChallengeLedgerDirectory,
    [Parameter(Mandatory = $true)][string]$AttestationPath,
    [Parameter(Mandatory = $true)][string]$SignaturePath,
    [Parameter(Mandatory = $true)][ValidatePattern('^000[bB][0-9a-fA-F]{64}$')][string]$QualifiedSignerHex,
    [Parameter(Mandatory = $true)][ValidatePattern('^000[bB][0-9a-fA-F]{64}$')][string]$NvNameHex,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ChallengeHex,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{512}$')][string]$RsaModulusHex,
    [Parameter(Mandatory = $true)][uint64]$MinimumCounter,
    [Parameter(Mandatory = $true)][uint32]$ExpectedResetCount,
    [Parameter(Mandatory = $true)][uint32]$ExpectedRestartCount
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ('Palaco.WindowsTpm.NvAttestationVerifier' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'PalacoTpmNvAttestation.cs')
}
function Convert-Hex([string]$Hex) {
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16)
    }
    return ,$bytes
}
function Read-ExactEvidence([string]$Path, [int]$Size) {
    $file = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = New-Object byte[] $Size
        $offset = 0
        while ($offset -lt $Size) {
            $read = $file.Read($bytes, $offset, $Size - $offset)
            if ($read -eq 0) { throw 'EVIDENCE_TRUNCATED' }
            $offset += $read
        }
        if ($file.ReadByte() -ne -1) { throw 'EVIDENCE_TRAILING_BYTES' }
        return ,$bytes
    } finally { $file.Dispose() }
}
$policy = [Palaco.WindowsTpm.NvAttestationPolicy]::new(
    (Convert-Hex $QualifiedSignerHex), (Convert-Hex $NvNameHex),
    (Convert-Hex $ChallengeHex), (Convert-Hex $RsaModulusHex),
    $MinimumCounter, $ExpectedResetCount, $ExpectedRestartCount)
$result = [Palaco.WindowsTpm.NvChallengeLedger]::VerifyAndConsume(
    $ChallengeLedgerDirectory,
    (Read-ExactEvidence $AttestationPath 149), (Read-ExactEvidence $SignaturePath 262), $policy)
[ordered]@{
    Schema = 'palaco.windows-tpm-nv-local-consumption.v1'
    CounterDecimal = $result.CounterDecimal
    SignatureValidUnderPinnedKey = $true
    ChallengeBound = $true
    ChallengeId = $result.ChallengeId
    ChallengeConsumedInLocalLedger = $true
    LedgerRollbackProtectionVerified = $false
    DeviceProvenanceVerified = $false
    AntiRollbackVerified = $false
    RuntimeAuthorized = $false
} | ConvertTo-Json
