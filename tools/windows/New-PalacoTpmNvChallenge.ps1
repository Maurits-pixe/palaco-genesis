#requires -Version 5.1
# Generate and persist a local one-use challenge; no TPM calls or key changes.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ChallengeLedgerDirectory,
    [Parameter(Mandatory = $true)][ValidatePattern('^000[bB][0-9a-fA-F]{64}$')][string]$QualifiedSignerHex,
    [Parameter(Mandatory = $true)][ValidatePattern('^000[bB][0-9a-fA-F]{64}$')][string]$NvNameHex,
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
# The template nonce is replaced with 32 bytes from the OS RNG during Issue.
$templateChallenge = New-Object byte[] 32
$templateChallenge[0] = 1
$template = [Palaco.WindowsTpm.NvAttestationPolicy]::new(
    (Convert-Hex $QualifiedSignerHex), (Convert-Hex $NvNameHex),
    $templateChallenge, (Convert-Hex $RsaModulusHex),
    $MinimumCounter, $ExpectedResetCount, $ExpectedRestartCount)
$issued = [Palaco.WindowsTpm.NvChallengeLedger]::Issue($ChallengeLedgerDirectory, $template)
[ordered]@{
    Schema = 'palaco.windows-tpm-nv-local-challenge.v1'
    ChallengeId = $issued.Id
    ChallengeHex = $issued.ChallengeHex
    Scope = 'caller-owned-local-ledger'
    LedgerRollbackProtectionVerified = $false
    RuntimeAuthorized = $false
} | ConvertTo-Json
