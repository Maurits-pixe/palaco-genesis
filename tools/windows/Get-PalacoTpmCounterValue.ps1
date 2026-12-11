#requires -Version 5.1
# Read an EXISTING pinned counter only; no provisioning, increment or retry.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][uint32]$NvIndex,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^000[bB][0-9a-fA-F]{64}$')][string]$ExpectedNvName,
    [Parameter(Mandatory = $true)][switch]$AllowEmptyAuthorizationRead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $AllowEmptyAuthorizationRead) { throw 'EMPTY_AUTHORIZATION_READ_NOT_SELECTED' }
if (-not ('Palaco.WindowsTpm.CounterPublicReader' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'PalacoTpmCounterPublic.cs')
}
[byte[]]$name = New-Object byte[] 34
for ($i = 0; $i -lt 34; $i++) {
    $name[$i] = [Convert]::ToByte($ExpectedNvName.Substring(2 * $i, 2), 16)
}
$observation = [Palaco.WindowsTpm.CounterPublicReader]::ReadEmptyAuthorizationCounter($NvIndex, $name)
[ordered]@{
    Schema = 'palaco.windows-tpm-counter-value.v1'
    ObservationOnly = $true
    NvIndex = ('0x{0:x8}' -f $observation.PublicArea.NvIndex)
    NameHex = $observation.PublicArea.NameHex
    CounterDecimal = $observation.CounterDecimal
    CounterEncoding = 'unsigned-64-decimal-string'
    Source = 'local-windows-tbs-empty-password-session'
    FreshnessVerified = $false
    AntiRollbackVerified = $false
    RuntimeAuthorized = $false
} | ConvertTo-Json
