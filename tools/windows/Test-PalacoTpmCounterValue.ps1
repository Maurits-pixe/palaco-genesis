#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ('Palaco.WindowsTpm.CounterPublicReader' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'PalacoTpmCounterPublic.cs')
}
function Assert-True([bool]$Condition, [string]$Label) {
    if (-not $Condition) { throw "FAIL: $Label" }
}
function Assert-Rejected([scriptblock]$Action, [string]$Label) {
    $rejected = $false
    try { $null = & $Action } catch { $rejected = $true }
    Assert-True $rejected $Label
}
$reader = [Palaco.WindowsTpm.CounterPublicReader]
function New-PublicFixture([byte]$High, [byte]$Middle) {
    [byte[]]$area = @(1,0x50,0,0x20, 0,0x0b, $High,$Middle,0,0x10, 0,0, 0,8)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { [byte[]]$name = @(0,0x0b) + $sha.ComputeHash($area) } finally { $sha.Dispose() }
    [byte[]]$frame = @(0x80,1, 0,0,0,62, 0,0,0,0, 0,14) + $area + @(0,34) + $name
    return $reader::ParseReadPublic($frame, 0x01500020, $name)
}
$area = New-PublicFixture 0x22 4
$command = $reader::BuildEmptyAuthorizationRead($area)
Assert-True ($command.Length -eq 35) 'fixed read length'
Assert-True (([BitConverter]::ToString($command)) -ceq '80-02-00-00-00-23-00-00-01-4E-01-50-00-20-01-50-00-20-00-00-00-09-40-00-00-09-00-00-00-00-00-00-08-00-00') 'NV_Read with exact empty password session'
$count = 1
foreach ($attributes in @(@(0x20,4), @(0x02,4), @(0x22,0), @(0x32,4))) {
    $blocked = New-PublicFixture $attributes[0] $attributes[1]
    Assert-Rejected { $reader::BuildEmptyAuthorizationRead($blocked) } 'NO_DA/AUTHREAD/WRITTEN/READLOCKED guard'
    $count++
}
[byte[]]$frame = @(0x80,2, 0,0,0,29, 0,0,0,0, 0,0,0,10, 0,8, 0,0,0,0,0,0,0,42, 0,0,1,0,0)
Assert-True ($reader::ParseEmptyAuthorizationRead($frame) -eq [uint64]42) 'counter value'
$count++
[byte[]]$maximum = $frame.Clone()
for ($i = 16; $i -lt 24; $i++) { $maximum[$i] = 255 }
Assert-True ($reader::ParseEmptyAuthorizationRead($maximum) -eq [uint64]::MaxValue) 'uint64 maximum exact'
$count++
[byte[]]$zero = $frame.Clone()
$zero[23] = 0
Assert-True ($reader::ParseEmptyAuthorizationRead($zero) -eq [uint64]0) 'zero exact'
$count++
for ($length = 0; $length -lt $frame.Length; $length++) {
    $truncated = New-Object byte[] $length
    [Array]::Copy($frame, $truncated, $length)
    Assert-Rejected { $reader::ParseEmptyAuthorizationRead($truncated) } "truncated $length"
    $count++
}
foreach ($offset in @(0,1,2,5,6,9,10,13,14,15,24,25,26,27,28)) {
    [byte[]]$corrupt = $frame.Clone()
    $corrupt[$offset] = $corrupt[$offset] -bxor 1
    Assert-Rejected { $reader::ParseEmptyAuthorizationRead($corrupt) } "changed field $offset"
    $count++
}
Assert-Rejected { $reader::ParseEmptyAuthorizationRead([byte[]]($frame + @(0))) } 'trailing byte'
Assert-Rejected { $reader::BuildEmptyAuthorizationRead($null) } 'missing public metadata'
$count += 2
Write-Output "PASS: $count TPM counter-value codec/guard cases; native reads NOT EXECUTED."
