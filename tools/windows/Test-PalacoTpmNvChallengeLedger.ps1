#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ('Palaco.WindowsTpm.NvChallengeLedger' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'PalacoTpmNvAttestation.cs')
}
function Assert-True([bool]$Condition, [string]$Label) { if (-not $Condition) { throw "FAIL: $Label" } }
function Assert-Rejected([scriptblock]$Action, [string]$Label) {
    $rejected = $false
    try { $null = & $Action } catch { $rejected = $true }
    Assert-True $rejected $Label
}
function Hex([byte[]]$Bytes) { return [BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant() }
function Unhex([string]$Text) {
    $bytes = New-Object byte[] ($Text.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Text.Substring(2 * $i, 2), 16) }
    return ,$bytes
}
$rsa = [System.Security.Cryptography.RSACng]::new(2048)
$suite = Join-Path ([System.IO.Path]::GetTempPath()) ('palaco-nv063-' + [guid]::NewGuid().ToString('N'))
$null = [System.IO.Directory]::CreateDirectory($suite)
try {
    $public = $rsa.ExportParameters($false)
    [byte[]]$signer = @(0,0x0b) + (New-Object byte[] 32); $signer[33] = 9
    [byte[]]$nv = @(0,0x0b) + (New-Object byte[] 32); $nv[33] = 10
    [byte[]]$placeholder = New-Object byte[] 32; $placeholder[0] = 1
    $template = [Palaco.WindowsTpm.NvAttestationPolicy]::new($signer, $nv, $placeholder, $public.Modulus, 7, 3, 4)
    $ledger = [Palaco.WindowsTpm.NvChallengeLedger]
    function New-Case {
        $root = Join-Path $suite ([guid]::NewGuid().ToString('N'))
        $null = [System.IO.Directory]::CreateDirectory($root)
        $issued = $ledger::Issue($root, $template)
        [byte[]]$message = New-Object byte[] 149
        [Array]::Copy([byte[]]@(0xff,0x54,0x43,0x47,0x80,0x14,0,34), 0, $message, 0, 8)
        [Array]::Copy($signer, 0, $message, 8, 34); $message[43] = 32
        [Array]::Copy((Unhex $issued.ChallengeHex), 0, $message, 44, 32)
        $message[87] = 3; $message[91] = 4; $message[92] = 1; $message[102] = 34
        [Array]::Copy($nv, 0, $message, 103, 34)
        $message[140] = 8; $message[148] = 42
        [byte[]]$signature = @(0,0x14,0,0x0b,1,0) + $rsa.SignData($message,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        return [pscustomobject]@{
            Root = $root; Issued = $issued; Message = $message; Signature = $signature
            IssuePath = (Join-Path $root ('issue_' + $issued.Id + '.bin'))
            SpentPath = (Join-Path $root ('spent_' + $issued.Id + '.bin'))
        }
    }
    $count = 0
    $case = New-Case
    $review = $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy)
    Assert-True ($review.CounterDecimal -ceq '42' -and $review.ChallengeConsumedInLocalLedger) 'one local consumption'
    Assert-True (-not $review.AntiRollbackVerified -and -not $review.RuntimeAuthorized) 'held limits'
    Assert-True ((Get-Item $case.IssuePath).Length -eq 104 -and (Get-Item $case.SpentPath).Length -eq 136) 'exact frames'
    Assert-Rejected { $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy) } 'same evidence replay'
    $count += 2
    $case = New-Case
    [byte[]]$invalid = $case.Signature.Clone(); $invalid[8] = $invalid[8] -bxor 1
    Assert-Rejected { $ledger::VerifyAndConsume($case.Root, $case.Message, $invalid, $case.Issued.Policy) } 'invalid signature'
    Assert-True (-not [System.IO.File]::Exists($case.SpentPath)) 'invalid evidence did not consume'
    $null = $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy)
    $count++
    $case = New-Case
    $different = [Palaco.WindowsTpm.NvAttestationPolicy]::new($signer, $nv,
        (Unhex $case.Issued.ChallengeHex), $public.Modulus, 8, 3, 4)
    Assert-Rejected { $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $different) } 'different policy floor'
    Assert-True (-not [System.IO.File]::Exists($case.SpentPath)) 'policy mismatch did not consume'
    $count++
    $case = New-Case
    [byte[]]$corrupt = [System.IO.File]::ReadAllBytes($case.IssuePath)
    $corrupt[80] = $corrupt[80] -bxor 1
    [System.IO.File]::WriteAllBytes($case.IssuePath, $corrupt)
    Assert-Rejected { $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy) } 'changed issue record'
    Assert-True (-not [System.IO.File]::Exists($case.SpentPath)) 'corrupt issuance did not consume'
    $count++
    $case = New-Case
    [System.IO.File]::WriteAllText($case.SpentPath, 'interrupted')
    Assert-Rejected { $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy) } 'partial spent marker blocks replay'
    Assert-True ([System.IO.File]::ReadAllText($case.SpentPath) -ceq 'interrupted') 'partial evidence preserved'
    $count++
    $first = New-Case; $second = New-Case
    Assert-True ($first.Issued.ChallengeHex -cne $second.Issued.ChallengeHex) 'fresh random challenges'
    $count++
    # Explicit limitation: deleting spent state defeats this local ledger.
    $case = New-Case
    $null = $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy)
    [System.IO.File]::Delete($case.SpentPath)
    $again = $ledger::VerifyAndConsume($case.Root, $case.Message, $case.Signature, $case.Issued.Policy)
    Assert-True (-not $again.LedgerRollbackProtectionVerified) 'restored ledger limitation'
    $count++
    # Exercise the standalone random issuance frontend before concurrency tests.
    $case = New-Case
    function Quote-IssuePath([string]$Path) { return "'" + $Path.Replace("'", "''") + "'" }
    $issuer = Join-Path $PSScriptRoot 'New-PalacoTpmNvChallenge.ps1'
    $issueCommand = '& ' + (Quote-IssuePath $issuer) +
        ' -ChallengeLedgerDirectory ' + (Quote-IssuePath $case.Root) +
        ' -QualifiedSignerHex ' + (Hex $signer) + ' -NvNameHex ' + (Hex $nv) +
        ' -RsaModulusHex ' + (Hex $public.Modulus) +
        ' -MinimumCounter 7 -ExpectedResetCount 3 -ExpectedRestartCount 4'
    $issueEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($issueCommand))
    $issueOutput = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -EncodedCommand $issueEncoded
    Assert-True ($LASTEXITCODE -eq 0) 'issuer process exit'
    $issuedJson = ($issueOutput -join [Environment]::NewLine) | ConvertFrom-Json
    Assert-True ($issuedJson.ChallengeHex.Length -eq 64 -and -not $issuedJson.RuntimeAuthorized) 'issuer JSON'
    [byte[]]$issuedNonce = Unhex $issuedJson.ChallengeHex
    [byte[]]$issuedMessage = $case.Message.Clone()
    [Array]::Copy($issuedNonce, 0, $issuedMessage, 44, 32)
    [byte[]]$issuedSignature = @(0,0x14,0,0x0b,1,0) + $rsa.SignData($issuedMessage,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $issuedPolicy = [Palaco.WindowsTpm.NvAttestationPolicy]::new($signer, $nv, $issuedNonce, $public.Modulus, 7, 3, 4)
    $issuerReview = $ledger::VerifyAndConsume($case.Root, $issuedMessage, $issuedSignature, $issuedPolicy)
    Assert-True ($issuerReview.ChallengeId -ceq $issuedJson.ChallengeId) 'issued CLI record consumable'
    $count++
    # Actual fresh-process concurrent use and subsequent replay through the CLI.
    $case = New-Case
    $attestPath = Join-Path $case.Root 'attest.bin'; $signaturePath = Join-Path $case.Root 'signature.bin'
    [System.IO.File]::WriteAllBytes($attestPath, $case.Message)
    [System.IO.File]::WriteAllBytes($signaturePath, $case.Signature)
    function Quote-Path([string]$Path) { return "'" + $Path.Replace("'", "''") + "'" }
    $entry = Join-Path $PSScriptRoot 'Use-PalacoTpmNvAttestation.ps1'
    $invoke = '& ' + (Quote-Path $entry) +
        ' -ChallengeLedgerDirectory ' + (Quote-Path $case.Root) +
        ' -AttestationPath ' + (Quote-Path $attestPath) +
        ' -SignaturePath ' + (Quote-Path $signaturePath) +
        ' -QualifiedSignerHex ' + (Hex $signer) + ' -NvNameHex ' + (Hex $nv) +
        ' -ChallengeHex ' + $case.Issued.ChallengeHex + ' -RsaModulusHex ' + (Hex $public.Modulus) +
        ' -MinimumCounter 7 -ExpectedResetCount 3 -ExpectedRestartCount 4'
    $command = '$ErrorActionPreference = "Stop"; try { ' + $invoke + '; exit 0 } catch { exit 17 }'
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $executable = (Get-Process -Id $PID).Path
    $processes = @()
    try {
        foreach ($i in 1..2) {
            $processes += Start-Process -FilePath $executable -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) -PassThru -RedirectStandardOutput (Join-Path $case.Root "out$i.json") -RedirectStandardError (Join-Path $case.Root "err$i.txt")
        }
        foreach ($process in $processes) { Assert-True ($process.WaitForExit(15000)) 'child deadline' }
        $codes = @($processes | ForEach-Object { $_.ExitCode })
        Assert-True (@($codes | Where-Object { $_ -eq 0 }).Count -eq 1) 'exactly one process wins'
        Assert-True (@($codes | Where-Object { $_ -eq 17 }).Count -eq 1) 'exactly one replay refused'
        foreach ($i in 1..2) {
            $content = [System.IO.File]::ReadAllText((Join-Path $case.Root "out$i.json"))
            if ($content.Trim().Length -gt 0) {
                $json = $content | ConvertFrom-Json
                Assert-True ($json.ChallengeConsumedInLocalLedger -and -not $json.RuntimeAuthorized) 'child JSON'
            }
        }
        $output = & $executable -NoProfile -NonInteractive -EncodedCommand $encoded
        Assert-True ($LASTEXITCODE -eq 17 -and $null -eq $output) 'fresh-process replay has no success output'
        $count += 2
    } finally {
        foreach ($process in $processes) {
            if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
            $process.Dispose()
        }
    }
    Write-Output "PASS: $count local challenge-ledger cases including concurrent/fresh-process replay; whole-ledger rollback NOT protected."
} finally {
    $rsa.Dispose()
    [System.IO.Directory]::Delete($suite, $true)
}
