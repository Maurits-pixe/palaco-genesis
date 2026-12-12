#requires -Version 5.1
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'PalacoTpmNvAttestation.cs')
function Assert-True([bool]$Condition, [string]$Label) {
    if (-not $Condition) { throw "FAIL: $Label" }
}
function Assert-Rejected([scriptblock]$Action, [string]$Label) {
    $rejected = $false
    try { $null = & $Action } catch { $rejected = $true }
    Assert-True $rejected $Label
}
function Set-U64([byte[]]$Buffer, [int]$Offset, [uint64]$Value) {
    $bytes = [BitConverter]::GetBytes($Value)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($bytes) }
    [Array]::Copy($bytes, 0, $Buffer, $Offset, 8)
}
$rsa = [System.Security.Cryptography.RSACng]::new(2048)
try {
    $public = $rsa.ExportParameters($false)
    [byte[]]$signer = @(0,0x0b) + (New-Object byte[] 32)
    [byte[]]$nv = @(0,0x0b) + (New-Object byte[] 32)
    $signer[33] = 9; $nv[33] = 10
    [byte[]]$challenge = New-Object byte[] 32
    $challenge[0] = 11
    [byte[]]$message = New-Object byte[] 149
    [Array]::Copy([byte[]]@(0xff,0x54,0x43,0x47,0x80,0x14,0,34), 0, $message, 0, 8)
    [Array]::Copy($signer, 0, $message, 8, 34)
    $message[43] = 32
    [Array]::Copy($challenge, 0, $message, 44, 32)
    $message[87] = 3; $message[91] = 4; $message[92] = 1
    $message[102] = 34
    [Array]::Copy($nv, 0, $message, 103, 34)
    $message[140] = 8
    Set-U64 $message 141 42
    function Sign-Fixture([byte[]]$Bytes) {
        return [byte[]](@(0,0x14,0,0x0b,1,0) + $rsa.SignData($Bytes,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1))
    }
    $policy = [Palaco.WindowsTpm.NvAttestationPolicy]::new($signer, $nv, $challenge, $public.Modulus, 7, 3, 4)
    $signature = Sign-Fixture $message
    $verifier = [Palaco.WindowsTpm.NvAttestationVerifier]
    $result = $verifier::Verify($message, $signature, $policy)
    Assert-True ($result.CounterDecimal -ceq '42') 'signed value'
    Assert-True ($result.SignatureValidUnderPinnedKey -and $result.ChallengeBound) 'signature and challenge'
    Assert-True (-not $result.AntiRollbackVerified -and -not $result.DeviceProvenanceVerified -and
        -not $result.RuntimeAuthorized -and -not $result.ChallengeReplayReserved) 'limits preserved'
    $count = 1
    for ($length = 0; $length -lt $message.Length; $length++) {
        $short = New-Object byte[] $length
        [Array]::Copy($message, $short, $length)
        Assert-Rejected { $verifier::Verify($short, $signature, $policy) } "truncated $length"
        $count++
    }
    foreach ($offset in @(0,4,7,9,43,44,84,88,92,102,103,138,140,148)) {
        [byte[]]$changed = $message.Clone()
        $changed[$offset] = $changed[$offset] -bxor 1
        Assert-Rejected { $verifier::Verify($changed, $signature, $policy) } "changed field $offset"
        $count++
    }
    foreach ($offset in @(0,2,4,6,261)) {
        [byte[]]$badSignature = $signature.Clone()
        $badSignature[$offset] = $badSignature[$offset] -bxor 1
        Assert-Rejected { $verifier::Verify($message, $badSignature, $policy) } "signature mutation $offset"
        $count++
    }
    # Re-sign wrong semantics so a mathematically valid signature cannot bypass checks.
    foreach ($offset in @(5,44,87,91,92,136,138,140)) {
        [byte[]]$changed = $message.Clone()
        $changed[$offset] = $changed[$offset] -bxor 1
        $signedChanged = Sign-Fixture $changed
        Assert-Rejected { $verifier::Verify($changed, $signedChanged, $policy) } "validly signed wrong semantics $offset"
        $count++
    }
    [byte[]]$below = $message.Clone()
    Set-U64 $below 141 6
    $signedBelow = Sign-Fixture $below
    Assert-Rejected { $verifier::Verify($below, $signedBelow, $policy) } 'signed below-floor value'
    $count++
    [byte[]]$freshChallenge = $challenge.Clone(); $freshChallenge[0] = 12
    $freshPolicy = [Palaco.WindowsTpm.NvAttestationPolicy]::new($signer, $nv, $freshChallenge, $public.Modulus, 7, 3, 4)
    Assert-Rejected { $verifier::Verify($message, $signature, $freshPolicy) } 'prior challenge replay'
    $count++
    # Reusing the ORIGINAL policy still accepts replay: no durable reservation exists.
    $null = $verifier::Verify($message, $signature, $policy)
    $count++
    [byte[]]$maximum = $message.Clone()
    Set-U64 $maximum 141 ([uint64]::MaxValue)
    $maxReview = $verifier::Verify($maximum, (Sign-Fixture $maximum), $policy)
    Assert-True ($maxReview.CounterDecimal -ceq '18446744073709551615') 'uint64 exact'
    $count++
    # Captured policy inputs cannot be changed through original arrays.
    $challenge[0] = 99
    $null = $verifier::Verify($message, $signature, $policy)
    $count++
    # Verify the standalone bounded-file/JSON entry point in a fresh process.
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('palaco-nv062-' + [guid]::NewGuid().ToString('N'))
    $null = [System.IO.Directory]::CreateDirectory($root)
    try {
        $attestPath = Join-Path $root 'attest.bin'
        $signaturePath = Join-Path $root 'signature.bin'
        [System.IO.File]::WriteAllBytes($attestPath, $message)
        [System.IO.File]::WriteAllBytes($signaturePath, [byte[]]$signature)
        function Hex-Bytes([byte[]]$Bytes) { return [BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant() }
        function Quote-Path([string]$Path) { return "'" + $Path.Replace("'", "''") + "'" }
        $entry = Join-Path $PSScriptRoot 'Verify-PalacoTpmNvAttestation.ps1'
        # Challenge input array was mutated above; reconstruct the independent original.
        [byte[]]$originalChallenge = New-Object byte[] 32
        $originalChallenge[0] = 11
        $command = '& ' + (Quote-Path $entry) +
            ' -AttestationPath ' + (Quote-Path $attestPath) +
            ' -SignaturePath ' + (Quote-Path $signaturePath) +
            ' -QualifiedSignerHex ' + (Hex-Bytes $signer) +
            ' -NvNameHex ' + (Hex-Bytes $nv) +
            ' -ChallengeHex ' + (Hex-Bytes $originalChallenge) +
            ' -RsaModulusHex ' + (Hex-Bytes $public.Modulus) +
            ' -MinimumCounter 7 -ExpectedResetCount 3 -ExpectedRestartCount 4'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $executable = (Get-Process -Id $PID).Path
        $output = & $executable -NoProfile -NonInteractive -EncodedCommand $encoded
        Assert-True ($LASTEXITCODE -eq 0) 'standalone verifier exit'
        $json = ($output -join [Environment]::NewLine) | ConvertFrom-Json
        Assert-True ($json.CounterDecimal -ceq '42' -and $json.ChallengeBound) 'standalone JSON'
        Assert-True (-not $json.DeviceProvenanceVerified -and -not $json.RuntimeAuthorized) 'standalone held limits'
        $count++
    } finally { [System.IO.Directory]::Delete($root, $true) }
    Write-Output "PASS: $count signed NV attestation cases; software fixture key, TPM provenance NOT VERIFIED."
} finally { $rsa.Dispose() }
