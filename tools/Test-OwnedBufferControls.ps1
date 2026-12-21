# Windows x64, development correctness only. No driver, benchmark or release qualification.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne 'X64') {
    throw 'Windows x64 PowerShell 7 or later is required.'
}

function Get-Sha([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Test-Tool([string]$File) {
    $cert = Get-AuthenticodeSignature -LiteralPath $File
    if ($cert.Status -ne 'Valid' -or $cert.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
        throw 'Microsoft build-tool signature validation failed.'
    }
}

# Read both pipes concurrently. A fixed-size sink cannot accumulate unbounded
# output; overflow, a stalled process, non-EOF, stderr or a bad exit all fail.
function Invoke-Control([string]$Image, [string]$Case) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Image
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($Image)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $p = [Diagnostics.Process]::new()
    $p.StartInfo = $info
    $stdout = [IO.MemoryStream]::new([byte[]]::new(2048), $true)
    $stderr = [IO.MemoryStream]::new([byte[]]::new(2048), $true)
    $stdout.SetLength(0)
    $stderr.SetLength(0)
    $started = $false
    try {
        $started = $p.Start()
        if (-not $started) { throw "$Case failed to start." }
        $p.StandardInput.Close()
        $outTask = $p.StandardOutput.BaseStream.CopyToAsync($stdout)
        $errTask = $p.StandardError.BaseStream.CopyToAsync($stderr)
        if (-not $p.WaitForExit(30000)) { throw "$Case exceeded its runtime budget." }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($outTask,$errTask), 5000)) {
            throw "$Case streams did not reach EOF."
        }
        $bytes = $stdout.ToArray()
        $errBytes = $stderr.ToArray()
        $accepted = & $reader -Case $Case -Stdout $bytes -Stderr $errBytes -ExitCode $p.ExitCode
        if ($accepted -isnot [bool] -or -not $accepted) { throw "$Case result reader refused." }
        Write-Host "$Case PASS stdoutBytes=$($bytes.Length) stdoutSHA256=$(Get-Sha $bytes) stderrBytes=$($errBytes.Length) exit=$($p.ExitCode)"
    } finally {
        try {
            if ($started -and -not $p.HasExited) {
                try { $p.Kill($true) }
                catch [InvalidOperationException] { if (-not $p.HasExited) { throw } }
                if (-not $p.WaitForExit(5000)) { throw "$Case process did not stop." }
            }
        } finally { $stdout.Dispose(); $stderr.Dispose(); $p.Dispose() }
    }
}

# Use Microsoft's selected stable VC toolset; independently select the newest
# *complete installed* Windows SDK. Do not fetch a toolchain while running a test.
$pf = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
$vswhere = Join-Path $pf 'Microsoft Visual Studio\Installer\vswhere.exe'
Test-Tool $vswhere
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if ($LASTEXITCODE -ne 0 -or @($vs).Count -ne 1 -or -not $vs) { throw 'Stable MSVC installation not found.' }
$vcVersion = [IO.File]::ReadAllText((Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt')).Trim()
if ($vcVersion -notmatch '\A14\.\d+\.\d+\z') { throw 'Unexpected stable MSVC manifest.' }
$vc = Join-Path $vs "VC\Tools\MSVC\$vcVersion"
$cl = Join-Path $vc 'bin\Hostx64\x64\cl.exe'
$link = Join-Path $vc 'bin\Hostx64\x64\link.exe'
Test-Tool $cl
Test-Tool $link
$kits = Join-Path $pf 'Windows Kits\10'
$sdk = Get-ChildItem -LiteralPath (Join-Path $kits 'Include') -Directory | Where-Object {
    $_.Name -match '\A10\.\d+\.\d+\.\d+\z' -and
    (Test-Path -LiteralPath (Join-Path $_.FullName 'ucrt\stdio.h')) -and
    (Test-Path -LiteralPath (Join-Path $_.FullName 'um\Windows.h')) -and
    (Test-Path -LiteralPath (Join-Path $_.FullName 'shared\sdkddkver.h')) -and
    (Test-Path -LiteralPath (Join-Path $kits "Lib\$($_.Name)\ucrt\x64\libucrt.lib")) -and
    (Test-Path -LiteralPath (Join-Path $kits "Lib\$($_.Name)\um\x64\kernel32.lib"))
} | Sort-Object -Descending -Property { [version]$_.Name } | Select-Object -First 1 -ExpandProperty Name
if (-not $sdk) { throw 'Complete Windows SDK x64 not found.' }
foreach ($flag in 'CL','_CL_','LINK','_LINK_') {
    if ([Environment]::GetEnvironmentVariable($flag)) { throw "Nondefault $flag flags found." }
}

$sourceRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'research\owned_buffer'
$reader = Join-Path $sourceRoot 'check_owned_result.ps1'
$parent = (Get-Item -LiteralPath $ScratchRoot).FullName
$scratch = Join-Path $parent ('flitzram-ci-' + [Guid]::NewGuid().ToString('N'))
$created = New-Item -ItemType Directory -Path $scratch -ErrorAction Stop
$priorInclude, $priorLib = $env:INCLUDE, $env:LIB
try {
    $env:INCLUDE = (@((Join-Path $vc 'include')) + @('ucrt','shared','um' | ForEach-Object { Join-Path $kits "Include\$sdk\$_" })) -join ';'
    $env:LIB = (@((Join-Path $vc 'lib\x64')) + @('ucrt','um' | ForEach-Object { Join-Path $kits "Lib\$sdk\$_\x64" })) -join ';'
    $clHash = (Get-FileHash -LiteralPath $cl).Hash.ToLowerInvariant()
    $linkHash = (Get-FileHash -LiteralPath $link).Hash.ToLowerInvariant()
    Write-Host "MSVC=$vcVersion SDK=$sdk arch=x64 CLsha256=$clHash LINKsha256=$linkHash"
    # Private raw diagnostics are never uploaded, only invariant error codes.
    foreach ($t in @(@('Contract','contract_tests'),@('PoolV2','pool_tests'))) {
        $case, $base = $t
        $source = Join-Path $sourceRoot "$base.cpp"
        $obj = Join-Path $scratch "$base.obj"
        $exe = Join-Path $scratch "$base.exe"
        $diag = @(& $cl '/nologo' '/std:c++20' '/permissive-' '/EHsc' '/W4' '/WX' '/O2' '/MT' '/utf-8' '/c' "/Fo$obj" $source 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $codes = ([regex]::Matches(($diag -join ' '), '\b(?:C|D)\d{4}\b') | ForEach-Object Value) -join ','
            throw "$case compile failed: exit=$LASTEXITCODE codes=$codes"
        }
        $diag = @(& $link '/nologo' '/INCREMENTAL:NO' '/MACHINE:X64' '/SUBSYSTEM:CONSOLE' "/OUT:$exe" $obj 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $codes = ([regex]::Matches(($diag -join ' '), '\bLNK\d{4}\b') | ForEach-Object Value) -join ','
            throw "$case link failed: exit=$LASTEXITCODE codes=$codes"
        }
        $image = [IO.File]::ReadAllBytes($exe)
        if ($image.Length -lt 256 -or [BitConverter]::ToUInt16($image,0) -ne 0x5a4d) { throw 'Invalid image.' }
        $pe = [BitConverter]::ToInt32($image,60)
        if ($pe -lt 64 -or $pe -gt $image.Length - 6 -or
            [BitConverter]::ToUInt32($image,$pe) -ne 0x4550 -or [BitConverter]::ToUInt16($image,$pe + 4) -ne 0x8664) {
            throw 'Invalid AMD64 PE image.'
        }
        Write-Host "$case imageSHA256=$(Get-Sha $image)"
        Invoke-Control $exe $case
    }
} finally {
    $env:INCLUDE, $env:LIB = $priorInclude, $priorLib
    foreach ($name in 'contract_tests.obj','contract_tests.exe','pool_tests.obj','pool_tests.exe') {
        $leaf = Join-Path $created.FullName $name
        if ([IO.File]::Exists($leaf)) { [IO.File]::Delete($leaf) }
    }
    # Nonrecursive: do not remove an unexpected file or follow symlinks.
    [IO.Directory]::Delete($created.FullName, $false)
}
