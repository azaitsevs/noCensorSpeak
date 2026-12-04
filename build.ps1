param(
    [ValidateSet('build','test','check','clippy')]
    [string] $Action = 'build',
    [switch] $Offline,
    [switch] $NoDist
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (!(Test-Path -LiteralPath 'tools/node-win-x64/node.exe' -PathType Leaf) -or
    !(Test-Path -LiteralPath 'relay/node_modules/hyperdht/package.json' -PathType Leaf)) {
    throw 'Prepare the embedded voice runtime first with ./tools/prepare-build.ps1.'
}
if (!$env:VCToolsInstallDir) {
    $vc = Get-ChildItem "$env:ProgramFiles/Microsoft Visual Studio/*/*/VC/Tools/MSVC/*" -Directory |
        Where-Object { Test-Path "$_/bin/Hostx64/x64/cl.exe" } | Sort-Object Name -Descending | Select-Object -First 1
    $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
    $sdk = Get-ChildItem "$kits/Include" -Directory | Where-Object { Test-Path "$kits/Lib/$($_.Name)/um/x64/user32.lib" } |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    if (!$vc -or !$sdk) { throw 'Install the Visual C++ x64 build tools and Windows SDK.' }
    $ver = $sdk.Name
    $env:VCToolsInstallDir = "$vc\"
    $env:VCINSTALLDIR = "$($vc.Parent.Parent.Parent.FullName)\"
    $env:WindowsSdkDir = "$kits\"
    $env:WindowsSDKVersion = "$ver\"
    $env:PATH = "$vc/bin/Hostx64/x64;$kits/bin/$ver/x64;$env:PATH"
    $env:INCLUDE = "$vc/include;$sdk/ucrt;$sdk/shared;$sdk/um;$sdk/winrt"
    $env:LIB = "$vc/lib/x64;$kits/Lib/$ver/ucrt/x64;$kits/Lib/$ver/um/x64"
}
$env:CMAKE_GENERATOR = 'NMake Makefiles'
if (!$env:CMAKE -and !(Get-Command cmake -ErrorAction SilentlyContinue)) {
    $local = Get-ChildItem "$PSScriptRoot/tools/cmake-*/bin/cmake.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (!$local) { throw 'Install CMake 3.x or run ./tools/prepare-build.ps1.' }
    $env:CMAKE = $local.FullName
}
$flags = @('--locked','--release','-j','6')
if ($Action -eq 'test') { $flags += '--workspace' }
if ($Offline) { $flags += '--offline' }

$metadataFlags = @('--locked', '--format-version', '1', '--no-deps')
if ($Offline) { $metadataFlags += '--offline' }
$metadata = & cargo metadata @metadataFlags | ConvertFrom-Json
if ($LASTEXITCODE) { exit $LASTEXITCODE }
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
if (![IO.Path]::IsPathRooted($cargoHome)) { $cargoHome = Join-Path $PSScriptRoot $cargoHome }
$sourceRoots = @(
    @{ Path = $metadata.workspace_root; Virtual = '/workspace' }
    @{ Path = $cargoHome; Virtual = '/cargo' }
    @{ Path = $metadata.target_directory; Virtual = '/target' }
)
$remapFlags = foreach ($sourceRoot in $sourceRoots) {
    $path = [IO.Path]::GetFullPath($sourceRoot.Path)
    if ($path.StartsWith('\\?\UNC\')) {
        $path = '\\' + $path.Substring(8)
    } elseif ($path.StartsWith('\\?\')) {
        $path = $path.Substring(4)
    }
    $extended = if ($path.StartsWith('\\')) { '\\?\UNC\' + $path.Substring(2) } else { '\\?\' + $path }
    foreach ($prefix in @($path, $path.Replace('\', '/'), $extended)) {
        "--remap-path-prefix=$prefix=$($sourceRoot.Virtual)"
    }
}

$originalEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
# Opus is compiled by MSVC, so rustc path remapping does not affect its __FILE__ strings.
$originalClTail = $env:_CL_
$useEncodedFlags = $null -ne $originalEncodedFlags -or $null -ne $env:RUSTFLAGS
$remapConfig = $null
try {
    $env:_CL_ = ($originalClTail + ' "/d1trimfile:' + [IO.Path]::GetFullPath($cargoHome) + '"').Trim()
    if ($useEncodedFlags) {
        # Cargo gives environment rustflags precedence over all configured rustflags.
        $separator = [char]31
        $callerFlags = @()
        if ($originalEncodedFlags) {
            $callerFlags = $originalEncodedFlags.Split($separator)
        } elseif ($null -eq $originalEncodedFlags) {
            $callerFlags = @($env:RUSTFLAGS.Split(' ') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $env:CARGO_ENCODED_RUSTFLAGS = ($callerFlags + $remapFlags) -join $separator
    } else {
        # Join the remaps with configured flags, including the MSVC static CRT.
        [void][IO.Directory]::CreateDirectory($metadata.target_directory)
        $remapConfig = Join-Path $metadata.target_directory "remap-$([guid]::NewGuid().ToString('N')).toml"
        $remapArray = ConvertTo-Json -InputObject @($remapFlags) -Compress
        [IO.File]::WriteAllText($remapConfig, "[target.'cfg(windows)']`nrustflags = $remapArray`n")
        $flags += @('--config', $remapConfig)
    }

    if ($Action -eq 'build') {
        $messages = & cargo build @flags --message-format=json-render-diagnostics
    } else {
        & cargo $Action @flags
    }
    $cargoExitCode = $LASTEXITCODE
} finally {
    $env:_CL_ = $originalClTail
    if ($useEncodedFlags) {
        $env:CARGO_ENCODED_RUSTFLAGS = $originalEncodedFlags
    }
    if ($remapConfig) {
        [IO.File]::Delete($remapConfig)
    }
}
if ($cargoExitCode) { exit $cargoExitCode }

if ($Action -eq 'build') {
    $binary = $messages | ConvertFrom-Json | Where-Object {
        $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'noCensorSpeak' -and
        $_.target.kind -contains 'bin' -and $_.executable
    } | Select-Object -Last 1
    if (!$binary) { throw 'Cargo did not report the noCensorSpeak executable.' }
    $artifact = Get-Item -LiteralPath $binary.executable
    if ($NoDist) {
        Write-Output $artifact.FullName
        return
    }
    New-Item -ItemType Directory -Force dist | Out-Null
    $destination = Join-Path $PSScriptRoot 'dist/noCensorSpeak.exe'
    $running = Get-Process -Name noCensorSpeak -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $destination }
    if ($running) {
        $version = (Get-Content -LiteralPath 'Cargo.toml' | Select-String '^version = "([^"]+)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
        $releaseDir = New-Item -ItemType Directory -Force (Join-Path 'dist' $version)
        $destination = Join-Path $releaseDir.FullName 'noCensorSpeak.exe'
    }
    Copy-Item -LiteralPath $artifact.FullName -Destination $destination -Force
    $digest = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    $checksums = Join-Path (Split-Path -Parent $destination) 'SHA256SUMS.txt'
    [IO.File]::WriteAllText($checksums, "$digest  noCensorSpeak.exe`n", [Text.Encoding]::ASCII)
    Write-Output (Get-Item -LiteralPath $destination).FullName
}

