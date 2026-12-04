param([switch] $Offline)

$ErrorActionPreference = 'Stop'
$repo = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$node = Join-Path $PSScriptRoot 'node-win-x64/node.exe'
$nodeSha256 = 'fdddbf4581e046b8102815d56208d6a248950bb554570b81519a8a5dacfee95d'
$cmakeName = 'cmake-3.31.8-windows-x86_64'
$cmakeRoot = Join-Path $PSScriptRoot $cmakeName
$cmakeSha256 = 'c2767a203088761c41b7568d0d5864d1e6be82c18e155aba5c64b9b8c8bebb0e'
$cmakeArchiveSha256 = '81aa9964dbabd71fe02e7ec50472fd3ad56138c49944515ece9001efbff8d719'
$runtime = Join-Path $repo 'relay/node_modules'
$runtimeScript = Join-Path $PSScriptRoot 'prepare-runtime.cjs'

if (!(Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Install Rust with Cargo and the x86_64-pc-windows-msvc toolchain.'
}

function Test-Hash([string] $File, [string] $Expected) {
    (Test-Path -LiteralPath $File -PathType Leaf) -and
        (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -eq $Expected
}

function Get-VerifiedDownload([string] $Uri, [string] $File, [string] $Expected) {
    & curl.exe --fail --location --silent --show-error --connect-timeout 20 --max-time 300 --output $File $Uri
    if ($LASTEXITCODE -ne 0) { throw "Download failed for $Uri" }
    if (!(Test-Hash $File $Expected)) { throw "SHA-256 mismatch for $Uri" }
}

function Install-StagedDirectory([string] $Source, [string] $Destination) {
    $previous = Join-Path $stage.FullName ((Split-Path -Leaf $Destination) + '.previous')
    $replace = Test-Path -LiteralPath $Destination
    if ($replace) { [IO.Directory]::Move($Destination, $previous) }
    try { [IO.Directory]::Move($Source, $Destination) }
    catch {
        if ($replace) { [IO.Directory]::Move($previous, $Destination) }
        throw
    }
}

$output = New-Item -ItemType Directory -Force -Path (Join-Path $repo 'target')
$lock = [IO.File]::Open((Join-Path $output.FullName 'prepare-build.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
$stage = $null
try {
    $stage = New-Item -ItemType Directory -Path (Join-Path $output.FullName "prepare-$([guid]::NewGuid())")
    if (!(Test-Hash $node $nodeSha256)) {
        if ($Offline) { throw 'Node.js v22.20.0 x64 is missing or invalid. Run prepare-build.ps1 with network access.' }
        $download = Join-Path $stage.FullName 'node.exe'
        Get-VerifiedDownload 'https://nodejs.org/download/release/v22.20.0/win-x64/node.exe' $download $nodeSha256
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $node) | Out-Null
        Move-Item -LiteralPath $download -Destination $node -Force
    }

    $cmake = Join-Path $cmakeRoot 'bin/cmake.exe'
    $cmakeModules = Join-Path $cmakeRoot 'share/cmake-3.31/Modules/CMakeDetermineSystem.cmake'
    if (!(Test-Hash $cmake $cmakeSha256) -or !(Test-Path -LiteralPath $cmakeModules -PathType Leaf)) {
        if ($Offline) { throw 'CMake 3.31.8 x64 is missing or invalid. Run prepare-build.ps1 with network access.' }
        $zip = Join-Path $stage.FullName "$cmakeName.zip"
        Get-VerifiedDownload "https://github.com/Kitware/CMake/releases/download/v3.31.8/$cmakeName.zip" $zip $cmakeArchiveSha256
        & tar.exe -xf $zip -C $stage.FullName
        if ($LASTEXITCODE -ne 0) { throw 'Failed to extract the verified Kitware archive.' }
        $extracted = Join-Path $stage.FullName $cmakeName
        if (!(Test-Hash (Join-Path $extracted 'bin/cmake.exe') $cmakeSha256)) {
            throw 'Unexpected cmake.exe in the Kitware archive.'
        }
        Install-StagedDirectory $extracted $cmakeRoot
    }

    $runtimeValid = $false
    if (Test-Path -LiteralPath $runtime -PathType Container) {
        & $node $runtimeScript check $runtime
        $runtimeValid = $LASTEXITCODE -eq 0
    }
    if (!$runtimeValid) {
        if ($Offline) { throw 'The Windows voice runtime is missing or invalid. Run prepare-build.ps1 with network access.' }
        & $node $runtimeScript restore $stage.FullName
        if ($LASTEXITCODE -ne 0) { throw 'Failed to prepare the Windows voice runtime.' }
        Install-StagedDirectory (Join-Path $stage.FullName 'node_modules') $runtime
    }

    $flags = @('fetch', '--locked', '--target', 'x86_64-pc-windows-msvc')
    if ($Offline) { $flags += '--offline' }
    Push-Location -LiteralPath $repo
    try {
        & cargo @flags
        if ($LASTEXITCODE -ne 0) { throw 'Cargo could not fetch the locked Windows dependencies.' }
    }
    finally { Pop-Location }
    Write-Output 'Windows x64 build prerequisites are ready.'
}
finally {
    try {
        if ($stage -and $stage.FullName.StartsWith($output.FullName + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $stage.FullName -Recurse -Force
        }
    }
    catch {
        Write-Warning "Could not remove temporary build prerequisites at $($stage.FullName): $($_.Exception.Message)"
    }
    finally { $lock.Dispose() }
}
