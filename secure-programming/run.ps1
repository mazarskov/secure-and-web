param([string] $VaultPath)

$ErrorActionPreference = 'Stop'

if (-not $VaultPath) {
    $VaultPath = Join-Path (Split-Path -Parent $PSScriptRoot) '.runtime\secure-programming\vault.pmv'
}
$VaultPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($VaultPath)
$vaultDirectory = Split-Path -Parent $VaultPath
$buildDirectory = Join-Path $PSScriptRoot 'build-launcher'
$exe = Join-Path $buildDirectory 'pm.exe'
$config = Join-Path $PSScriptRoot 'config/session.conf'
$setting = Get-Content -LiteralPath $config -Raw
if ($setting -cnotmatch '\A\s*session_timeout_seconds\s*=\s*([0-9]+)\s*\z') {
    throw "Set session_timeout_seconds in $config to a whole number from 1 to 86400."
}
$timeout = $Matches[1]

function Invoke-BuildStep([string] $Program, [string[]] $Arguments, [string] $Failure) {
    $buildOutput = & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        $buildOutput | Out-Host
        throw $Failure
    }
}

function Build-PasswordManager {
    $cmake = Get-Command cmake.exe -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $cmake) {
        throw 'CMake 3.23 or newer is required. Install CMake and make it available on PATH.'
    }

    $mingwBin = Join-Path $env:SystemDrive 'msys64\mingw64\bin'
    if (-not (Test-Path -LiteralPath (Join-Path $mingwBin 'gcc.exe') -PathType Leaf)) {
        $gccOnPath = Get-Command gcc.exe -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        $mingwBin = if ($gccOnPath) { Split-Path -Parent $gccOnPath.Source }
    }
    if (-not $mingwBin -or -not (Test-Path -LiteralPath (Join-Path $mingwBin 'mingw32-make.exe') -PathType Leaf)) {
        throw '64-bit MinGW GCC and mingw32-make are required. Install them through MSYS2 or add their bin directory to PATH.'
    }

    $gcc = Join-Path $mingwBin 'gcc.exe'
    $make = Join-Path $mingwBin 'mingw32-make.exe'
    $originalPath = $env:Path
    [void] [IO.Directory]::CreateDirectory($buildDirectory)
    $buildLock = [IO.File]::Open((Join-Path $buildDirectory 'launcher.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $env:Path = "$mingwBin;$originalPath"
        $target = & $gcc -dumpmachine
        if ($LASTEXITCODE -ne 0 -or $target -ne 'x86_64-w64-mingw32') {
            throw 'The launcher requires the x86-64 MinGW GCC toolchain.'
        }

        $packageDirectory = Join-Path $buildDirectory 'libsodium-1.0.22'
        $sodium = Join-Path $packageDirectory 'libsodium-win64'
        $include = Join-Path $sodium 'include'
        $library = Join-Path $sodium 'lib\libsodium.a'
        $packageReady = Join-Path $packageDirectory 'extracted'
        if (-not ((Test-Path -LiteralPath $packageReady -PathType Leaf) -and
                  (Test-Path -LiteralPath (Join-Path $include 'sodium.h') -PathType Leaf) -and
                  (Test-Path -LiteralPath $library -PathType Leaf))) {
            Write-Host 'Preparing libsodium for the first build...'
            [void] [IO.Directory]::CreateDirectory($packageDirectory)
            $archive = Join-Path $packageDirectory 'libsodium-1.0.22-mingw.tar.gz'
            $url = 'https://download.libsodium.org/libsodium/releases/libsodium-1.0.22-mingw.tar.gz'
            Invoke-BuildStep 'curl.exe' @('--fail', '--silent', '--show-error', '--location',
                '--output', $archive, $url) 'Could not download libsodium.'
            $expectedHash = '1D99E0AFAF27BCE664249232E9DC628AE6BB7B49F0AB53AD6DB372B028A35D9D'
            if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
                throw 'The libsodium download failed its SHA-256 check.'
            }
            Invoke-BuildStep 'tar.exe' @('-xzf', $archive, '-C', $packageDirectory, 'libsodium-win64') `
                'Could not extract libsodium.'
            [IO.File]::WriteAllText($packageReady, $expectedHash)
        }

        Invoke-BuildStep $cmake.Source @('-S', $PSScriptRoot, '-B', $buildDirectory,
            '-G', 'MinGW Makefiles', '-DCMAKE_BUILD_TYPE=Release', '-DBUILD_TESTING=OFF',
            "-DCMAKE_C_COMPILER=$gcc", "-DCMAKE_MAKE_PROGRAM=$make", "-DSodium_INCLUDE_DIR=$include",
            "-DSodium_LIBRARY=$library", '-DPM_SODIUM_STATIC=ON') 'Could not configure the password manager.'
        Invoke-BuildStep $cmake.Source @('--build', $buildDirectory, '--parallel') `
            'Could not build the password manager.'
    } finally {
        $env:Path = $originalPath
        $buildLock.Dispose()
    }
}

Build-PasswordManager
[void] [IO.Directory]::CreateDirectory($vaultDirectory)
Write-Host "Vault: $VaultPath"
$launchArguments = @('session', $timeout, '--vault', $VaultPath)
if (-not (Test-Path -LiteralPath $VaultPath -PathType Leaf)) {
    Write-Host 'Create your vault with a master passphrase of at least 12 characters. Press Ctrl+C to exit.'
    $launchArguments += '--create'
}
& $exe @launchArguments
exit $LASTEXITCODE
