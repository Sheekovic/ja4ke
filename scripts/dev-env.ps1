# Prepares this PowerShell window to build the crates that compile BoringSSL
# (ja4ke-client). Run it dot-sourced, once per window:
#
#     . .\scripts\dev-env.ps1
#
# Needs Visual Studio 2022 with C++ tools, plus CMake, NASM and LLVM:
#     winget install Kitware.CMake NASM.NASM LLVM.LLVM

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw "Visual Studio with C++ tools was not found." }

# MSVC environment (INCLUDE, LIB, ...): bindgen's clang needs INCLUDE to find stdlib.h.
cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && set" | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] }
}

$tools = @("C:\Program Files\CMake\bin", "$env:LOCALAPPDATA\bin\NASM", "C:\Program Files\NASM", "C:\Program Files\LLVM\bin")
$env:PATH = (($tools | Where-Object { Test-Path $_ }) -join ";") + ";$env:PATH"
$env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"

foreach ($tool in "cmake", "nasm", "clang") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { Write-Warning "$tool not found on PATH" }
}
Write-Host "ja4ke build environment ready (MSVC, CMake, NASM, LLVM)."
