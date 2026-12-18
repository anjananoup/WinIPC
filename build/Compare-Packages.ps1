<#
.SYNOPSIS
Compares the DLLs inside two sets of WinIPC packages, byte for byte (docs/VERIFYING.md).

.EXAMPLE
pwsh build/Compare-Packages.ps1 downloaded mine
Exits with 0 when both folders hold the same packages with identical DLLs, 1 when they differ.
#>
param(
    [Parameter(Mandatory = $true)][string] $First,
    [Parameter(Mandatory = $true)][string] $Second
)

$ErrorActionPreference = 'Stop'

function Get-DllHashes([string] $folder) {
    $packages = @(Get-ChildItem -Path $folder -Filter '*.nupkg' -File)
    if ($packages.Count -eq 0) { throw "No .nupkg files in $folder." }
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
    try {
        $result = [ordered]@{}
        foreach ($package in $packages | Sort-Object Name) {
            $target = Join-Path $work $package.BaseName
            # Expand-Archive only takes .zip names; a .nupkg is a zip file.
            [System.IO.Compression.ZipFile]::ExtractToDirectory($package.FullName, $target)
            # lib/ holds the libraries; analyzers/ holds the source generator (WinIPC.Generators).
            foreach ($folderName in 'lib', 'analyzers') {
                $dlls = Join-Path $target $folderName
                if (-not (Test-Path -LiteralPath $dlls)) { continue }
                foreach ($dll in Get-ChildItem -Path $dlls -Filter '*.dll' -File -Recurse | Sort-Object FullName) {
                    $name = $package.BaseName + '/' + $dll.FullName.Substring($target.Length + 1).Replace('\', '/')
                    $result[$name] = (Get-FileHash -LiteralPath $dll.FullName -Algorithm SHA256).Hash
                }
            }
        }
        return $result
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$a = Get-DllHashes $First
$b = Get-DllHashes $Second
$differences = 0
foreach ($name in @($a.Keys) + @($b.Keys) | Sort-Object -Unique) {
    $left = $a[$name]
    $right = $b[$name]
    if ($left -ne $right) {
        $differences++
        Write-Host "DIFFERENT $name"
        Write-Host "  ${First}: $(if ($left) { $left } else { 'missing' })"
        Write-Host "  ${Second}: $(if ($right) { $right } else { 'missing' })"
    }
}

if ($differences -gt 0) {
    Write-Host "$differences DLLs differ."
    exit 1
}

if ($a.Count -eq 0) {
    Write-Host "No DLLs found."
    exit 1
}

Write-Host "Identical: $($a.Count) DLLs."
