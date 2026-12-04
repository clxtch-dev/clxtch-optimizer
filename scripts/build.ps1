[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)

    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Command exited with code $LASTEXITCODE."
    }
}

function Test-BuildPython {
    param([string]$Command, [string[]]$Selector = @())

    $probe = 'import struct, sys, tkinter; sys.exit(not (sys.version_info >= (3, 10) and struct.calcsize(''P'') == 8))'
    $ErrorActionPreference = 'Continue'
    & $Command @Selector -c $probe 2>$null
    return $LASTEXITCODE -eq 0
}

function New-BuildEnvironment {
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) {
        foreach ($selector in '-3.12', '-3') {
            if (Test-BuildPython $launcher.Source @($selector)) {
                Invoke-Checked $launcher.Source @($selector, '-m', 'venv', 'venv')
                return
            }
        }
    }
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($pythonCommand -and (Test-BuildPython $pythonCommand.Source)) {
        Invoke-Checked $pythonCommand.Source @('-m', 'venv', 'venv')
        return
    }
    throw 'Install 64-bit Python 3.10 or newer with Tkinter. Python 3.12 is recommended.'
}

function Write-VersionResource {
    param([string]$Path, [string]$Version)

    if ($Version -notmatch '^\d+\.\d+\.\d+$') {
        throw "Invalid application version: $Version"
    }
    $parts = ($Version.Split('.') + '0') -join ', '
    $resource = @"
VSVersionInfo(
    ffi=FixedFileInfo(filevers=($parts), prodvers=($parts), mask=0x3f,
                      flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
    kids=[
        StringFileInfo([StringTable('040904B0', [
            StringStruct('CompanyName', 'clxtch'),
            StringStruct('FileDescription', 'clxtch Optimizer'),
            StringStruct('FileVersion', '$Version'),
            StringStruct('LegalCopyright', 'Copyright (c) 2026 clxtch'),
            StringStruct('OriginalFilename', 'clxtch_Optimizer.exe'),
            StringStruct('ProductName', 'clxtch Optimizer'),
            StringStruct('ProductVersion', '$Version')
        ])]),
        VarFileInfo([VarStruct('Translation', [0x0409, 1200])])
    ]
)
"@
    [System.IO.File]::WriteAllText($Path, $resource)
}

$project = Split-Path -Parent $PSScriptRoot
$stage = $null
Push-Location -LiteralPath $project
try {
    $python = Join-Path $project 'venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        New-BuildEnvironment
    }
    if (-not (Test-BuildPython $python)) {
        throw 'The existing venv needs 64-bit Python 3.10 or newer with Tkinter.'
    }
    Invoke-Checked $python @('-m', 'pip', 'install', '--disable-pip-version-check', '-r', 'requirements.txt')
    $version = Invoke-Checked $python @('-c', 'from optimizer.core import VERSION; print(VERSION)')
    $tempRoot = [System.IO.Path]::GetTempPath()
    $stage = Join-Path $tempRoot ('clxtch-build-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    $versionFile = Join-Path $stage 'version.txt'
    Write-VersionResource $versionFile $version
    Invoke-Checked $python @(
        '-m', 'PyInstaller', '--noconfirm', '--onefile', '--windowed', '--uac-admin',
        '--name', 'clxtch_Optimizer', '--collect-data', 'customtkinter', '--version-file', $versionFile,
        '--specpath', $stage, '--workpath', (Join-Path $stage 'work'),
        '--distpath', (Join-Path $stage 'dist'), (Join-Path $project 'main.py')
    )
    $built = Join-Path $stage 'dist\clxtch_Optimizer.exe'
    $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($built)
    if ($info.ProductVersion -ne $version) {
        throw "The executable does not contain product version $version."
    }
    Copy-Item -LiteralPath $built -Destination (Join-Path $project 'clxtch_Optimizer.exe') -Force
    Write-Host "Built clxtch Optimizer $version in $project"
}
finally {
    Pop-Location
    if ($stage -and (Test-Path -LiteralPath $stage -PathType Container)) {
        $cleanup = @'
from pathlib import Path
import shutil
import sys

stage, root = map(Path, sys.argv[1:])
expected = root.resolve() / stage.name
if stage.name.startswith('clxtch-build-') and stage.resolve() == expected:
    shutil.rmtree(expected)
else:
    raise ValueError('Unexpected build directory: ' + str(stage))
'@
        & $python -c $cleanup $stage (Split-Path -Parent $stage)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Could not remove temporary build directory $stage."
        }
    }
}
