<# 
.SYNOPSIS
  Scan .dll files and summarize PE architecture using dumpbin.
  - Outputs per-file results (optionally filtered with -DisplayNonDualArch).
  - Writes full CSV (if -Csv provided).
  - Prints summary: duration, processed count, dual-arch count, unknowns, and counts by Machine.

.EXAMPLES
  .\ScanDllArchTypes.ps1 -Path "C:\Windows\System32" -Recurse -Csv results.csv
  .\ScanDllArchTypes.ps1 -Path "C:\Windows\System32" -Recurse -Csv results.csv -DisplayNonDualArch
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string] $Path = ".",

    [switch] $Recurse,

    [string] $Csv,

    [switch] $DisplayNonDualArch
)

$startTime = Get-Date

# Ensure dumpbin is available (use a VS Developer Prompt or call vcvarsall.bat)
$dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if (-not $dumpbin) {
    Write-Warning "dumpbin.exe not found in PATH. Run from a 'Developer Command Prompt' or call the VS vcvarsall.bat first."
    Write-Warning "Example: & 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat' arm64"
    $dumpbinCmd = "dumpbin.exe"
} else {
    $dumpbinCmd = $dumpbin.Path
}

function Get-DumpbinOutput {
    param([Parameter(Mandatory=$true)][string]$File)
    try {
        & $dumpbinCmd /headers /nologo "$File" 2>&1
    } catch {
        "ERROR: $($_.Exception.Message)"
    }
}

function Parse-Machine {
    param([string[]]$DumpbinLines)

    $result = @{
        Code      = $null
        Machine   = $null
        ExtraTags = @()
        Raw       = $null
    }
    if (-not $DumpbinLines -or $DumpbinLines.Count -eq 0) { return $result }

    $result.Raw = ($DumpbinLines -join "`n")

    # Pattern A: "AA64 machine (ARM64) (ARM64X)" or "8664 machine (x64)"
    $patA = '^\s*([0-9A-Fa-f]+)\s+machine\s+$begin:math:text$([^)]+)$end:math:text$(?:\s*$begin:math:text$([^)]+)$end:math:text$)?'
    $mA = $DumpbinLines | Select-String -Pattern $patA -CaseSensitive:$false
    if ($mA) {
        $first = $mA[0]
        $result.Code    = $first.Matches[0].Groups[1].Value.Trim()
        $result.Machine = $first.Matches[0].Groups[2].Value.Trim()
        if ($first.Matches[0].Groups.Count -ge 4) {
            $tag = $first.Matches[0].Groups[3].Value
            if ($tag) { $result.ExtraTags += $tag.Trim() }
        }
        return $result
    }

    # Pattern B: "Machine: ARM64"
    $patB = '^\s*Machine\s*[:\-]\s*(.+)$'
    $mB = $DumpbinLines | Select-String -Pattern $patB -CaseSensitive:$false
    if ($mB) {
        $result.Machine = $mB[0].Matches[0].Groups[1].Value.Trim()
        return $result
    }

    # Pattern C (loose): any "machine (...)" anywhere
    $patC = 'machine\s*$begin:math:text$([^)]+)$end:math:text$'
    $mC = $DumpbinLines | Select-String -Pattern $patC -CaseSensitive:$false
    if ($mC) {
        $result.Machine = $mC[0].Matches[0].Groups[1].Value.Trim()
        return $result
    }

    # Pattern D (fallback): scan raw for familiar tokens
    $raw = $result.Raw
    if ($raw) {
        if ($raw -match '(?i)\bAA64\b') { $result.Code = 'AA64' }
        if ($raw -match '(?i)\b8664\b') { $result.Code = '8664' }

        if ($raw -match '(?i)\bARM64\b') { $result.Machine = 'ARM64' }
        elseif ($raw -match '(?i)\bx64\b') { $result.Machine = 'x64' }
        elseif ($raw -match '(?i)\bx86\b') { $result.Machine = 'x86' }

        if ($raw -match '(?i)\bARM64X\b') { $result.ExtraTags += 'ARM64X' }
        if ($raw -match '(?i)\bARM64EC\b') { $result.ExtraTags += 'ARM64EC' }
        if ($raw -match '(?i)\bA64E\b') { $result.ExtraTags += 'A64E' }
    }

    return $result
}

# Gather files
$gciParams = @{
    Path   = $Path
    Filter = '*.dll'
    File   = $true
}
if ($Recurse) { $gciParams['Recurse'] = $true }
$files = Get-ChildItem @gciParams | Sort-Object FullName

if (-not $files) {
    Write-Host ("No .dll files found under: {0}" -f (Resolve-Path $Path))
    return
}

$results = New-Object System.Collections.Generic.List[object]

foreach ($f in $files) {
    $out = Get-DumpbinOutput -File $f.FullName

    $errorText = $null
    $raw = $null
    $machine = $null
    $code = $null
    $extraTags = @()
    $hybridHint = $false

    if ($out -is [string] -and $out.StartsWith('ERROR:')) {
        $errorText = $out
    } else {
        if ($out -is [string]) { $out = $out -split "`r?`n" }
        $parsed    = Parse-Machine -DumpbinLines $out
        $machine   = $parsed.Machine
        $code      = $parsed.Code
        $extraTags = $parsed.ExtraTags
        $raw       = $parsed.Raw

        # Hybrid hints from tags or raw text
        $tagsJoined = ($extraTags -join ' ')
        if ($tagsJoined -match '(?i)arm64x|arm64ec|a64e') {
            $hybridHint = $true
        } elseif ($raw -and ($raw -match '(?i)\barm64x\b' -or $raw -match '(?i)\barm64ec\b' -or $raw -match '(?i)\ba64e\b')) {
            $hybridHint = $true
        }
    }

    if (-not $machine -or $machine.Trim() -eq '') { $machine = '<unknown>' }

    $results.Add([PSCustomObject]@{
        File        = $f.FullName
        Code        = $code
        Machine     = $machine
        Tags        = ($extraTags -join '; ')
        HybridHint  = $hybridHint
        Error       = $errorText
    }) | Out-Null
}

# ----- Summary first -----
$endTime   = Get-Date
$duration  = New-TimeSpan -Start $startTime -End $endTime
$total     = $results.Count
$dualArch  = ($results | Where-Object { $_.HybridHint }).Count
$unknowns  = ($results | Where-Object { ($_.Machine -eq '<unknown>') -or ($_.Error -and $_.Error -ne '') }).Count

Write-Host ""
Write-Host "---- Scan Summary ----"
Write-Host ("Path:          {0}" -f (Resolve-Path $Path))
Write-Host ("Processed:     {0} .dll files" -f $total)
Write-Host ("Dual-arch:     {0}" -f $dualArch)
Write-Host ("Unknown/Error: {0}" -f $unknowns)
Write-Host ("Duration:      {0}d {1}h {2}m {3}s" -f $duration.Days, $duration.Hours, $duration.Minutes, $duration.Seconds)

# Counts by Machine
Write-Host ""
Write-Host "Counts by 'Machine' type:"
$archGroups = $results | Group-Object -Property Machine | Sort-Object Name
$archGroups | ForEach-Object {
    Write-Host ("  {0,-12} {1,6}" -f $_.Name, $_.Count)
}

# ----- Table output (respect -DisplayNonDualArch) -----
Write-Host ""
if ($DisplayNonDualArch) {
    Write-Host "---- Non Dual-Arch DLLs ----"
    $nonDual = $results | Where-Object { -not $_.HybridHint }
    if ($nonDual.Count -eq 0) {
        Write-Host "None found."
    } else {
        $nonDual | Select-Object File, Code, Machine, Tags | Format-Table -AutoSize
    }
} else {
    Write-Host "---- All DLLs ----"
    $results | Select-Object File, Code, Machine, Tags, HybridHint, Error | Format-Table -AutoSize
}

# ----- CSV export (always write ALL results if requested) -----
if ($Csv) {
    try {
        $results | Sort-Object File | Export-Csv -Path $Csv -NoTypeInformation -Encoding UTF8
        Write-Host ("CSV saved to: {0}" -f $Csv)
    } catch {
        Write-Warning ("Failed to write CSV '{0}': {1}" -f $Csv, $_.Exception.Message)
    }
}