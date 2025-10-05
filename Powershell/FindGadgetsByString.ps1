# Script to find gadgets matching a gadget string (partial or exact match, ignoring '(1 found)')
param (
    [Parameter(Mandatory=$true)]
    [string]$GadgetString,       # The gadget disassembly string to match
    [string]$InputFile = "gadgets.txt",  # Input rp++ file
    [string]$OutputFile = $null, # Optional output file
    [switch]$ExactOnly,          # If specified, require exact match (default: partial)
    [int]$MaxResults = [int]::MaxValue  # Optional max results to return (default: all)
)

# Read file, filter lines where disassembly after ':' matches the string (partial or exact)
$matches = Get-Content $InputFile | 
    Where-Object { 
        if ($_ -match '^(0x[0-9a-f]+):\s*(.*)') { 
            $disasm = $Matches[2].Trim() -replace '\s*\(\d+\sfound\)', ''  # Remove '(1 found)' suffix
            if ($ExactOnly) {
                $disasm -eq $GadgetString  # Exact match if -ExactOnly specified
            } else {
                $disasm -match [regex]::Escape($GadgetString)  # Partial match otherwise
            }
        }
    } | Select-Object -First $MaxResults  # Limit to MaxResults

# Output to file or console
if ($OutputFile) {
    $matches | Out-File $OutputFile -Encoding utf8
    Write-Host "Matches written to $OutputFile. Total matches: $($matches.Count)"
} else {
    $matches
    Write-Host "Total matches: $($matches.Count)"
}