# Script to extract unique gadgets, remove duplicates, and filter out those relying on module base addresses (adr/adrp or large hex immediates)
param (
    [string]$InputFile = "gadgets.txt",  # Default input
    [string]$OutputFile = "filtered_unique_gadgets.txt"  # Default output
)

# Read file, extract disassembly after ':', trim, filter non-reusable, sort, and unique
Get-Content $InputFile | 
    ForEach-Object { 
        if ($_ -match '^(0x[0-9a-f]+):\s*(.*)') { 
            $Matches[2].Trim()  # Extract and trim disassembly
        }
    } | 
    Where-Object { 
        $_ -notmatch '(?i)(adr\s|adrp\s)' -and  # Exclude PC-relative address loads (ASLR-sensitive)
        $_ -notmatch '#0x[0-9a-fA-F]{8,}'       # Exclude large hex immediates (8+ digits, likely module offsets)
    } | 
    Sort-Object | 
    Get-Unique > $OutputFile

Write-Host "Filtered unique gadgets saved to $OutputFile. Total: $((Get-Content $OutputFile | Measure-Object -Line).Lines)"