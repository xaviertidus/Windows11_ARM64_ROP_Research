# Script to extract unique gadgets from rp++ output, ignoring addresses
param (
    [string]$InputFile = "gadgets.txt",  # Default input file
    [string]$OutputFile = "unique_gadgets.txt"  # Default output file
)

# Read the file, extract part after ':', trim, sort, and unique
Get-Content $InputFile | 
    ForEach-Object { 
        if ($_ -match '^(0x[0-9a-f]+):\s*(.*)') { 
            $Matches[2].Trim()  # Extract and trim the disassembly
        }
    } | 
    Sort-Object | 
    Get-Unique > $OutputFile

Write-Host "Unique gadgets extracted to $OutputFile. Total unique: $((Get-Content $OutputFile | Measure-Object -Line).Lines)"