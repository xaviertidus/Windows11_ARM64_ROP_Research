# Workflow script to automate ROP gadget discovery: generate, extract uniques, filter, search
param (
    [string]$DllPath = "C:\Windows\System32\ntdll.dll",  # Default DLL
    [string]$GadgetString = "add sp, sp, #0x10 ; ldp x29, x30, [sp], #0x10 ; hint #0x1f ; ret ;",  # Default search
    [switch]$ExactOnly,  # For search
    [int]$MaxResults = 10  # For search
)

# Step 1: Generate gadgets with rp-win.exe
.\rp-win.exe --file $DllPath --rop=6 > gadgets.txt
Write-Host "Gadgets generated from $DllPath."

# Step 2: Extract uniques
.\ExtractUniqueGadgets.ps1 -InputFile gadgets.txt -OutputFile unique_gadgets.txt

# Step 3: Filter reusables
.\FilterReusableGadgets.ps1 -InputFile gadgets.txt -OutputFile filtered_unique_gadgets.txt

# Step 4: Search for specific gadget
.\FindGadgetsByString.ps1 -GadgetString $GadgetString -InputFile gadgets.txt -OutputFile matches.txt -ExactOnly:$ExactOnly -MaxResults $MaxResults

Write-Host "Workflow complete. Check matches.txt for results."