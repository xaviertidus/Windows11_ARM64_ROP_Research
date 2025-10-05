# ARM64 ROP Gadget Discovery Tools

## Overview

This repository contains tools developed for discovering and analyzing Return-Oriented Programming (ROP) gadgets in ARM64 Windows binaries, inspired by the Rope technique from the 2021 Black Hat USA paper "Rope: Bypassing Behavioral Detection of Malware with Distributed ROP-driven Execution" by Daniele Cono D'Elia and Lorenzo Invidia. The tools were created as part of a post-graduate academic research project to evaluate exploit mitigation controls like Arbitrary Code Guard (ACG) on ARM64 environments.

The project includes a C++ prototype for testing ROP chains and PowerShell scripts for scanning DLL architectures, filtering reusable gadgets, and searching for specific gadget patterns. These tools address challenges in ARM64 ROP exploitation, such as gadget scarcity due to fixed-length instructions and Pointer Authentication Codes (PAC), which reduce viable gadgets by ~70% compared to x86 architectures.

## Features

- **DLL Architecture Scanner**: Identifies ARM64-compatible DLLs in System32 for ROP analysis.
- **Reusable Gadget Filter**: Reduces raw gadget lists by removing duplicates and non-reusable (e.g., address-specific) entries.
- **Gadget Search Tool**: Finds addresses for specific gadget strings, with options for exact/partial matching and result limits.
- **C++ Prototype**: A benign test harness for ROP chain execution, adaptable for injection primitives.

## Installation

### Prerequisites

- Windows 11 ARM64 environment (e.g., virtual machine via UTM or Azure).
- rp++ tool (download from GitHub: https://github.com/0vercl0k/rp; place `rp-win.exe` in the repo root).
- PowerShell 7+ (built-in on Windows).
- Visual Studio 2022+ with ARM64 support for compiling Main.cpp (optional for prototype).

### Setup

1. Clone the repository:
   ```
   git clone <repo-url>
   cd <repo-name>
   ```

2. Download rp++ and place `rp-win.exe` in the root directory.

3. For C++ prototype: Open `program/Main.cpp` in Visual Studio, set platform to ARM64, and build.

## Usage

### Generating Gadgets

Generate gadgets from a DLL (e.g., ntdll.dll):
```
.\rp-win.exe --file C:\Windows\System32\ntdll.dll --rop=6 > gadgets.txt
```

### Scan DLL Arch Types (ScanDllArchTypes.ps1)

Scans System32 for DLL architectures to find ARM64 candidates:
```
.\Powershell\ScanDllArchTypes.ps1
```
Output: List of DLLs by arch type (e.g., ARM64, ARM64X).

### Filter Reusable Gadgets (FilterReusableGadgets.ps1)

Reduces raw gadgets to uniques, excluding module base references:
```
.\Powershell\FilterReusableGadgets.ps1 -InputFile gadgets.txt -OutputFile filtered_unique_gadgets.txt
```

### Find Gadgets by String (FindGadgetsByString.ps1)

Searches for specific gadgets:
```
.\Powershell\FindGadgetsByString.ps1 -GadgetString "add sp, sp, #0x10 ; ldp x29, x30, [sp], #0x10 ; hint #0x1f ; ret ;" -InputFile gadgets.txt -ExactOnly -MaxResults 10 -OutputFile matches.txt
```

### C++ Prototype (program/Main.cpp)

A test for ROP chains (e.g., thread hijack). Compile and run as admin:
- Prompt for PID (e.g., Notepad).
- Injects text "Hello from ROP!" via SendMessageW.

## Examples

1. Full Workflow:
   - Generate gadgets: `.\rp-win.exe --file C:\Windows\System32\ntdll.dll --rop=6 > gadgets.txt`
   - Filter: `.\Powershell\FilterReusableGadgets.ps1 -InputFile gadgets.txt`
   - Search pivot: `.\Powershell\FindGadgetsByString.ps1 -GadgetString "add sp, sp, #0x10 ; ldp x29, x30, [sp], #0x10 ; hint #0x1f ; ret ;" -InputFile gadgets.txt -ExactOnly`
   - Update program/Main.cpp with address, compile, run for test.

2. Arch Scan:
   - Run `.\Powershell\ScanDllArchTypes.ps1` to identify ARM64 DLLs for ROP.

## Challenges and Novelty

ARM64 ROP exploitation remains novel for non-sophisticated actors. Initial attempts with Ropper failed due to ARM64X bundling and parser issues, leading to a pivot to rp++. Custom scripting was necessary to filter and search, highlighting understudied aspects in ARM64 malware research.

## Contributing

Contributions welcome! Submit pull requests for improvements, e.g., more gadget patterns or ARM64-specific mitigations.

## License

MIT License. See LICENSE file for details.