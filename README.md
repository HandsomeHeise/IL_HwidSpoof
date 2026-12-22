# IL_HwidSpoof

HWID spoofer for `InfinityLoader.exe` (x86, Themida/WinLicense-protected).

Does **not** touch the Themida VM. Hooks the OS-level APIs Themida calls to
derive its HWID, before the stub's license check runs.

## Build

Requires Visual Studio with the "Desktop development with C++" workload (x86
toolchain). Run from a normal `cmd` or `pwsh`:

```
cd C:\Users\BBC\Desktop\InfinityLoader\IL_HwidSpoof
.\build.bat
```

Produces three files in `out\`:

- `IL_Launcher.exe` — spawns the loader, injects the spoof DLL before OEP.
- `IL_HwidSpoof.dll` — hook bundle, loaded into the Infinity Loader process.
- `profile.txt` — seed string; every unique seed yields a unique HWID.

## Use

1. Put `IL_Launcher.exe`, `IL_HwidSpoof.dll`, and `profile.txt` together in one
   folder (doesn't have to be the loader's install dir).
2. Edit `profile.txt` — one line, any string. SHA-256 of this string drives
   every spoofed value.
3. Delete `C:\Program Files (x86)\Infinity Loader\Meta\SessionState` once, to
   invalidate any cached token from the pre-spoof launch.
4. Run `IL_Launcher.exe`. It finds the loader at
   `C:\Program Files (x86)\Infinity Loader\InfinityLoader.exe` automatically,
   or pass a path:
   `IL_Launcher.exe "D:\path\to\InfinityLoader.exe"`

## What gets spoofed

| Surface                                | API hooked                              |
|----------------------------------------|-----------------------------------------|
| Volume serial, C:                      | `kernel32!GetVolumeInformationW/A`      |
| SMBIOS: System UUID + BIOS serial      | `kernel32!GetSystemFirmwareTable` RSMB  |
| SMBIOS: Baseboard serial               | ditto, post-return rewrite              |
| Computer name                          | `kernel32!GetComputerNameExW/A`         |
| `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | `advapi32!RegQueryValueExW/A` |
| `HwProfileGuid`, `ProductId`           | ditto, filtered by value name           |
| MAC addresses                          | `iphlpapi!GetAdaptersInfo` / `GetAdaptersAddresses` |
| iphlpapi loaded after us               | `ntdll!LdrLoadDll` hook re-installs     |

## How the injection works

- `CreateProcessW` with `CREATE_SUSPENDED` on `InfinityLoader.exe`.
- At this point: `ntdll.dll` and `kernel32.dll` are mapped; nothing else.
- `GetThreadContext` captures the suspended thread's `EIP` (points at the
  Themida entry stub).
- A tiny x86 shellcode is written into a fresh RWX page in the remote process:
  ```
  mov  eax, LoadLibraryA         ; same KnownDll base in child
  push remote_dll_path
  call eax
  push original_EIP
  ret
  ```
- `SetThreadContext` repoints EIP at the shellcode.
- `ResumeThread` — the shellcode runs, our DLL loads, `DllMain` installs the
  hooks, control returns to the original Themida EIP. Themida then does its
  normal unpack and license check, now reading spoofed values.

## Hook mechanics

`inline_hook.cpp` — x86 only. Two strategies, auto-selected:

1. **Hot-patch prologue** (preferred). Target APIs on Windows x86 start with
   `MOV EDI, EDI` (2 bytes) preceded by 5 bytes of padding (0x90 or 0xCC).
   We write `JMP rel32` into the pad and `JMP SHORT -5` over the MOV,
   7 bytes total, no instruction splitting. The trampoline is just
   `target + 2` (the real function body starts right after `MOV EDI, EDI`).

2. **5-byte steal fallback** with a tiny opcode length decoder covering
   common prologue encodings. Used if padding is missing.

## Known limits

- **WMI / COM path.** If the loader queries hardware via WMI (`Win32_Processor`,
  `Win32_BaseBoard`, `Win32_DiskDrive`, `Win32_NetworkAdapterConfiguration`)
  through `IWbemServices::ExecQuery`, those calls round-trip to `winmgmt.exe`
  over RPC. The service returns real hardware info. Themida/WinLicense's
  built-in HWID algorithm does **not** use WMI — it reads firmware/volume/MAC
  directly — so this is usually fine. If the loader has its own HWID on top of
  the Themida check that uses WMI, the next step is either hooking
  `rpcrt4!NdrClientCall2` or a WMI provider proxy DLL. Say the word.
- **CPUID instruction.** Not an API, can't be API-hooked. WinLicense uses
  CPUID for anti-VM/anti-debug, not for the license HWID string, so leaving
  it alone is correct. If a custom check on top reads `ProcessorId`, the
  loader-specific callsite needs a 1-byte patch (`CPUID` -> `JMP`); that's a
  per-build patch after a short RE pass on the unpacked image.
- **Kernel-level readers.** Not applicable here — this is a Themida user-mode
  check, no driver.
- **Disk serial via IOCTL.** `IOCTL_STORAGE_QUERY_PROPERTY` isn't hooked.
  Not part of WinLicense HWID. Add if observed.

## If the license check still fails after a spoof

Order of operations to debug:

1. Delete `Meta\SessionState` to force fresh HWID derivation.
2. Run the loader under API Monitor (x86) attached after injection to see
   exactly which APIs return which values on the license-fail path.
3. If the loader is reading WMI, add an `IWbemServices::ExecQuery` hook.
4. If the loader is reading `IOCTL_STORAGE_QUERY_PROPERTY` via
   `DeviceIoControl`, add a `kernel32!DeviceIoControl` hook with IOCTL
   filtering.

## Files

```
IL_HwidSpoof/
  src/
    launcher.cpp       - IL_Launcher.exe source
    spoof.cpp          - IL_HwidSpoof.dll source
    inline_hook.h/.cpp - x86 inline hotpatch/steal hooker
    hwid_derive.h/.cpp - SHA-256 → hwid_profile
  build.bat            - MSVC x86 driver
  profile.txt          - seed (created by build if missing)
  out/                 - build outputs
```
