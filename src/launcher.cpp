// language: C++17, target: Windows 11 x86, MSVC — produces IL_Launcher.exe
// *Correct early-injection:
//    1. CreateProcess SUSPENDED (thread parked at ntdll!LdrInitializeThunk).
//    2. Read remote PEB -> ImageBase -> PE headers -> AddressOfEntryPoint.
//    3. Patch the first 5 bytes at EntryPoint with JMP rel32 -> our shellcode.
//    4. Shellcode (in remote RWX page):
//         pushad / pushfd
//         LoadLibraryA(dll_path)                   ; process is initialized now
//         VirtualProtect(Entry, 5, RWX, &old)
//         memcpy(Entry, saved_5_bytes, 5)          ; unpatch so Themida runs cleanly
//         popfd / popad
//         jmp Entry                                 ; original Themida stub starts
//    5. ResumeThread. Loader initializes normally, calls EntryPoint, hits shellcode,
//       loads our DLL before any Themida HWID check, restores the entry, and
//       transfers control to the real Themida stub.*
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <string>
#include <cstdio>

typedef NTSTATUS (NTAPI *pNtQueryInformationProcess)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

static std::wstring self_dir() {
    wchar_t p[MAX_PATH];
    GetModuleFileNameW(nullptr, p, MAX_PATH);
    size_t n = wcslen(p);
    while (n && p[n-1] != L'\\') --n;
    return std::wstring(p, n);
}

static bool file_exists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static void die(const wchar_t* msg) {
    DWORD e = GetLastError();
    wchar_t buf[512];
    swprintf_s(buf, L"%s (err=%lu)", msg, e);
    MessageBoxW(nullptr, buf, L"IL_Launcher", MB_ICONERROR);
    ExitProcess(1);
}

static void info(const wchar_t* msg) {
    MessageBoxW(nullptr, msg, L"IL_Launcher", MB_ICONINFORMATION);
}

int wmain(int argc, wchar_t** argv) {
    std::wstring dir = self_dir();
    std::wstring loader    = dir + L"..\\InfinityLoader.exe";
    std::wstring loaderAlt = L"C:\\Program Files (x86)\\Infinity Loader\\InfinityLoader.exe";
    std::wstring dll = dir + L"IL_HwidSpoof.dll";

    if (argc >= 2 && argv[1] && argv[1][0]) {
        loader = argv[1];
    } else if (!file_exists(loader)) {
        loader = loaderAlt;
    }
    if (!file_exists(loader)) die(L"Cannot find InfinityLoader.exe (pass path as arg 1)");
    if (!file_exists(dll))    die(L"IL_HwidSpoof.dll must sit next to IL_Launcher.exe");

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + loader + L"\"";
    std::wstring wd  = loader.substr(0, loader.find_last_of(L"\\"));
    if (!CreateProcessW(loader.c_str(), cmd.data(), nullptr, nullptr, FALSE,
        CREATE_SUSPENDED, nullptr, wd.c_str(), &si, &pi))
        die(L"CreateProcess failed");

    // Convert DLL path to ANSI for LoadLibraryA.
    char dllA[MAX_PATH];
    int n = WideCharToMultiByte(CP_ACP, 0, dll.c_str(), -1, dllA, MAX_PATH, nullptr, nullptr);
    if (n <= 0) { TerminateProcess(pi.hProcess, 1); die(L"WC->MB conversion failed"); }

    // Resolve remote PEB -> ImageBase -> PE headers -> Entry.
    auto NtQIP = (pNtQueryInformationProcess)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
    if (!NtQIP) { TerminateProcess(pi.hProcess, 1); die(L"NtQueryInformationProcess missing"); }

    PROCESS_BASIC_INFORMATION pbi{};
    ULONG rlen = 0;
    if (NtQIP(pi.hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &rlen) != 0 || !pbi.PebBaseAddress) {
        TerminateProcess(pi.hProcess, 1); die(L"NtQIP(PBI) failed");
    }

    // PEB.ImageBaseAddress is at offset 0x08 on x86.
    LPVOID imageBase = nullptr;
    SIZE_T got = 0;
    if (!ReadProcessMemory(pi.hProcess, (BYTE*)pbi.PebBaseAddress + 8, &imageBase, sizeof(imageBase), &got) || got != sizeof(imageBase) || !imageBase) {
        TerminateProcess(pi.hProcess, 1); die(L"Read ImageBase failed");
    }

    IMAGE_DOS_HEADER dos{};
    if (!ReadProcessMemory(pi.hProcess, imageBase, &dos, sizeof(dos), &got) || got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        TerminateProcess(pi.hProcess, 1); die(L"Read DOS header failed");
    }
    IMAGE_NT_HEADERS32 nt{};
    if (!ReadProcessMemory(pi.hProcess, (BYTE*)imageBase + dos.e_lfanew, &nt, sizeof(nt), &got) || got != sizeof(nt) || nt.Signature != IMAGE_NT_SIGNATURE) {
        TerminateProcess(pi.hProcess, 1); die(L"Read NT headers failed");
    }

    BYTE* entry = (BYTE*)imageBase + nt.OptionalHeader.AddressOfEntryPoint;

    // Save original 5 bytes at Entry.
    BYTE saved5[5] = {};
    if (!ReadProcessMemory(pi.hProcess, entry, saved5, 5, &got) || got != 5) {
        TerminateProcess(pi.hProcess, 1); die(L"Read entry bytes failed");
    }

    // Allocate a remote RWX page: shellcode + dll_path string + saved5 + oldProt dword.
    SIZE_T pageSize = 0x1000;
    LPVOID remotePage = VirtualAllocEx(pi.hProcess, nullptr, pageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remotePage) { TerminateProcess(pi.hProcess, 1); die(L"VirtualAllocEx failed"); }

    // Layout inside the page:
    //   [0x000]  shellcode   (grows up)
    //   [0x400]  dll path    (ANSI, NUL terminated)
    //   [0x600]  saved5      (5 bytes)
    //   [0x700]  oldProt     (DWORD)
    BYTE pageBuf[0x1000] = {};
    const SIZE_T offPath   = 0x400;
    const SIZE_T offSaved  = 0x600;
    const SIZE_T offOldProt= 0x700;

    memcpy(pageBuf + offPath,  dllA, (size_t)n);
    memcpy(pageBuf + offSaved, saved5, 5);

    DWORD remotePathAddr = (DWORD)(uintptr_t)remotePage + (DWORD)offPath;
    DWORD remoteSavedAddr= (DWORD)(uintptr_t)remotePage + (DWORD)offSaved;
    DWORD remoteOldProtAddr = (DWORD)(uintptr_t)remotePage + (DWORD)offOldProt;
    DWORD entryAddr      = (DWORD)(uintptr_t)entry;

    // kernel32 is at the same base in the child (KnownDll), so parent-resolved addresses work.
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC pLoadLibraryA   = GetProcAddress(k32, "LoadLibraryA");
    FARPROC pVirtualProtect = GetProcAddress(k32, "VirtualProtect");
    if (!pLoadLibraryA || !pVirtualProtect) {
        TerminateProcess(pi.hProcess, 1); die(L"LoadLibraryA / VirtualProtect missing locally");
    }

    // Build x86 shellcode at pageBuf + 0:
    //   60                       pushad
    //   9C                       pushfd
    //   68 <remotePath>          push dll_path
    //   B8 <LoadLibraryA>        mov eax, LoadLibraryA
    //   FF D0                    call eax
    //   68 <&oldProt>            push &oldProt
    //   68 00000040              push PAGE_EXECUTE_READWRITE
    //   6A 05                    push 5
    //   68 <entry>               push Entry
    //   B8 <VirtualProtect>      mov eax, VirtualProtect
    //   FF D0                    call eax
    //   BE <savedBytes>          mov esi, &saved5
    //   BF <entry>               mov edi, Entry
    //   B9 05 00 00 00           mov ecx, 5
    //   F3 A4                    rep movsb
    //   9D                       popfd
    //   61                       popad
    //   B8 <entry>               mov eax, Entry
    //   FF E0                    jmp eax
    BYTE* sc = pageBuf;
    size_t o = 0;
    sc[o++] = 0x60;
    sc[o++] = 0x9C;
    sc[o++] = 0x68; *(DWORD*)(sc+o) = remotePathAddr; o += 4;
    sc[o++] = 0xB8; *(DWORD*)(sc+o) = (DWORD)(uintptr_t)pLoadLibraryA; o += 4;
    sc[o++] = 0xFF; sc[o++] = 0xD0;

    sc[o++] = 0x68; *(DWORD*)(sc+o) = remoteOldProtAddr; o += 4;
    sc[o++] = 0x68; *(DWORD*)(sc+o) = PAGE_EXECUTE_READWRITE; o += 4;
    sc[o++] = 0x6A; sc[o++] = 0x05;
    sc[o++] = 0x68; *(DWORD*)(sc+o) = entryAddr; o += 4;
    sc[o++] = 0xB8; *(DWORD*)(sc+o) = (DWORD)(uintptr_t)pVirtualProtect; o += 4;
    sc[o++] = 0xFF; sc[o++] = 0xD0;

    sc[o++] = 0xBE; *(DWORD*)(sc+o) = remoteSavedAddr; o += 4;
    sc[o++] = 0xBF; *(DWORD*)(sc+o) = entryAddr;       o += 4;
    sc[o++] = 0xB9; *(DWORD*)(sc+o) = 5;               o += 4;
    sc[o++] = 0xF3; sc[o++] = 0xA4;

    sc[o++] = 0x9D;
    sc[o++] = 0x61;
    sc[o++] = 0xB8; *(DWORD*)(sc+o) = entryAddr; o += 4;
    sc[o++] = 0xFF; sc[o++] = 0xE0;

    SIZE_T wrote = 0;
    if (!WriteProcessMemory(pi.hProcess, remotePage, pageBuf, pageSize, &wrote) || wrote != pageSize) {
        TerminateProcess(pi.hProcess, 1); die(L"WriteProcessMemory page failed");
    }

    // Patch Entry with JMP rel32 -> shellcode.
    BYTE patch[5];
    patch[0] = 0xE9;
    *(int32_t*)(patch + 1) = (int32_t)((DWORD)(uintptr_t)remotePage - (entryAddr + 5));

    DWORD oldProt = 0;
    if (!VirtualProtectEx(pi.hProcess, entry, 5, PAGE_EXECUTE_READWRITE, &oldProt)) {
        TerminateProcess(pi.hProcess, 1); die(L"VirtualProtectEx entry failed");
    }
    if (!WriteProcessMemory(pi.hProcess, entry, patch, 5, &wrote) || wrote != 5) {
        TerminateProcess(pi.hProcess, 1); die(L"Write entry patch failed");
    }
    DWORD tmp = 0;
    VirtualProtectEx(pi.hProcess, entry, 5, oldProt, &tmp);
    FlushInstructionCache(pi.hProcess, entry, 5);

    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateProcess(pi.hProcess, 1); die(L"ResumeThread failed");
    }

    // Quick liveness check — give it 2 seconds to pass OEP and DLL_PROCESS_ATTACH.
    DWORD wr = WaitForSingleObject(pi.hProcess, 2000);
    if (wr == WAIT_OBJECT_0) {
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        wchar_t buf[256];
        swprintf_s(buf, L"Loader exited immediately. ExitCode=0x%08lX\n"
                        L"(Themida likely detected injection or hooks faulted.)", code);
        MessageBoxW(nullptr, buf, L"IL_Launcher", MB_ICONWARNING);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
