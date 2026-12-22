// language: C++17, target: Windows 11 x86, MSVC — produces IL_HwidSpoof.dll
// *DllMain does the bare minimum: spawn one worker thread that runs the real init.
//  All work is wrapped in __try/__except. Every meaningful step is logged to
//  C:\ProgramData\IL_HwidSpoof.log so silent failures become visible.*
#define WIN32_LEAN_AND_MEAN
#define _WINSOCKAPI_
#include <winsock2.h>
#include <windows.h>
#include <winternl.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <string>
#include <cstdio>
#include <cstring>
#include "hwid_derive.h"
#include "inline_hook.h"

#pragma comment(lib, "iphlpapi.lib")

static hwid_profile g_prof{};
static HMODULE      g_self = nullptr;
static volatile LONG g_init_done = 0;

// ---------- logging (no CRT-heavy I/O, no DLL loads) ----------
static CRITICAL_SECTION g_logcs;
static bool             g_log_ready = false;

static void log_init() {
    InitializeCriticalSection(&g_logcs);
    g_log_ready = true;
}

static void logf(const char* fmt, ...) {
    if (!g_log_ready) return;
    EnterCriticalSection(&g_logcs);
    HANDLE h = CreateFileA("C:\\ProgramData\\IL_HwidSpoof.log",
        FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st; GetLocalTime(&st);
        char hdr[64];
        int hn = sprintf_s(hdr, "[%02d:%02d:%02d.%03d pid=%lu] ",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, GetCurrentProcessId());
        char body[1024];
        va_list ap; va_start(ap, fmt);
        int bn = vsnprintf(body, sizeof(body) - 2, fmt, ap);
        va_end(ap);
        if (bn < 0) bn = 0;
        body[bn++] = '\n'; body[bn] = 0;
        DWORD w;
        SetFilePointer(h, 0, nullptr, FILE_END);
        WriteFile(h, hdr, hn, &w, nullptr);
        WriteFile(h, body, bn, &w, nullptr);
        CloseHandle(h);
    }
    LeaveCriticalSection(&g_logcs);
}

// ---------- originals ----------
typedef BOOL (WINAPI *pGetVolumeInformationW)(LPCWSTR,LPWSTR,DWORD,LPDWORD,LPDWORD,LPDWORD,LPWSTR,DWORD);
typedef BOOL (WINAPI *pGetVolumeInformationA)(LPCSTR, LPSTR, DWORD,LPDWORD,LPDWORD,LPDWORD,LPSTR, DWORD);
typedef UINT (WINAPI *pGetSystemFirmwareTable)(DWORD,DWORD,PVOID,DWORD);
typedef BOOL (WINAPI *pGetComputerNameExW)(COMPUTER_NAME_FORMAT,LPWSTR,LPDWORD);
typedef BOOL (WINAPI *pGetComputerNameExA)(COMPUTER_NAME_FORMAT,LPSTR, LPDWORD);
typedef LONG (APIENTRY *pRegQueryValueExW)(HKEY,LPCWSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef LONG (APIENTRY *pRegQueryValueExA)(HKEY,LPCSTR, LPDWORD,LPDWORD,LPBYTE,LPDWORD);
typedef DWORD (WINAPI *pGetAdaptersInfo)(PIP_ADAPTER_INFO,PULONG);
typedef ULONG (WINAPI *pGetAdaptersAddresses)(ULONG,ULONG,PVOID,PIP_ADAPTER_ADDRESSES,PULONG);
typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG*, PUNICODE_STRING, PVOID*);

static pGetVolumeInformationW  o_GetVolumeInformationW  = nullptr;
static pGetVolumeInformationA  o_GetVolumeInformationA  = nullptr;
static pGetSystemFirmwareTable o_GetSystemFirmwareTable = nullptr;
static pGetComputerNameExW     o_GetComputerNameExW     = nullptr;
static pGetComputerNameExA     o_GetComputerNameExA     = nullptr;
static pRegQueryValueExW       o_RegQueryValueExW       = nullptr;
static pRegQueryValueExA       o_RegQueryValueExA       = nullptr;
static pGetAdaptersInfo        o_GetAdaptersInfo        = nullptr;
static pGetAdaptersAddresses   o_GetAdaptersAddresses   = nullptr;
static pLdrLoadDll             o_LdrLoadDll             = nullptr;

// ---------- helpers ----------
static bool is_root_c(LPCWSTR p){ return p && (p[0]==L'C'||p[0]==L'c') && p[1]==L':' && (p[2]==0 || (p[2]==L'\\' && p[3]==0)); }
static bool is_root_c(LPCSTR p){  return p && (p[0]=='C' ||p[0]=='c')  && p[1]==':'  && (p[2]==0 || (p[2]=='\\'  && p[3]==0)); }

static bool iendswith_w(LPCWSTR s, LPCWSTR suffix) {
    if (!s || !suffix) return false;
    size_t ls = wcslen(s), lx = wcslen(suffix);
    if (ls < lx) return false;
    return _wcsicmp(s + ls - lx, suffix) == 0;
}

// ---------- detours (all SEH-guarded to never crash the host) ----------
static BOOL WINAPI h_GetVolumeInformationW(LPCWSTR root, LPWSTR volName, DWORD volNameSize,
    LPDWORD serial, LPDWORD maxComp, LPDWORD flags, LPWSTR fsName, DWORD fsNameSize)
{
    BOOL r = o_GetVolumeInformationW(root, volName, volNameSize, serial, maxComp, flags, fsName, fsNameSize);
    __try { if (r && serial && (root == nullptr || is_root_c(root))) *serial = g_prof.volume_serial_c; }
    __except(EXCEPTION_EXECUTE_HANDLER) {}
    return r;
}
static BOOL WINAPI h_GetVolumeInformationA(LPCSTR root, LPSTR volName, DWORD volNameSize,
    LPDWORD serial, LPDWORD maxComp, LPDWORD flags, LPSTR fsName, DWORD fsNameSize)
{
    BOOL r = o_GetVolumeInformationA(root, volName, volNameSize, serial, maxComp, flags, fsName, fsNameSize);
    __try { if (r && serial && (root == nullptr || is_root_c(root))) *serial = g_prof.volume_serial_c; }
    __except(EXCEPTION_EXECUTE_HANDLER) {}
    return r;
}

#pragma pack(push,1)
struct RawSMBIOSData { BYTE used20; BYTE major; BYTE minor; BYTE dmiRev; DWORD length; BYTE data[1]; };
struct SMBIOSHeader  { BYTE type; BYTE length; WORD handle; };
#pragma pack(pop)

static void patch_smbios(BYTE* base, DWORD total) {
    __try {
        BYTE* end = base + total;
        BYTE* p = base;
        while (p + sizeof(SMBIOSHeader) <= end) {
            SMBIOSHeader* h = (SMBIOSHeader*)p;
            if (h->length < sizeof(SMBIOSHeader)) break;
            BYTE* strings = p + h->length;
            if (strings >= end) break;
            BYTE* s = strings;
            if (*s == 0) { s = (s + 2 <= end) ? s + 2 : end; }
            else {
                while (s + 1 < end && !(s[0] == 0 && s[1] == 0)) ++s;
                s = (s + 2 <= end) ? s + 2 : end;
            }

            auto patch_string = [&](BYTE idx, const char* spoof) {
                if (!idx) return;
                BYTE* ptr = strings;
                for (BYTE i = 1; i < idx && ptr < s; ++i) {
                    while (*ptr && ptr < s) ++ptr;
                    if (ptr < s) ++ptr;
                }
                if (ptr < s) {
                    size_t cap = 0;
                    BYTE* q = ptr;
                    while (q < s && *q) { ++cap; ++q; }
                    size_t need = strlen(spoof);
                    size_t len  = need > cap ? cap : need;
                    if (cap > 0) memset(ptr, 0, cap);
                    if (len > 0) memcpy(ptr, spoof, len);
                }
            };

            if (h->type == 1 && h->length >= 0x19) {
                memcpy(p + 0x08, g_prof.system_uuid, 16);
                patch_string(p[0x07], g_prof.bios_serial);
            }
            if (h->type == 2 && h->length >= 0x08) {
                patch_string(p[0x07], g_prof.baseboard_serial);
            }
            if (h->type == 127) break;
            p = s;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        logf("patch_smbios faulted");
    }
}

static UINT WINAPI h_GetSystemFirmwareTable(DWORD provider, DWORD id, PVOID buf, DWORD bufSize) {
    UINT r = o_GetSystemFirmwareTable(provider, id, buf, bufSize);
    __try {
        if (provider == 'RSMB' && buf && r >= sizeof(RawSMBIOSData)) {
            RawSMBIOSData* sm = (RawSMBIOSData*)buf;
            if (sm->length > 0 && sm->length <= r - 8) patch_smbios(sm->data, sm->length);
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return r;
}

static BOOL WINAPI h_GetComputerNameExW(COMPUTER_NAME_FORMAT, LPWSTR buf, LPDWORD size) {
    wchar_t wname[16]; MultiByteToWideChar(CP_ACP, 0, g_prof.computer_name, -1, wname, 16);
    DWORD need = (DWORD)wcslen(wname);
    if (!buf || !size || *size <= need) { if (size) *size = need + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
    wcscpy_s(buf, *size, wname);
    *size = need;
    return TRUE;
}
static BOOL WINAPI h_GetComputerNameExA(COMPUTER_NAME_FORMAT, LPSTR buf, LPDWORD size) {
    DWORD need = (DWORD)strlen(g_prof.computer_name);
    if (!buf || !size || *size <= need) { if (size) *size = need + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
    strcpy_s(buf, *size, g_prof.computer_name);
    *size = need;
    return TRUE;
}

static LONG APIENTRY h_RegQueryValueExW(HKEY key, LPCWSTR name, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD cb) {
    LONG r = o_RegQueryValueExW(key, name, reserved, type, data, cb);
    __try {
        if (r != ERROR_SUCCESS || !name) return r;
        const char* src = nullptr;
        if (_wcsicmp(name, L"MachineGuid") == 0)         src = g_prof.machine_guid;
        else if (_wcsicmp(name, L"HwProfileGuid") == 0)  src = g_prof.hwprofile_guid;
        else if (_wcsicmp(name, L"ProductId") == 0)      src = g_prof.product_id;
        if (!src) return r;
        wchar_t wbuf[64]; MultiByteToWideChar(CP_ACP, 0, src, -1, wbuf, 64);
        DWORD need = (DWORD)((wcslen(wbuf) + 1) * sizeof(wchar_t));
        if (data && cb && *cb >= need) { memcpy(data, wbuf, need); *cb = need; }
        if (type) *type = REG_SZ;
        return ERROR_SUCCESS;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return r; }
}
static LONG APIENTRY h_RegQueryValueExA(HKEY key, LPCSTR name, LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD cb) {
    LONG r = o_RegQueryValueExA(key, name, reserved, type, data, cb);
    __try {
        if (r != ERROR_SUCCESS || !name) return r;
        const char* src = nullptr;
        if (_stricmp(name, "MachineGuid") == 0)         src = g_prof.machine_guid;
        else if (_stricmp(name, "HwProfileGuid") == 0)  src = g_prof.hwprofile_guid;
        else if (_stricmp(name, "ProductId") == 0)      src = g_prof.product_id;
        if (!src) return r;
        DWORD need = (DWORD)(strlen(src) + 1);
        if (data && cb && *cb >= need) { memcpy(data, src, need); *cb = need; }
        if (type) *type = REG_SZ;
        return ERROR_SUCCESS;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return r; }
}

static DWORD WINAPI h_GetAdaptersInfo(PIP_ADAPTER_INFO info, PULONG size) {
    DWORD r = o_GetAdaptersInfo(info, size);
    __try {
        if (r == NO_ERROR && info) {
            bool first = true;
            for (auto* p = info; p; p = p->Next) {
                if (p->AddressLength == 6) {
                    if (first) { memcpy(p->Address, g_prof.mac_primary, 6); first = false; }
                    else {
                        for (int i = 0; i < 6; ++i) p->Address[i] = g_prof.mac_primary[i] ^ (uint8_t)i;
                        p->Address[0] = (p->Address[0] & 0xFC) | 0x02;
                    }
                }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return r;
}
static ULONG WINAPI h_GetAdaptersAddresses(ULONG fam, ULONG flags, PVOID reserved, PIP_ADAPTER_ADDRESSES info, PULONG size) {
    ULONG r = o_GetAdaptersAddresses(fam, flags, reserved, info, size);
    __try {
        if (r == NO_ERROR && info) {
            bool first = true;
            for (auto* p = info; p; p = p->Next) {
                if (p->PhysicalAddressLength == 6) {
                    if (first) { memcpy(p->PhysicalAddress, g_prof.mac_primary, 6); first = false; }
                    else {
                        for (int i = 0; i < 6; ++i) p->PhysicalAddress[i] = g_prof.mac_primary[i] ^ (uint8_t)i;
                        p->PhysicalAddress[0] = (p->PhysicalAddress[0] & 0xFC) | 0x02;
                    }
                }
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return r;
}

// ---------- hook installation ----------
static bool hook_in(HMODULE m, const char* name, void* detour, void** orig_slot) {
    if (!m || *orig_slot) return false;
    FARPROC f = GetProcAddress(m, name);
    if (!f) { logf("  miss %s (no export)", name); return false; }
    bool ok = ih::install((void*)f, detour, orig_slot);
    logf("  hook %-24s %s @%p -> %p   %s", name, ok ? "OK" : "FAIL", f, detour, ok ? "" : "(install failed)");
    return ok;
}

// Many kernel32 exports are forwarder thunks (FF 25 xx xx xx xx) to kernelbase.dll.
// Hook the real implementation in kernelbase so we catch every caller regardless of
// which DLL they went through.
static bool hook_prefer_kbase(const char* name, void* detour, void** orig_slot) {
    HMODULE kb  = GetModuleHandleW(L"kernelbase.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (hook_in(kb,  name, detour, orig_slot)) return true;
    if (hook_in(k32, name, detour, orig_slot)) return true;
    return false;
}

static void install_k32_hooks() {
    HMODULE kb  = GetModuleHandleW(L"kernelbase.dll");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32 && !kb) { logf("install_k32: neither kernel32 nor kernelbase loaded"); return; }
    hook_prefer_kbase("GetVolumeInformationW",  h_GetVolumeInformationW,  (void**)&o_GetVolumeInformationW);
    hook_prefer_kbase("GetVolumeInformationA",  h_GetVolumeInformationA,  (void**)&o_GetVolumeInformationA);
    hook_prefer_kbase("GetSystemFirmwareTable", h_GetSystemFirmwareTable, (void**)&o_GetSystemFirmwareTable);
    hook_prefer_kbase("GetComputerNameExW",     h_GetComputerNameExW,     (void**)&o_GetComputerNameExW);
    hook_prefer_kbase("GetComputerNameExA",     h_GetComputerNameExA,     (void**)&o_GetComputerNameExA);
}

static void install_adv_hooks() {
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    if (!adv) { logf("install_adv: advapi32 not loaded yet"); return; }
    hook_in(adv, "RegQueryValueExW", h_RegQueryValueExW, (void**)&o_RegQueryValueExW);
    hook_in(adv, "RegQueryValueExA", h_RegQueryValueExA, (void**)&o_RegQueryValueExA);
}

static void install_iph_hooks() {
    HMODULE iph = GetModuleHandleW(L"iphlpapi.dll");
    if (!iph) { logf("install_iph: iphlpapi not loaded yet"); return; }
    hook_in(iph, "GetAdaptersInfo",      h_GetAdaptersInfo,      (void**)&o_GetAdaptersInfo);
    hook_in(iph, "GetAdaptersAddresses", h_GetAdaptersAddresses, (void**)&o_GetAdaptersAddresses);
}

static NTSTATUS NTAPI h_LdrLoadDll(PWSTR searchPath, ULONG* flags, PUNICODE_STRING name, PVOID* base) {
    NTSTATUS st = o_LdrLoadDll(searchPath, flags, name, base);
    __try {
        if (NT_SUCCESS(st) && name && name->Buffer) {
            if (iendswith_w(name->Buffer, L"iphlpapi.dll")) install_iph_hooks();
            if (iendswith_w(name->Buffer, L"advapi32.dll")) install_adv_hooks();
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return st;
}

// ---------- seed load ----------
static std::string read_seed() {
    wchar_t path[MAX_PATH]; path[0] = 0;
    GetModuleFileNameW(g_self, path, MAX_PATH);
    size_t n = wcslen(path);
    while (n && path[n-1] != L'\\') --n;
    path[n] = 0;
    wcscat_s(path, MAX_PATH, L"profile.txt");
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) { logf("read_seed: no profile.txt; using default-seed"); return "default-seed"; }
    char buf[512] = {};
    DWORD got = 0;
    ReadFile(f, buf, sizeof(buf)-1, &got, nullptr);
    CloseHandle(f);
    std::string s(buf, got);
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    if (s.empty()) s = "default-seed";
    logf("read_seed: '%s'", s.c_str());
    return s;
}

// ---------- worker thread (all heavy work happens OUTSIDE loader lock) ----------
static void init_worker_cpp() {
    logf("worker begin");
    std::string seed = read_seed();
    derive_hwid_profile(seed, g_prof);
    logf("hwid derived: volC=%08X comp=%s mguid=%s", g_prof.volume_serial_c, g_prof.computer_name, g_prof.machine_guid);

    install_k32_hooks();
    install_adv_hooks();
    install_iph_hooks();

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt) hook_in(nt, "LdrLoadDll", h_LdrLoadDll, (void**)&o_LdrLoadDll);

    InterlockedExchange(&g_init_done, 1);
    logf("worker done");
}

static DWORD WINAPI init_worker(LPVOID) {
    __try {
        init_worker_cpp();
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        logf("worker FAULTED code=0x%08lX", GetExceptionCode());
    }
    return 0;
}

extern "C" __declspec(dllexport) BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = (HMODULE)h;
        DisableThreadLibraryCalls(h);
        log_init();
        logf("==== IL_HwidSpoof attached ====");
        // Kick a worker thread. CreateThread inside DllMain is safe (TEB fires AFTER DllMain returns).
        HANDLE t = CreateThread(nullptr, 0, init_worker, nullptr, 0, nullptr);
        if (t) {
            // Do NOT WaitForSingleObject here (that would deadlock on loader lock).
            CloseHandle(t);
        } else {
            logf("CreateThread failed err=%lu", GetLastError());
        }
    }
    return TRUE;
}
