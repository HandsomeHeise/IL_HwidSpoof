// language: C++17, target: Windows 11 x86, MSVC
// *x86 inline hook. Strategy:*
//   1. If target[0..1] == 8B FF (MOV EDI,EDI hotpatch marker) and bytes[-5..-1] are NOPs or INT3,
//      write E9 rel32 to detour at target-5 and EB F9 (jmp short -5) at target. Trampoline = target+2.
//   2. Else fall back to steal: measure >=5 bytes with a tiny LDE covering the handful of
//      prologue opcodes we actually see (push/mov/sub/lea/jmp/ret/xor/test/cmp/stdcall-ish).
//   3. Save stolen bytes + append jmp back; trampoline = allocated RWX stub.
#include "inline_hook.h"
#include <unordered_map>
#include <cstdint>
#include <cstring>

namespace {

struct hook_rec {
    uint8_t  original[16];
    size_t   patched_len;   // bytes modified at target
    uint8_t* patched_at;    // address where patch starts (target or target-5)
    uint8_t* trampoline;    // page we allocated (nullptr for hotpatch style)
};

std::unordered_map<void*, hook_rec> g_hooks;

bool write_ro(void* addr, const void* data, size_t len) {
    DWORD old;
    if (!VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, &old)) return false;
    memcpy(addr, data, len);
    DWORD tmp;
    VirtualProtect(addr, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), addr, len);
    return true;
}

// Tiny x86 length decoder — covers common prologue opcodes. Returns instruction size or 0.
int ilen(const uint8_t* p) {
    uint8_t op = p[0];
    // 1-byte opcodes, no operand
    if (op == 0x90 || op == 0xC3 || op == 0xCC || op == 0xF8 || op == 0xF9 || op == 0xFC || op == 0xFD) return 1;
    // push reg / pop reg (50-5F)
    if ((op & 0xF0) == 0x50) return 1;
    // inc/dec reg (40-4F)
    if ((op & 0xF0) == 0x40) return 1;
    // XCHG eax, reg (91-97)
    if (op >= 0x91 && op <= 0x97) return 1;
    // RET imm16
    if (op == 0xC2) return 3;
    // push imm8
    if (op == 0x6A) return 2;
    // push imm32
    if (op == 0x68) return 5;
    // mov r32, imm32 (B8-BF)
    if ((op & 0xF8) == 0xB8) return 5;
    // JMP rel32 / CALL rel32
    if (op == 0xE9 || op == 0xE8) return 5;
    // JMP rel8 / Jcc rel8
    if (op == 0xEB) return 2;
    if (op >= 0x70 && op <= 0x7F) return 2;
    // MOV EDI,EDI (8B FF) hotpatch marker
    if (op == 0x8B && p[1] == 0xFF) return 2;
    // SUB/ADD/CMP/XOR r32, imm8 : 83 /r ib  (ModRM mod != 11 adds disp, but for esp/ebp forms common in prologue: 83 EC ib)
    if (op == 0x83) {
        uint8_t mrm = p[1];
        uint8_t mod = mrm >> 6;
        if (mod == 0b11) return 3;
        if (mod == 0b01) return 4; // + disp8
        if (mod == 0b10) return 7; // + disp32
        if (mod == 0b00) {
            uint8_t rm = mrm & 7;
            if (rm == 4) return 4; // SIB no disp
            if (rm == 5) return 7; // disp32 direct
            return 3;
        }
    }
    // MOV r/m32, r32 : 89 /r — mod=11 (reg-reg) = 2 bytes
    if (op == 0x89 || op == 0x8B) {
        uint8_t mrm = p[1];
        uint8_t mod = mrm >> 6;
        uint8_t rm  = mrm & 7;
        if (mod == 0b11) return 2;
        if (mod == 0b01) return (rm == 4) ? 4 : 3;
        if (mod == 0b10) return (rm == 4) ? 7 : 6;
        if (mod == 0b00) {
            if (rm == 4) return 3;
            if (rm == 5) return 6;
            return 2;
        }
    }
    // LEA r32, m : 8D /r — same ModR/M as above
    if (op == 0x8D) {
        uint8_t mrm = p[1];
        uint8_t mod = mrm >> 6;
        uint8_t rm  = mrm & 7;
        if (mod == 0b01) return (rm == 4) ? 4 : 3;
        if (mod == 0b10) return (rm == 4) ? 7 : 6;
        if (mod == 0b00) {
            if (rm == 4) return 3;
            if (rm == 5) return 6;
            return 2;
        }
    }
    return 0; // unknown — bail
}

} // anon

namespace ih {

bool install(void* target, void* detour, void** orig) {
    if (!target || !detour) return false;
    if (g_hooks.count(target)) return false;

    uint8_t* t = (uint8_t*)target;

    // Try hotpatch path.
    if (t[0] == 0x8B && t[1] == 0xFF) {
        // Check 5 bytes of pad before target.
        uint8_t* pad = t - 5;
        bool ok = true;
        for (int i = 0; i < 5; ++i) {
            uint8_t b = pad[i];
            if (!(b == 0x90 || b == 0xCC || b == 0x00)) { ok = false; break; }
        }
        if (ok) {
            hook_rec r{};
            memcpy(r.original, pad, 7);   // 5 pad + 2 (mov edi,edi)
            r.patched_len = 7;
            r.patched_at  = pad;
            r.trampoline  = nullptr;

            uint8_t patch[7];
            patch[0] = 0xE9; // jmp rel32
            int32_t rel = (int32_t)((uint8_t*)detour - (pad + 5));
            memcpy(patch + 1, &rel, 4);
            patch[5] = 0xEB; // jmp short
            patch[6] = 0xF9; // -7+2 = -5 relative to next instr
            if (!write_ro(pad, patch, 7)) return false;

            *orig = (void*)(t + 2); // skip mov edi,edi, run original body
            g_hooks[target] = r;
            return true;
        }
    }

    // Fallback: steal >=5 bytes.
    size_t stolen = 0;
    while (stolen < 5) {
        int n = ilen(t + stolen);
        if (n == 0) return false;
        stolen += n;
    }
    if (stolen > 16) return false;

    // Allocate trampoline: stolen bytes + 5-byte jmp back.
    uint8_t* tramp = (uint8_t*)VirtualAlloc(nullptr, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) return false;
    memcpy(tramp, t, stolen);
    tramp[stolen] = 0xE9;
    int32_t rel_back = (int32_t)((t + stolen) - (tramp + stolen + 5));
    memcpy(tramp + stolen + 1, &rel_back, 4);

    hook_rec r{};
    memcpy(r.original, t, stolen);
    r.patched_len = stolen;
    r.patched_at  = t;
    r.trampoline  = tramp;

    uint8_t patch[16];
    memset(patch, 0x90, sizeof(patch));
    patch[0] = 0xE9;
    int32_t rel = (int32_t)((uint8_t*)detour - (t + 5));
    memcpy(patch + 1, &rel, 4);
    if (!write_ro(t, patch, stolen)) { VirtualFree(tramp, 0, MEM_RELEASE); return false; }

    *orig = tramp;
    g_hooks[target] = r;
    return true;
}

bool remove(void* target) {
    auto it = g_hooks.find(target);
    if (it == g_hooks.end()) return false;
    write_ro(it->second.patched_at, it->second.original, it->second.patched_len);
    if (it->second.trampoline) VirtualFree(it->second.trampoline, 0, MEM_RELEASE);
    g_hooks.erase(it);
    return true;
}

} // namespace ih
