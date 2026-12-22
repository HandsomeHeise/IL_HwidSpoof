// language: C++17, target: Windows 11 x86, MSVC
// *tiny x86 inline hook: hot-patch prologue preferred, 5-byte steal with mini length-disasm as fallback.*
#pragma once
#include <windows.h>

namespace ih {

// Install a detour on `target`. On success returns true and writes a pointer to
// the trampoline into `*orig` (call that to invoke the original).
bool install(void* target, void* detour, void** orig);

// Undo a hook installed on `target`.
bool remove(void* target);

} // namespace ih
