#include <Windows.h>
extern "C" __declspec(dllimport) int fixture_named();
extern "C" __declspec(dllimport) int fixture_ordinal();
extern "C" void* __imp_fixture_named;

extern "C" void fixture_entry() {
    MEMORY_BASIC_INFORMATION memory{};
    if (VirtualQuery(&__imp_fixture_named, &memory, sizeof(memory)) != sizeof(memory) ||
        (memory.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)))
        ExitProcess(75);
    ExitProcess(GetCurrentProcessId() ? fixture_named() + fixture_ordinal() : 74);
}
