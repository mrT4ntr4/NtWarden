#include "pch.h"
#include <future>
#include <mutex>
#include <iostream>
#include <stdexcept>
#include <atomic>
#include "LoggerView.h"
#define private public
#include "ProcessSecurityView.h"
#undef private
// Include this unit to exercise its actual internal parsing/scanner boundary.
// Only the process-open OS boundary is replaced: this fixture must never inspect
// a real process. All scheduling, future consumption and status handling is real.
static std::atomic<DWORD> lastOpenedPid{};
static HANDLE WINAPI FixtureOpenProcess(DWORD, BOOL, DWORD pid) {
    lastOpenedPid = pid; return nullptr;
}
#define OpenProcess FixtureOpenProcess
#include "../../NtWarden/UserHooksView.cpp"
#undef OpenProcess
void LoggerView::AddLog(int, const char*, ...) {}
static size_t checks{};
static void Check(bool value, const char* message) {
    ++checks;
    if (!value) throw std::runtime_error(message);
}
static std::vector<BYTE> Fixture(bool x64 = true) {
    std::vector<BYTE> bytes(0x2000);
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(bytes.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE; nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = x64 ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32);
    auto opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER32*>(&nt->OptionalHeader);
    opt->Magic = x64 ? IMAGE_NT_OPTIONAL_HDR64_MAGIC : IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    opt->SizeOfImage = 0x2000; opt->SizeOfHeaders = 0x200;
    if (x64) { nt->OptionalHeader.ImageBase = 0x180000000; nt->OptionalHeader.NumberOfRvaAndSizes = 16; }
    else { opt->ImageBase = 0x400000; opt->NumberOfRvaAndSizes = 16; }
    auto section = IMAGE_FIRST_SECTION(nt);
    memcpy(section->Name, ".text", 5); section->VirtualAddress = 0x1000;
    section->Misc.VirtualSize = 0x200; section->SizeOfRawData = 0x200; section->PointerToRawData = 0x200;
    section->Characteristics = IMAGE_SCN_MEM_EXECUTE;
    return bytes;
}
static void PeChecks() {
    for (bool x64 : { false, true }) {
        auto bytes = Fixture(x64);
        AnalysisPe::Image image;
        Check(AnalysisPe::Parse(bytes.data(), bytes.size(), image), "PE32 and PE32+ accepted");
        Check(image.Is64 == x64, "bitness comes from target PE magic");
        for (size_t size : { size_t(0), size_t(1), sizeof(IMAGE_DOS_HEADER) - 1, size_t(0x90), size_t(0x1a0) })
            Check(!AnalysisPe::Parse(bytes.data(), size, image), "truncated headers/table rejected");
        auto malformed = bytes;
        reinterpret_cast<IMAGE_DOS_HEADER*>(malformed.data())->e_lfanew = -1;
        Check(!AnalysisPe::Parse(malformed.data(), malformed.size(), image), "negative NT offset rejected");
        reinterpret_cast<IMAGE_DOS_HEADER*>(malformed.data())->e_lfanew = 0x7fffffff;
        Check(!AnalysisPe::Parse(malformed.data(), malformed.size(), image), "out-of-file NT offset rejected");
        malformed = bytes;
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(malformed.data() + 0x80);
        auto section = IMAGE_FIRST_SECTION(nt);
        section->PointerToRawData = 0xfffffff0; section->SizeOfRawData = 0x100;
        std::vector<BYTE> mapped;
        Check(!AnalysisPe::MapFile(malformed.data(), malformed.size(), mapped), "overflowing raw range rejected");
        malformed = bytes; nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(malformed.data() + 0x80);
        IMAGE_FIRST_SECTION(nt)->VirtualAddress = 0xfffffff0;
        Check(!AnalysisPe::MapFile(malformed.data(), malformed.size(), mapped), "overflowing virtual range rejected");
        Check(AnalysisPe::Parse(bytes.data(), bytes.size(), image), "valid headers restored");
        auto& reloc = x64 ? reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(bytes.data() + 0x98)->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]
                         : reinterpret_cast<IMAGE_OPTIONAL_HEADER32*>(bytes.data() + 0x98)->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        reloc.VirtualAddress = 0x1100; reloc.Size = 12;
        IMAGE_BASE_RELOCATION block{ 0x1000, 12 };
        memcpy(bytes.data() + 0x300, &block, sizeof(block));
        WORD fixups[] = { WORD(((x64 ? IMAGE_REL_BASED_DIR64 : IMAGE_REL_BASED_HIGHLOW) << 12) | 8), 0 };
        memcpy(bytes.data() + 0x308, fixups, sizeof(fixups));
        auto preferred = image.PreferredBase;
        ULONGLONG address = preferred + 0x1234;
        memcpy(bytes.data() + 0x208, &address, x64 ? 8 : 4);
        Check(AnalysisPe::MapFile(bytes.data(), bytes.size(), mapped), "disk mapping accepted");
        auto reference = mapped;
        Check(AnalysisPe::Relocate(reference, preferred + 0x10000), "documented relocations applied");
        ULONGLONG actual{}; memcpy(&actual, reference.data() + 0x1008, x64 ? 8 : 4);
        Check(actual == preferred + 0x11234, "ASLR reference address normalized");
        auto memory = reference;
        DWORD changes{};
        Check(AnalysisPe::Differences(reference.data(), reference.size(), 0x1000, memory.data() + 0x1000, 0x200, changes) && !changes, "relocated executable bytes match");
        memory[0x1040] ^= 0x80;
        Check(AnalysisPe::Differences(reference.data(), reference.size(), 0x1000, memory.data() + 0x1000, 0x200, changes) && changes == 1, "genuine code patch survives normalization");
        Check(!AnalysisPe::Differences(reference.data(), 0x1000, 0x1000, memory.data() + 0x1000, 16, changes), "incomplete comparison cannot yield clean");
        auto broken = mapped; reinterpret_cast<IMAGE_BASE_RELOCATION*>(broken.data() + 0x1100)->SizeOfBlock = 7;
        Check(!AnalysisPe::Relocate(broken, preferred + 0x10000), "malformed relocation rejected");
        broken = mapped; broken[0x1109] = 0xf0;
        Check(!AnalysisPe::Relocate(broken, preferred + 0x10000), "unsupported relocation unavailable");
        auto noRelocations = Fixture(x64);
        Check(!AnalysisPe::Relocate(noRelocations, preferred + 0x10000), "missing relocations cannot prove match");
    }
    auto bytes = Fixture(); AnalysisPe::Image image;
    auto opt = reinterpret_cast<IMAGE_OPTIONAL_HEADER64*>(bytes.data() + 0x98);
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = { 0x1000, 0x100 };
    auto exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(bytes.data() + 0x1000);
    exports->NumberOfFunctions = 0xffffffff; exports->AddressOfFunctions = 0x1100;
    AnalysisPe::Exports parsed;
    Check(AnalysisPe::Parse(bytes.data(), bytes.size(), image), "image valid before export validation");
    Check(!AnalysisPe::GetExports(bytes.data(), bytes.size(), image, parsed), "export array multiplication bounded");
    exports->NumberOfFunctions = 1;
    DWORD invalidFunction = 0xfffffff0; memcpy(bytes.data() + 0x1100, &invalidFunction, sizeof(invalidFunction));
    Check(!AnalysisPe::GetExports(bytes.data(), bytes.size(), image, parsed), "invalid exported function RVA makes evidence unavailable");
    UserHooksView::ScanResult result; result.complete = true;
    UserHooksView::SignatureCache cache;
    UserHooksView::ScanModuleInlineStatic(nullptr, nullptr, "fixture", bytes.data(), bytes.size(), result, cache);
    Check(!result.complete && result.hooks.empty(), "actual inline scanner rejects malformed exports before remote read");
    result.complete = true;
    UserHooksView::ScanModuleEATStatic(nullptr, nullptr, "fixture", bytes.data(), bytes.size(), result, cache);
    Check(!result.complete, "actual EAT scanner rejects malformed exports before remote read");
    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = { 0x1100, sizeof(IMAGE_IMPORT_DESCRIPTOR) };
    auto imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(bytes.data() + 0x1100);
    imports->Name = 0xffffffff; imports->FirstThunk = 0x1200;
    result.complete = true;
    UserHooksView::ScanModuleIATStatic(nullptr, nullptr, "fixture", bytes.data(), bytes.size(), result, cache);
    Check(!result.complete, "actual IAT scanner rejects invalid names before remote read");
}
static void DiskChecks() {
    wchar_t path[MAX_PATH]{};
    Check(GetModuleFileNameW(nullptr, path, MAX_PATH) != 0, "fixture output path available");
    auto separator = wcsrchr(path, L'\\'); Check(separator != nullptr, "fixture directory available");
    wcscpy_s(separator + 1, MAX_PATH - size_t(separator + 1 - path), L"reference-fixture.dll");
    auto raw = Fixture(); raw[0x240] = 0x90;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    Check(file != INVALID_HANDLE_VALUE, "fixture file created");
    DWORD written{};
    bool wrote = WriteFile(file, raw.data(), static_cast<DWORD>(raw.size()), &written, nullptr) && written == raw.size();
    CloseHandle(file); Check(wrote, "fixture file written");
    std::vector<BYTE> first, second;
    Check(AnalysisPe::LoadFile(path, first), "independent disk reference mapped");
    first[0x1040] = 0xcc;
    Check(AnalysisPe::LoadFile(path, second) && second[0x1040] == 0x90,
        "fresh disk reference cannot reuse modified first mapping");
    Check(DeleteFileW(path) != FALSE, "fixture file removed");
}
template<typename T> static std::future<T> Ready(T value) {
    std::promise<T> promise; promise.set_value(std::move(value)); return promise.get_future();
}
template<typename T> static std::future<T> Exceptional() {
    std::promise<T> promise; promise.set_exception(std::make_exception_ptr(std::runtime_error("fixture"))); return promise.get_future();
}
static void FutureChecks() {
    ProcessSecurityView security;
    security._unbackedFuture = Ready(std::vector<ProcessSecurityView::UnbackedMemEntry>(1)); security._unbackedScanning = true;
    security._hollowingFuture = Exceptional<ProcessSecurityView::HollowingResult>(); security._hollowingScanning = true;
    security._stompingFuture = Exceptional<std::vector<ProcessSecurityView::StompedSection>>(); security._stompingScanning = true;
    security._syscallFuture = Exceptional<std::vector<ProcessSecurityView::DirectSyscallEntry>>(); security._syscallScanning = true;
    security._stubFuture = Exceptional<std::vector<ProcessSecurityView::SyscallStubEntry>>(); security._stubScanning = true;
    security._tokenFuture = Exceptional<ProcessSecurityView::TokenInfo>(); security._tokenScanning = true;
    security._debugFuture = Exceptional<std::vector<ProcessSecurityView::DebugObjectEntry>>(); security._debugScanning = true;
    security._jobFuture = Exceptional<ProcessSecurityView::JobObjectInfo>(); security._jobScanning = true;
    security._cfgFuture = Exceptional<ProcessSecurityView::CfgInfo>(); security._cfgScanning = true;
    security._userHooksView._scanFuture = Exceptional<UserHooksView::ScanResult>(); security._userHooksView._scanning = true;
    security.PollAsyncResults();
    Check(!security.HasPendingAsync(), "all exceptional futures and hidden UserHooks drained");
    Check(security._unbackedMem.size() == 1, "ready successful future published");
    security.PollAsyncResults();
    UserHooksView hooks;
    UserHooksView::ScanResult old; old.complete = true; old.status = "old target";
    hooks._scanFuture = Ready(std::move(old)); hooks._scanning = true;
    hooks.SetTargetPid(42); hooks.PollAsyncResults();
    Check(!hooks.HasPendingAsync() && !hooks._scanned && !hooks._complete, "stale hook results discarded");
    security._unbackedFuture = Ready(std::vector<ProcessSecurityView::UnbackedMemEntry>(1)); security._unbackedScanning = true;
    security.SetTargetPid(42); security.PollAsyncResults();
    Check(security._unbackedMem.empty(), "stale process analysis discarded");
    std::promise<UserHooksView::ScanResult> pending;
    hooks._scanFuture = pending.get_future(); hooks._scanning = true; hooks._scanGeneration = hooks._generation;
    hooks.SetTargetPid(43); hooks.PollAsyncResults();
    Check(hooks.HasPendingAsync() && hooks._scanFuture.valid(), "pending future retained without blocking target switch");
    hooks.RefreshNow();
    Check(hooks._scanFuture.valid(), "refresh does not replace active task");
    pending.set_exception(std::make_exception_ptr(std::runtime_error("old fixture"))); hooks.PollAsyncResults();
    Check(hooks._scanFuture.valid() && hooks.HasPendingAsync(), "exception retirement launches queued refresh for newest target");
    hooks._scanFuture.wait(); hooks.PollAsyncResults();
    Check(lastOpenedPid == 43 && !hooks.HasPendingAsync() && !hooks._complete && hooks._scanStatus.find("Failed to open") != std::string::npos,
        "queued newest target completes with honest unavailable status");
    security._refreshRequested = true;
    security._userHooksView._refreshRequested = true;
    security.SetTargetPid(0);
    Check(!security._refreshRequested && !security._userHooksView._refreshRequested,
        "cleared analysis target cancels queued scans before hidden retirement");
    security.RefreshNow();
    Check(!security.HasPendingAsync() && !security._refreshRequested,
        "explicit refresh of cleared analysis target launches no work");
    hooks._refreshRequested = true;
    hooks.SetTargetPid(0);
    Check(!hooks._refreshRequested, "cleared hooks target cancels queued scans");
}
int main() {
    try {
        UserHooksView hooks;
        std::promise<UserHooksView::ScanResult> failed; failed.set_exception(std::make_exception_ptr(std::runtime_error("fixture")));
        hooks._scanFuture = failed.get_future(); hooks._scanning = true;
        hooks.PollAsyncResults();
        Check(!hooks.HasPendingAsync(), "exception future must clear pending");
        auto bytes = Fixture();
        Check(IsExecutableRva(bytes.data(), bytes.size(), 0x1000), "valid executable section");
        IMAGE_FIRST_SECTION(reinterpret_cast<IMAGE_NT_HEADERS64*>(bytes.data() + 0x80))->VirtualAddress = 0;
        Check(!IsExecutableRva(bytes.data(), 1, 0), "truncated DOS must be rejected before any PE reads");
        Check(!IsExecutableRva(bytes.data(), 0x90, 0x50), "truncated NT must be rejected");
        PeChecks();
        DiskChecks();
        FutureChecks();
        std::cout << "analysis fixtures PASS (" << checks << " checks)\n";
    } catch (const std::exception& e) { std::cerr << "FAIL: " << e.what() << '\n'; return 1; }
}


