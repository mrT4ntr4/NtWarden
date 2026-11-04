// Compile the production collectors with deterministic OS-boundary shims.
#include "pch.h"
#include "Processes.h"
#include <iostream>
#include <stdexcept>
#include <cmath>
#include <new>
#include <cstdlib>

static size_t allocationLimit = SIZE_MAX;
static size_t allocationMismatches;
struct alignas(std::max_align_t) AllocationHeader { bool array; };
static void* Allocate(size_t size, bool array) {
    if (size > allocationLimit) throw std::bad_alloc();
    if (auto p = static_cast<AllocationHeader*>(std::malloc(sizeof(AllocationHeader) + (size ? size : 1)))) {
        p->array = array;
        return p + 1;
    }
    throw std::bad_alloc();
}
static void Free(void* p, bool array) noexcept {
    if (!p) return;
    auto header = static_cast<AllocationHeader*>(p) - 1;
    if (header->array != array) ++allocationMismatches;
    std::free(header);
}
void* operator new(size_t size) { return Allocate(size, false); }
void* operator new[](size_t size) { return Allocate(size, true); }
void operator delete(void* p) noexcept { Free(p, false); }
void operator delete(void* p, size_t) noexcept { Free(p, false); }
void operator delete[](void* p) noexcept { Free(p, true); }
void operator delete[](void* p, size_t) noexcept { Free(p, true); }

static bool fullLayout;
static std::vector<MEMORY_BASIC_INFORMATION> regions;
static size_t regionIndex;
static size_t regionFailureIndex=SIZE_MAX,regionShortIndex=SIZE_MAX;
static bool regionExitQueryFails=false;
static DWORD regionError=ERROR_ACCESS_DENIED,regionExitCode=STILL_ACTIVE;
static std::vector<BYTE> snapshot;
static std::vector<NTSTATUS> statuses;
static size_t queryIndex;
static std::vector<ULONG> querySizes;
static ULONG requiredSize;
static LONGLONG clockTicks;
static void Check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }

static SIZE_T WINAPI FixtureVirtualQueryEx(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION info, SIZE_T) {
    if(regionIndex==regionFailureIndex) { SetLastError(regionError); return 0; }
    if (regionIndex == regions.size()) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    auto index=regionIndex; *info = regions[regionIndex++];
    return index==regionShortIndex ? sizeof(*info)-1 : sizeof(*info);
}
static BOOL WINAPI FixtureExitCode(HANDLE, LPDWORD code) { *code=regionExitCode; return !regionExitQueryFails; }
static BOOL WINAPI FixtureCloseHandle(HANDLE) { return TRUE; }
static BOOL WINAPI FixtureCounter(LARGE_INTEGER* ticks) { ticks->QuadPart = (clockTicks += 1000); return TRUE; }
static BOOL WINAPI FixtureFrequency(LARGE_INTEGER* ticks) { ticks->QuadPart = 1000; return TRUE; }
static DWORD WINAPI FixtureProcessorCount(WORD) { return 1; }
static NTSTATUS NTAPI FixtureQuery(SYSTEM_INFORMATION_CLASS kind, PVOID buffer, ULONG size, PULONG length) {
    Check(kind == (fullLayout ? SystemFullProcessInformation : SystemProcessInformation), "query information class");
    querySizes.push_back(size);
    *length = requiredSize;
    auto status = queryIndex < statuses.size() ? statuses[queryIndex++] : STATUS_SUCCESS;
    if (NT_SUCCESS(status)) {
        Check(size >= snapshot.size(), "fixture query buffer");
        memcpy(buffer, snapshot.data(), snapshot.size());
    }
    return status;
}

#define VirtualQueryEx FixtureVirtualQueryEx
#define GetExitCodeProcess FixtureExitCode
#define CloseHandle FixtureCloseHandle
#define QueryPerformanceCounter FixtureCounter
#define QueryPerformanceFrequency FixtureFrequency
#define GetActiveProcessorCount FixtureProcessorCount
#define NtQuerySystemInformation FixtureQuery
#ifdef COLLECTOR_BASELINE
#include "bin/baseline/ProcessVMTracker.cpp"
#include "bin/baseline/ProcessInfo.cpp"
#include "bin/baseline/ProcessManager.cpp"
#else
#include "../../WinSys/ProcessVMTracker.cpp"
#include "../../WinSys/ProcessInfo.cpp"
#include "../../WinSys/ProcessManager.cpp"
#endif
#undef CloseHandle

// Only the elevation decision is needed by ProcessManager; never open a host process.
struct WinSys::Process::Impl {};
WinSys::Process::Process(HANDLE, ProcessAccessMask) : _impl(std::make_unique<Impl>()) {}
WinSys::Process::~Process() = default;
std::unique_ptr<WinSys::Process> WinSys::Process::OpenById(uint32_t, ProcessAccessMask access) { return std::make_unique<Process>(nullptr, access); }
bool WinSys::Process::IsElevated() const { return fullLayout; }

// Allows the RED fixtures to compile before the new outcome accessor exists.
template<typename T> static auto Succeeded(const T& manager, int) -> decltype(manager.LastEnumerationSucceeded()) { return manager.LastEnumerationSucceeded(); }
template<typename T> static bool Succeeded(const T&, long) { return false; }

static MEMORY_BASIC_INFORMATION Region(size_t address, size_t size = 4096, DWORD type = MEM_PRIVATE) {
    MEMORY_BASIC_INFORMATION mi{};
    mi.BaseAddress = reinterpret_cast<void*>(address);
    mi.AllocationBase = mi.BaseAddress;
    mi.RegionSize = size;
    mi.State = MEM_COMMIT;
    mi.Protect = mi.AllocationProtect = PAGE_READWRITE;
    mi.Type = type;
    return mi;
}
static void Enumerate(WinSys::ProcessVMTracker& tracker, std::vector<MEMORY_BASIC_INFORMATION> next) {
    regions = std::move(next); regionIndex = 0; regionFailureIndex=regionShortIndex=SIZE_MAX; regionExitCode=STILL_ACTIVE; regionExitQueryFails=false; tracker.EnumRegions();
}
static void UnchangedRegions(size_t count) {
    WinSys::ProcessVMTracker tracker(reinterpret_cast<HANDLE>(1));
    std::vector<MEMORY_BASIC_INFORMATION> input;
    for (size_t i = 0; i < count; ++i) input.push_back(Region(i * 4096));
    Enumerate(tracker, input);
    // The correct collector uses well under 8 MiB per allocation even at 10,000 regions.
    // Bound a broken quadratic deletion vector before it can consume host memory.
    allocationLimit = 8 * 1024 * 1024;
    try { Enumerate(tracker, input); } catch (...) { allocationLimit = SIZE_MAX; throw; }
    allocationLimit = SIZE_MAX;
    Check(tracker.GetOldRegions().empty(), "unchanged regions have zero deletions");
    Check(tracker.GetNewRegions().empty(), "unchanged regions have zero additions");
    Check(tracker.GetRegions().size() == count, "region count");
}
static void RemoveReadd() {
    WinSys::ProcessVMTracker tracker(reinterpret_cast<HANDLE>(1));
    Enumerate(tracker, {Region(0), Region(4096)});
    Enumerate(tracker, {Region(0)});
    Check(tracker.GetOldRegions().size() == 1, "remove reports one deletion");
    Enumerate(tracker, {Region(0), Region(4096)});
    Check(tracker.GetNewRegions().size() == 1, "readd reports one addition");
    Check(tracker.GetOldRegions().empty(), "readd has no old deletion replay");
}
static void ChangedRegion(bool type) {
    WinSys::ProcessVMTracker tracker(reinterpret_cast<HANDLE>(1));
    Enumerate(tracker, {Region(0)});
    Enumerate(tracker, {Region(0, type ? 4096 : 8192, type ? MEM_MAPPED : MEM_PRIVATE)});
    Check(tracker.GetNewRegions().size() == 1 && tracker.GetOldRegions().size() == 1, "same address changed region replaces old identity");
}
static void EmptyRegions() {
    WinSys::ProcessVMTracker tracker(reinterpret_cast<HANDLE>(1));
    Enumerate(tracker, {Region(0)});
    Enumerate(tracker, {});
    Check(tracker.GetOldRegions().size() == 1, "empty snapshot removes final region");
    Enumerate(tracker, {Region(0)});
    Check(tracker.GetNewRegions().size() == 1 && tracker.GetOldRegions().empty(), "readd after empty snapshot");
    WinSys::ProcessVMTracker empty(reinterpret_cast<HANDLE>(1));
    Enumerate(empty, {}); Enumerate(empty, {Region(0)});
    Check(empty.GetNewRegions().size() == 1, "addition after initial empty snapshot");
}

static void RegionQueryOutcome() {
    WinSys::ProcessVMTracker tracker(reinterpret_cast<HANDLE>(1));
    Enumerate(tracker,{Region(0),Region(4096),Region(8192)});
    Enumerate(tracker,{Region(0),Region(4096)});
    Check(tracker.GetOldRegions().size()==1,"region fixture primes prior closure delta");
    auto prior=tracker.GetRegions(); Check(prior.size()==2,"region outcome fixture setup");
    regions={Region(0,8192)}; regionIndex=0; regionFailureIndex=1; regionError=ERROR_ACCESS_DENIED;
    tracker.EnumRegions();
    Check(tracker.GetRegions()==prior,"failed partial region walk preserves prior snapshot");
    Check(!Succeeded(tracker,0) && tracker.GetNewRegions().empty() && tracker.GetOldRegions().empty(),"failed region walk reports outcome and clears stale deltas");
    regionIndex=0; regionFailureIndex=0; regionError=ERROR_INVALID_HANDLE; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"initial region query failure preserves previous rows");
    regions={Region(0)}; regionIndex=0; regionFailureIndex=SIZE_MAX; regionExitCode=0; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"terminated process is not successful query end");
    Enumerate(tracker,{Region(0)});
    Check(Succeeded(tracker,0) && tracker.GetRegions().size()==1 && tracker.GetOldRegions().size()==1,"valid completion after failure publishes once");
    Enumerate(tracker,{});
    Check(Succeeded(tracker,0) && tracker.GetRegions().empty() && tracker.GetOldRegions().size()==1,"documented query-end empty completion succeeds");
    Enumerate(tracker,{}); Check(tracker.GetOldRegions().empty(),"empty completion does not replay closures");
    Enumerate(tracker,{Region(0)}); prior=tracker.GetRegions();
    regionExitQueryFails=true; regionIndex=0; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"unknown process liveness cannot complete a walk");
    regionExitQueryFails=false; regionShortIndex=0; regionIndex=0; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"short native region result cannot publish");
    regionShortIndex=SIZE_MAX;
    regions={Region(0,4096),Region(4096,SIZE_MAX)}; regionIndex=0; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"wrapping region cannot complete a walk");
    regions={Region(0,0)}; regionIndex=0; tracker.EnumRegions();
    Check(!Succeeded(tracker,0) && tracker.GetRegions()==prior,"zero-size region cannot complete a walk");
}

static void SetSnapshot(std::initializer_list<uint32_t> tids, LONGLONG cpuTime = 0, uint32_t processId = 42) {
    const auto stride = fullLayout ? sizeof(SYSTEM_EXTENDED_THREAD_INFORMATION) : sizeof(SYSTEM_THREAD_INFORMATION);
    const auto tail = FIELD_OFFSET(SYSTEM_PROCESS_INFORMATION, Threads) + tids.size() * stride;
    snapshot.assign(tail + sizeof(SYSTEM_PROCESS_INFORMATION_EXTENSION), 0);
    auto p = reinterpret_cast<SYSTEM_PROCESS_INFORMATION*>(snapshot.data());
    p->UniqueProcessId = ULongToHandle(processId); p->CreateTime.QuadPart = processId;
    p->NumberOfThreads = static_cast<ULONG>(tids.size()); p->KernelTime.QuadPart = cpuTime;
    p->WorkingSetPrivateSize.QuadPart = 123456;
    p->ImageName.Buffer = const_cast<PWSTR>(L"fixture.exe"); p->ImageName.Length = 22;
    size_t i = 0;
    for (auto tid : tids) {
        auto t = reinterpret_cast<SYSTEM_THREAD_INFORMATION*>(snapshot.data() + FIELD_OFFSET(SYSTEM_PROCESS_INFORMATION, Threads) + i++ * stride);
        t->ClientId.UniqueProcess = p->UniqueProcessId; t->ClientId.UniqueThread = ULongToHandle(tid);
        t->CreateTime.QuadPart = tid; t->KernelTime.QuadPart = cpuTime;
        t->ContextSwitches = tid + 10; t->StartAddress = reinterpret_cast<PVOID>(123);
        if (fullLayout) { auto ext = reinterpret_cast<SYSTEM_EXTENDED_THREAD_INFORMATION*>(t); ext->StackBase = reinterpret_cast<PVOID>(456); ext->TebBase = reinterpret_cast<PTEB>(789); }
    }
    statuses.clear(); queryIndex = 0; querySizes.clear(); requiredSize = static_cast<ULONG>(snapshot.size());
}
static void Initialization() {
    alignas(WinSys::ProcessInfo) unsigned char storage[sizeof(WinSys::ProcessInfo)];
    memset(storage, 0xcd, sizeof(storage));
    auto p = new (storage) WinSys::ProcessInfo;
    Check(p->BasePriority == 0 && p->Id == 0 && p->ParentId == 0 && p->HandleCount == 0 && p->ThreadCount == 0
        && p->PeakThreads == 0 && p->HardFaultCount == 0 && p->SessionId == 0 && p->VirtualSize == 0 && p->PeakVirtualSize == 0
        && p->CreateTime == 0 && p->UserTime == 0 && p->KernelTime == 0 && p->PageFaultCount == 0
        && p->PeakWorkingSetSize == 0 && p->WorkingSetSize == 0 && p->PeakPagedPoolUsage == 0 && p->PagedPoolUsage == 0
        && p->PeakNonPagedPoolUsage == 0 && p->NonPagedPoolUsage == 0 && p->PagefileUsage == 0 && p->PeakPagefileUsage == 0
        && p->PrivatePageCount == 0 && p->ReadOperationCount == 0 && p->WriteOperationCount == 0 && p->OtherOperationCount == 0
        && p->ReadTransferCount == 0 && p->WriteTransferCount == 0 && p->OtherTransferCount == 0 && p->CycleTime == 0
        && p->WorkingSetPrivateSize == 0 && p->CPU == 0 && p->JobObjectId == 0 && p->Key.Created == 0 && p->Key.Id == 0,
        "process scalar initialization");
    for (auto b : p->UserSid) Check(b == 0, "SID bytes initialization");
    p->~ProcessInfo();
}
static void Threads() {
    WinSys::ProcessManager manager;
    SetSnapshot({101, 102}); manager.EnumProcessesAndThreads(0, 64, 64);
    auto p = manager.GetProcessById(42);
    Check(p && p->GetThreads().size() == 2, "initial thread count");
    Check(manager.GetThreadInfo(1)->Id == 102, "second thread uses correct layout stride");
    Check(manager.GetThreadInfo(0)->ContextSwitches == 111, "thread context switches populated");
    Check(manager.GetThreadInfo(0)->StackBase == (fullLayout ? reinterpret_cast<void*>(456) : nullptr), "stack data only from extended layout");
    Check(p->WorkingSetPrivateSize == 123456, "private working set populated");
    Check(Succeeded(manager, 0), "successful enumeration outcome");
    SetSnapshot({102, 103}); manager.EnumProcessesAndThreads(0, 64, 64);
    Check(manager.GetProcessById(42) == p && p->GetThreads().size() == 2, "reused process rebuilds thread list");
    Check(p->GetThreads()[0]->Id == 102 && p->GetThreads()[1]->Id == 103, "process threads match current snapshot");
    Check(manager.GetTerminatedThreads().size() == 1 && manager.GetNewThreads().size() == 1, "thread deltas");
    SetSnapshot({}); manager.EnumProcessesAndThreads();
    Check(p->GetThreads().empty() && manager.GetThreadCount() == 0, "zero threads clears reused process");
}
static void QueryFailureAndTiming() {
    clockTicks = 0;
    WinSys::ProcessManager manager;
    SetSnapshot({101}); manager.EnumProcessesAndThreads();
    auto p = manager.GetProcessById(42); auto t = manager.GetThreadInfo(0);
    SetSnapshot({102}, 10000000, 43); manager.EnumProcessesAndThreads();
    p = manager.GetProcessById(43); t = manager.GetThreadInfo(0);
    statuses = { STATUS_ACCESS_DENIED }; queryIndex = 0;
    Check(manager.EnumProcessesAndThreads() == 1 && manager.GetProcessById(43) == p, "failed query preserves process maps and count");
    Check(manager.GetThreadInfo(0) == t && p->GetThreads().size() == 1, "failed query preserves thread snapshot");
    Check(manager.GetNewProcesses().empty() && manager.GetTerminatedProcesses().empty() && manager.GetNewThreads().empty() && manager.GetTerminatedThreads().empty(), "failed query clears all deltas");
    Check(!Succeeded(manager, 0), "failed query outcome");
    SetSnapshot({102}, 20000000, 43); manager.EnumProcessesAndThreads();
    Check(std::abs(p->CPU - 50.0f) < 0.01f && std::abs(t->CPU - 50.0f) < 0.01f, "failure preserves previous successful timing");
    statuses = { STATUS_ACCESS_DENIED }; queryIndex = 0;
    manager.EnumProcesses();
    Check(!Succeeded(manager, 0) && manager.GetProcessById(43) == p, "process-only failure preserves state");
}
static void Retry(bool suppliedLength) {
    WinSys::ProcessManager manager; SetSnapshot({101});
    requiredSize = suppliedLength ? 6 * 1024 * 1024 : 0;
    statuses = {STATUS_INFO_LENGTH_MISMATCH, STATUS_BUFFER_TOO_SMALL, STATUS_SUCCESS};
    Check(manager.EnumProcessesAndThreads() == 1 && Succeeded(manager, 0), "native query retries succeed");
    Check(querySizes.size() == 3 && querySizes[1] > querySizes[0] && querySizes[2] > querySizes[1], "retry buffers grow");
}
static void BoundedRetry(bool oversized) {
    WinSys::ProcessManager manager; SetSnapshot({101}); manager.EnumProcessesAndThreads();
    auto p = manager.GetProcessById(42);
    statuses.assign(100, STATUS_INFO_LENGTH_MISMATCH); queryIndex = 0; querySizes.clear(); requiredSize = oversized ? ULONG_MAX : 0;
    manager.EnumProcessesAndThreads();
    Check(querySizes.size() <= 4 && !Succeeded(manager, 0), "retry bounded by attempts and buffer cap");
    Check(manager.GetProcessById(42) == p && manager.GetNewProcesses().empty(), "exhausted retry preserves snapshot without replay");
}
static void SidCopy() {
    WinSys::ProcessManager manager; SetSnapshot({101});
    if (fullLayout) {
        const auto offset = FIELD_OFFSET(SYSTEM_PROCESS_INFORMATION, Threads) + sizeof(SYSTEM_EXTENDED_THREAD_INFORMATION);
        snapshot.resize(snapshot.size() + SECURITY_MAX_SID_SIZE, 0);
        auto ext = reinterpret_cast<SYSTEM_PROCESS_INFORMATION_EXTENSION*>(snapshot.data() + offset);
        ext->UserSidOffset = sizeof(*ext);
        SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
        auto sid = reinterpret_cast<SID*>(reinterpret_cast<BYTE*>(ext) + ext->UserSidOffset);
        Check(InitializeSid(sid, &authority, 1) != FALSE, "fixture SID initialization");
        *GetSidSubAuthority(sid, 0) = SECURITY_LOCAL_SYSTEM_RID;
    }
    manager.EnumProcesses(); auto p = manager.GetProcessById(42);
    if (fullLayout) {
        Check(IsValidSid(p->UserSid) && *GetSidSubAuthority(p->UserSid, 0) == SECURITY_LOCAL_SYSTEM_RID, "extension-relative SID copy");
        for (size_t i = GetLengthSid(p->UserSid); i < sizeof(p->UserSid); ++i) Check(p->UserSid[i] == 0, "SID padding stays initialized");
    } else for (auto b : p->UserSid) Check(b == 0, "standard query leaves SID absent");
}
static void ExtraStorage() {
    auto before = allocationMismatches;
    {
        WinSys::ProcessManager manager; SetSnapshot({101}); manager.EnumProcessesAndThreads(0, 64, 64);
        auto p = manager.GetProcessById(42); auto t = manager.GetThreadInfo(0);
        auto processTail = reinterpret_cast<BYTE*>(p.get()) + sizeof(*p);
        auto threadTail = reinterpret_cast<BYTE*>(t.get()) + sizeof(*t);
        memset(processTail, 0x5a, 64); memset(threadTail, 0xa5, 64);
        SetSnapshot({101}); manager.EnumProcessesAndThreads(0, 64, 64);
        for (size_t i = 0; i < 64; ++i) Check(processTail[i] == 0x5a && threadTail[i] == 0xa5, "extra storage survives reuse");
    }
    Check(allocationMismatches == before, "placement objects use matching allocation/deallocation");
}
int main(int argc, char** argv) {
    fullLayout = argc > 1 && std::string(argv[1]) == "extended";
    int failed = 0;
    auto run = [&](const char* name, auto test) { try { test(); std::cout << "PASS " << name << '\n'; } catch (const std::exception& e) { ++failed; std::cout << "FAIL " << name << ": " << e.what() << '\n'; } };
    run("unchanged", [] { UnchangedRegions(3); }); run("remove/readd", RemoveReadd);
    run("changed size", [] { ChangedRegion(false); }); run("changed type", [] { ChangedRegion(true); });
    run("10000 unchanged", [] { UnchangedRegions(10000); }); run("empty region transitions", EmptyRegions); run("initialized metrics", Initialization);
    run("thread snapshots", Threads); run("query failure and timing", QueryFailureAndTiming);
    run("retry with length", [] { Retry(true); }); run("retry without length", [] { Retry(false); });
    run("bounded retries", [] { BoundedRetry(false); }); run("oversized query", [] { BoundedRetry(true); });
    run("SID copy", SidCopy); run("extra storage ownership", ExtraStorage); run("region query outcome", RegionQueryOutcome);
    std::cout << (fullLayout ? "extended" : "standard") << ": " << (16 - failed) << "/16 passed\n";
    return failed ? 1 : 0;
}
