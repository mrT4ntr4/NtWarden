static int failures = 0;
#define CHECK(condition, label)                                                                                        \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(condition))                                                                                              \
        {                                                                                                              \
            printf("FAIL: %s\n", label);                                                                               \
            failures++;                                                                                                \
        }                                                                                                              \
        else                                                                                                           \
            printf("PASS: %s\n", label);                                                                               \
    } while (0)
static unsigned char buffer[100000];
static FILE_OBJECT file = {};
static IO_STACK_LOCATION stack = {};
static IRP irp = {};
void Reset(ULONG in, ULONG out)
{
    memset(buffer, 0xA5, sizeof(buffer));
    stack = {};
    stack.FileObject = &file;
    stack.Parameters.DeviceIoControl.InputBufferLength = in;
    stack.Parameters.DeviceIoControl.OutputBufferLength = out;
    irp = {};
    irp.AssociatedIrp.SystemBuffer = buffer;
    irp.Stack = &stack;
}
void TestCallbacks()
{
    alignas(16) ULONG64 blocks[64][2] = {};
    ULONG64 slots[64] = {};
    struct Node
    {
        LIST_ENTRY links;
        char padding[24];
        ULONG64 callback;
    } nodes[9] = {};
    LIST_ENTRY head = {};
    for (int i = 0; i < 64; i++)
    {
        blocks[i][1] = 0x1234;
        slots[i] = (ULONG64)blocks[i];
    }
    for (int n = 7; n <= 9; n++)
    {
        head.Flink = &nodes[0].links;
        head.Blink = &nodes[n - 1].links;
        for (int i = 0; i < n; i++)
        {
            nodes[i].links.Flink = i + 1 < n ? &nodes[i + 1].links : &head;
            nodes[i].callback = 0x1234;
        }
        Reset(sizeof(CALLBACK_QUERY), 200 * sizeof(MODULE_INFO));
        CALLBACK_QUERY q = {(ULONG64)slots, (ULONG64)slots, (ULONG64)slots, (ULONG64)&head, 0};
        memcpy(buffer, &q, sizeof(q));
        moduleQueries = 0;
        WinSysHandleListCallbacks(&irp, &stack);
        ULONG count = (ULONG)(irp.IoStatus.Information / sizeof(MODULE_INFO));
        CHECK(count == (n == 7 ? 199 : 200), n == 7   ? "aggregate 199 and preserved query"
                                             : n == 8 ? "aggregate 200"
                                                      : "aggregate 201 capped at 200");
        CHECK(buffer[200 * sizeof(MODULE_INFO)] == 0xA5, "callback output guard");
        CHECK(moduleQueries <= 2, "one module enumeration per callback request");
    }
}
void TestLogs()
{
    WinSysInitializeKernelLog();
    WinSysTrace("first");
    WinSysTrace("second");
    Reset(sizeof(KERNEL_LOG_QUERY), sizeof(KERNEL_LOG_RESULT) + 2 * sizeof(KERNEL_LOG_ENTRY));
    ((KERNEL_LOG_QUERY *)buffer)->StartSequence = 2;
    WinSysHandleQueryKernelLogs(&irp, &stack);
    auto result = (KERNEL_LOG_RESULT *)buffer;
    auto e = (KERNEL_LOG_ENTRY *)(result + 1);
    CHECK(result->Count == 1 && result->NextSequence == 3 && e->Sequence == 2, "shared-buffer log cursor preserved");
    WinSysShutdownKernelLog();
}
void TestTimers()
{
    struct Timer
    {
        LIST_ENTRY list;
        PDEVICE_OBJECT device;
        PVOID routine;
    } timer = {};
    LIST_ENTRY head = {};
    head.Flink = &timer.list;
    timer.list.Flink = &head;
    timer.routine = (PVOID)0x12345678;
    Reset(sizeof(IO_TIMER_QUERY), sizeof(IO_TIMER_RESULT) + sizeof(IO_TIMER_ENTRY));
    IO_TIMER_QUERY q = {(ULONG64)&head, 0, offsetof(Timer, device), offsetof(Timer, routine), 1};
    memcpy(buffer, &q, sizeof(q));
    WinSysHandleEnumIoTimers(&irp, &stack);
    auto r = (IO_TIMER_RESULT *)buffer;
    auto e = (IO_TIMER_ENTRY *)(r + 1);
    CHECK(r->Count == 1 && e->TimerRoutine == 0x12345678, "shared-buffer timer query preserved");
    CHECK(e->DriverName[127] == 0, "timer optional output initialized");
}
void TestWfp()
{
    Reset(0, sizeof(WFP_FILTER_RESULT) + sizeof(WFP_FILTER_ENTRY));
    WinSysHandleEnumWfpFilters(&irp, &stack);
    auto f = (WFP_FILTER_ENTRY *)(buffer + sizeof(WFP_FILTER_RESULT));
    CHECK(f->DisplayName[0] == 0 && f->ProviderName[0] == 0 && f->ProviderName[63] == 0,
          "WFP absent filter fields initialized");
    Reset(0, sizeof(WFP_CALLOUT_RESULT) + sizeof(WFP_CALLOUT_ENTRY));
    WinSysHandleEnumWfpCallouts(&irp, &stack);
    auto c = (WFP_CALLOUT_ENTRY *)(buffer + sizeof(WFP_CALLOUT_RESULT));
    CHECK(c->DisplayName[0] == 0 && c->ProviderName[63] == 0, "WFP absent callout fields initialized");
}
void TestSsdt()
{
    auto nt = (PIMAGE_NT_HEADERS)kernelImage;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    auto s = IMAGE_FIRST_SECTION(nt);
    memcpy(s->Name, ".text", 5);
    s->VirtualAddress = 512;
    s->Misc.VirtualSize = 128;
    const UCHAR pattern[] = {0x8B, 0xF8, 0xC1, 0xEF, 0x07, 0x83, 0xE7, 0x20, 0x25, 0xFF, 0x0F, 0x00, 0x00};
    memcpy(kernelImage + 512, pattern, sizeof(pattern));
    auto instruction = kernelImage + 512 + sizeof(pattern);
    instruction[0] = 0x4c;
    instruction[1] = 0x8d;
    instruction[2] = 0x15;
    *(LONG *)(instruction + 3) = (LONG)((kernelImage + 1024) - (instruction + 7));
    auto table = (SSDTStruct *)(kernelImage + 1024);
    table->pServiceTable = (ULONG *)(kernelImage + 1200);
    table->NumberOfServices = 2;
    table->pServiceTable[0] = 0xFFFFFF00;
    table->pServiceTable[1] = 0x200;
    Reset(0, 500 * sizeof(ULONG_PTR));
    WinSysHandleListSsdt(&irp, &stack);
    auto out = (ULONG_PTR *)buffer;
    CHECK(out[0] == (ULONG_PTR)table->pServiceTable - 16 && out[1] == (ULONG_PTR)table->pServiceTable + 32,
          "signed SSDT offsets");
}
void TestModules()
{
    Reset(0, 0);
    WinSysHandleCreateModuleSnapshot(&irp, &stack);
    CHECK(irp.IoStatus.Status == STATUS_BUFFER_TOO_SMALL && irp.IoStatus.Information == 0,
          "snapshot checks output size before write");
    Reset(0, 200 * sizeof(MODULE_INFO));
    WinSysHandleListModules(&irp, &stack);
    auto e = (MODULE_INFO *)buffer;
    CHECK(e->addr == 0x1000 && !strcmp(e->name, "test.sys"), "legacy modules returns MODULE_INFO entries");
}
void FileOperation(FILE_OBJECT *f, UCHAR operation)
{
    Reset(0, 0);
    stack.FileObject = f;
    stack.MajorFunction = operation;
    WinSysModuleFileOperation(&irp, &stack);
}
NTSTATUS CreateSnapshot(FILE_OBJECT *f)
{
    Reset(0, sizeof(MODULE_SNAPSHOT_INFO));
    stack.FileObject = f;
    return WinSysHandleCreateModuleSnapshot(&irp, &stack);
}
NTSTATUS QueryPage(FILE_OBJECT *f, ULONG index, ULONG count, ULONG bytes = sizeof(KERNEL_MODULE_ENTRY) * 4)
{
    Reset(sizeof(MODULE_PAGE_REQUEST), bytes);
    stack.FileObject = f;
    MODULE_PAGE_REQUEST q = {index, count};
    memcpy(buffer, &q, sizeof(q));
    return WinSysHandleQueryModulePage(&irp, &stack);
}
void TestSnapshotLifetime()
{
    WinSysInitializeModuleSnapshots();
    FILE_OBJECT a = {}, b = {};
    FileOperation(&a, IRP_MJ_CREATE);
    FileOperation(&b, IRP_MJ_CREATE);
    fixtureModuleCount = 2;
    fixtureModuleBase = 0x1000;
    CHECK(NT_SUCCESS(CreateSnapshot(&a)), "snapshot A created");
    fixtureModuleBase = 0x9000;
    CHECK(NT_SUCCESS(CreateSnapshot(&b)), "snapshot B created");
    QueryPage(&a, 1, 1);
    CHECK(((KERNEL_MODULE_ENTRY *)buffer)->ImageBase == 0x2000 &&
              irp.IoStatus.Information == sizeof(KERNEL_MODULE_ENTRY),
          "per-open snapshot isolated and page input preserved");
    Reset(0, 0);
    stack.FileObject = &b;
    WinSysHandleReleaseModuleSnapshot(&irp, &stack);
    QueryPage(&a, 0, 1);
    CHECK(((KERNEL_MODULE_ENTRY *)buffer)->ImageBase == 0x1000, "other handle release cannot invalidate snapshot");
    failModuleQuery = true;
    CHECK(!NT_SUCCESS(CreateSnapshot(&a)), "failed rebuild reports failure");
    failModuleQuery = false;
    QueryPage(&a, 0, 1);
    CHECK(((KERNEL_MODULE_ENTRY *)buffer)->ImageBase == 0x1000, "failed build preserves previous publication");
    CHECK(QueryPage(&a, 0, 1, 0) == STATUS_BUFFER_TOO_SMALL && irp.IoStatus.Information == 0,
          "short page buffer rejected");
    CHECK(QueryPage(&a, 3, 1) == STATUS_INVALID_PARAMETER, "past-end page rejected");
    CHECK(NT_SUCCESS(QueryPage(&a, 0, MAXDWORD)) && irp.IoStatus.Information == 2 * sizeof(KERNEL_MODULE_ENTRY),
          "large requested count safely clipped");
    fixtureModuleCount = 0;
    CHECK(NT_SUCCESS(CreateSnapshot(&a)) && ((MODULE_SNAPSHOT_INFO *)buffer)->Count == 0,
          "valid empty snapshot published");
    CHECK(NT_SUCCESS(QueryPage(&a, 0, 1)) && irp.IoStatus.Information == 0, "valid empty snapshot page");
    FileOperation(&a, IRP_MJ_CLEANUP);
    CHECK(QueryPage(&a, 0, 1) == STATUS_INVALID_DEVICE_STATE, "cleanup releases snapshot");
    FileOperation(&a, IRP_MJ_CLOSE);
    FileOperation(&b, IRP_MJ_CLOSE);
    CHECK(!a.FsContext && !b.FsContext && allocations == 0, "close releases all per-open allocations");
    FILE_OBJECT c = {};
    FileOperation(&c, IRP_MJ_CREATE);
    fixtureModuleCount = 1;
    CreateSnapshot(&c);
    WinSysShutdownModuleSnapshots();
    CHECK(allocations == 0, "unload drains snapshot allocations");
}
#ifndef BASELINE
void TestSnapshotConcurrency()
{
    WinSysInitializeModuleSnapshots();
    FILE_OBJECT f = {};
    FileOperation(&f, IRP_MJ_CREATE);
    fixtureModuleCount = 1;
    fixtureModuleBase = 0x1000;
    std::atomic<int> errors{0};
    auto work = [&](bool replace) {
        for (int n = 0; n < 200; n++)
        {
            unsigned char data[sizeof(KERNEL_MODULE_ENTRY)] = {};
            IO_STACK_LOCATION st = {};
            st.FileObject = &f;
            st.Parameters.DeviceIoControl.InputBufferLength = sizeof(MODULE_PAGE_REQUEST);
            st.Parameters.DeviceIoControl.OutputBufferLength = sizeof(data);
            IRP request = {};
            request.AssociatedIrp.SystemBuffer = data;
            if (replace)
            {
                if (!NT_SUCCESS(WinSysHandleCreateModuleSnapshot(&request, &st)))
                    errors++;
            }
            else
            {
                MODULE_PAGE_REQUEST q = {0, 1};
                memcpy(data, &q, sizeof(q));
                auto status = WinSysHandleQueryModulePage(&request, &st);
                if (NT_SUCCESS(status) && ((KERNEL_MODULE_ENTRY *)data)->ImageBase != 0x1000)
                    errors++;
                else if (status != STATUS_SUCCESS && status != STATUS_INVALID_DEVICE_STATE)
                    errors++;
                if (n % 2)
                {
                    WinSysHandleReleaseModuleSnapshot(&request, &st);
                }
                else
                {
                    st.MajorFunction = IRP_MJ_CLEANUP;
                    WinSysModuleFileOperation(&request, &st);
                }
            }
        }
    };
    std::thread publisher(work, true), reader(work, false);
    publisher.join();
    reader.join();
    FileOperation(&f, IRP_MJ_CLOSE);
    WinSysShutdownModuleSnapshots();
    CHECK(errors == 0 && allocations == 0, "same-handle concurrent publish/page/release/cleanup remains valid");
}
#endif
int main()
{
    TestCallbacks();
    TestLogs();
    TestTimers();
    TestWfp();
    TestSsdt();
    TestModules();
    TestSnapshotLifetime();
#ifndef BASELINE
    TestSnapshotConcurrency();
#endif
    printf("%d failed checks\n", failures);
    return failures ? 1 : 0;
}
