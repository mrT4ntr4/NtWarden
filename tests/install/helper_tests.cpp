static int failures = 0;
#define CHECK(c, label)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            printf("FAIL: %s\n", label);                                                                               \
            failures++;                                                                                                \
        }                                                                                                              \
        else                                                                                                           \
            printf("PASS: %s\n", label);                                                                               \
    } while (0)
void Write(const std::filesystem::path &p, const std::string &s)
{
    SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_NORMAL);
    std::ofstream(p, std::ios::binary) << s;
}
std::string Read(const std::filesystem::path &p)
{
    std::ifstream f(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), {}};
}
int main()
{
    wchar_t cwd[MAX_PATH];
    GetCurrentDirectoryW(MAX_PATH, cwd);
    sandbox = std::wstring(cwd) + L"\\tests\\install\\bin\\fixture";
    std::filesystem::create_directories(sandbox + L"\\destination\\Drivers");
    std::filesystem::create_directories(sandbox + L"\\source");
    auto dest = std::filesystem::path(sandbox + L"\\destination\\Drivers\\KWinSys.sys");
    auto src = std::filesystem::path(sandbox + L"\\source\\KWinSys.sys");
    std::filesystem::remove(src);
    Write(dest, "OLD DRIVER");
    CHECK(!DriverHelper::InstallDriver(true) && Read(dest) == "OLD DRIVER", "missing source preserves installed file");
    Write(src, "NEW DRIVER PAYLOAD");
    Write(dest, "OLD DRIVER");
    failRead = true;
    CHECK(!DriverHelper::InstallDriver(true) && Read(dest) == "OLD DRIVER",
          "source read failure preserves installed file");
    failRead = false;
    Write(dest, "OLD DRIVER");
    shortWrite = true;
    CHECK(!DriverHelper::InstallDriver(true) && Read(dest) == "OLD DRIVER", "short write preserves installed file");
    shortWrite = false;
    Write(dest, "OLD DRIVER");
    CHECK(DriverHelper::InstallDriver(true) && Read(dest) == "NEW DRIVER PAYLOAD",
          "complete staged copy replaces destination");
    Write(src, "");
    Write(dest, "OLD DRIVER");
    CHECK(!DriverHelper::InstallDriver(true) && Read(dest) == "OLD DRIVER", "empty source preserves destination");
    Write(src, "NEW DRIVER PAYLOAD");
    Write(dest, "OLD DRIVER");
    HANDLE held = CreateFileW(dest.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(!DriverHelper::InstallDriver(true) && Read(dest) == "OLD DRIVER",
          "failed replacement preserves locked destination");
    CloseHandle(held);
    size_t stagedFiles = 0;
    for (const auto &entry : std::filesystem::directory_iterator(dest.parent_path()))
        ++stagedFiles;
    CHECK(stagedFiles == 1, "staging files removed after failures");
    unsigned long count = 999, returned = 999;
    KERNEL_MODULE_ENTRY entry{};
    ioMode = 1;
    CHECK(!DriverHelper::CreateModuleSnapshot(count) && count == 0, "short snapshot response rejected");
    DriverHelper::ReleaseModuleSnapshot();
    ioMode = 2;
    CHECK(!DriverHelper::QueryModulePage(0, 1, &entry, returned) && returned == 0, "misaligned page response rejected");
    ioMode = 0;
    KERNEL_MODULE_ENTRY overflowEntries[130]{};
    CHECK(!DriverHelper::QueryModulePage(0, MAXDWORD, overflowEntries, returned) && returned == 0,
          "page byte-size overflow rejected");
#ifndef BASELINE
    std::promise<void> entered, release;
    ioctlEntered=&entered; ioctlGate=release.get_future().share();
    auto blocked=std::async(std::launch::async, [] { DriverHelper::GetSSDT(); });
    entered.get_future().wait();
    auto version=std::async(std::launch::async, [] { return DriverHelper::GetCurrentVersion(); });
    bool immediate=version.wait_for(std::chrono::milliseconds(200))==std::future_status::ready;
    release.set_value(); blocked.get(); version.get(); ioctlEntered=nullptr;
    CHECK(immediate,"immutable version getter never waits for blocked IOCTL");
    collectionMode=3;
    CHECK(DriverHelper::GetProcessObjects().empty(),"short process object payload is rejected");
    collectionMode=0;
    bool ok = false;
    for(int mode : {0,1,2,3,4,5}) {
        collectionMode=mode;
        auto table=DriverHelper::GetSSDT(&ok);
        CHECK(ok==(mode==0 || mode==2 || mode==5),"SSDT exact fixed output validation");
        auto objects=DriverHelper::GetProcessObjects(&ok);
        CHECK(ok==(mode==0 || mode==2) && objects.size()==(mode==0 ? 1u : 0u),"process producer success/failure/valid empty outcome");
#ifdef SERVER_HELPER
        std::vector<BYTE> cross; DWORD crossBytes=0;
        ok=DriverHelper::CrossCheckProcesses(cross,crossBytes);
#else
        auto cross=DriverHelper::CrossCheckProcesses(&ok);
#endif
        CHECK(ok==(mode==0 || mode==2),"cross-check producer success/failure/valid empty outcome");
    }
    DriverHelper::CloseDevice(); callbackOpenFail=true;
    DriverHelper::GetSSDT(&ok); CHECK(!ok,"SSDT device-open failure");
    DriverHelper::GetProcessObjects(&ok); CHECK(!ok,"process-object device-open failure");
#ifndef SERVER_HELPER
    DriverHelper::CrossCheckProcesses(&ok); CHECK(!ok,"cross-check device-open failure");
#endif
    callbackOpenFail=false; collectionMode=0;
    auto callbacks=DriverHelper::GetCallbackSnapshot(CALLBACK_QUERY{},&ok);
    CHECK(ok && callbacks.size()==1 && callbacks.front().addr==0x42,"owned local callback snapshot");
    for(int mode : {1,3,4}) {
        callbackIoMode=mode; ok=true; callbacks=DriverHelper::GetCallbackSnapshot(CALLBACK_QUERY{},&ok);
        CHECK(!ok && callbacks.empty(),"failed or malformed callback response is not successful empty");
    }
    callbackIoMode=2; callbacks=DriverHelper::GetCallbackSnapshot(CALLBACK_QUERY{},&ok);
    CHECK(ok && callbacks.empty(),"callback zero sentinel is successful empty");
    DriverHelper::CloseDevice(); callbackOpenFail=true;
    callbacks=DriverHelper::GetCallbackSnapshot(CALLBACK_QUERY{},&ok);
    CHECK(!ok && callbacks.empty(),"callback device-open failure is explicit");
    callbackOpenFail=false; callbackIoMode=0;
    ioMode = 0;
    auto all = DriverHelper::GetModuleSnapshot(&ok);
    CHECK(ok && all.size() == 130 && all.front().ImageBase == 0x1000 && all.back().ImageBase == 0x1081 &&
              activeSnapshots == 0,
          "complete multipage snapshot transaction");
    snapshotCount = 0;
    ok = false;
    all = DriverHelper::GetModuleSnapshot(&ok);
    CHECK(ok && all.empty() && activeSnapshots == 0, "empty snapshot succeeds");
    snapshotCount = 130;
    for (int mode = 1; mode <= 5; mode++)
    {
        ioMode = mode;
        ok = true;
        all = DriverHelper::GetModuleSnapshot(&ok);
        CHECK(!ok && all.empty() && activeSnapshots == 0,
              "failed transaction returns no partial snapshot and releases");
    }
    ioMode = 0;
    interleavings = 0;
    std::atomic<int> errors{0};
    auto work = [&] {
        for (int i = 0; i < 8; i++)
        {
            bool succeeded = false;
            auto values = DriverHelper::GetModuleSnapshot(&succeeded);
            if (!succeeded || values.size() != 130)
                errors++;
            DriverHelper::CloseDevice();
        }
    };
    std::thread first(work), second(work);
    first.join();
    second.join();
    CHECK(errors == 0 && interleavings == 0 && activeSnapshots == 0,
          "complete helper transactions serialize across threads and close");
#endif
    printf("%d failed checks\n", failures);
    return failures ? 1 : 0;
}
