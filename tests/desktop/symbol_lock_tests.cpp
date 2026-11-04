#include "pch.h"
#include <DbgHelp.h>
#include <winhttp.h>
#include <future>
#include <atomic>
#include <functional>
#include <filesystem>
#include <fstream>
#include <stdexcept>

// Compile the production helper with only OS/DbgHelp boundaries substituted.
// File preparation reads a valid generated PE in out/; WinHTTP never reaches the network.
static std::promise<void> downloadEntered, fallbackEntered, queryEntered;
static std::shared_future<void> releaseDownload, releaseFallback, releaseQuery;
static std::atomic<bool> firstDownload{true};
static std::atomic<unsigned> dbgCalls{};
static DWORD FixtureGetTempPathW(DWORD count, LPWSTR output) {
 auto path = std::filesystem::absolute("tests/desktop/out/").wstring() + L"\\";
 if (path.size() + 1 > count) return 0;
 wcscpy_s(output, count, path.c_str()); return static_cast<DWORD>(path.size());
}
static BOOL FixtureCrackUrl(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTS parts) { parts->nPort = 443; return TRUE; }
static HINTERNET FixtureHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) { return reinterpret_cast<HINTERNET>(1); }
static HINTERNET FixtureHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD) { return reinterpret_cast<HINTERNET>(2); }
static HINTERNET FixtureHttpRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD) { return reinterpret_cast<HINTERNET>(3); }
static BOOL FixtureHttpClose(HINTERNET) { return TRUE; }
static BOOL FixtureHttpSend(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR) {
 if (firstDownload.exchange(false)) downloadEntered.set_value();
 releaseDownload.wait(); return FALSE;
}
static DWORD FixtureSymGetOptions() { return 0; }
static DWORD FixtureSymSetOptions(DWORD options) { return options; }
static BOOL FixtureSymInitialize(HANDLE, PCWSTR, BOOL) { return TRUE; }
static BOOL FixtureSymCleanup(HANDLE) { return TRUE; }
static DWORD64 FixtureSymLoad(HANDLE, HANDLE, PCWSTR, PCWSTR, DWORD64 base, DWORD, PMODLOAD_DATA, DWORD) {
 fallbackEntered.set_value(); releaseFallback.wait(); return base;
}
static BOOL FixtureSymModuleInfo(HANDLE, DWORD64, PIMAGEHLP_MODULEW64) { return FALSE; }
static BOOL FixtureSymType(HANDLE, ULONG64, PCWSTR name, PSYMBOL_INFOW info) {
 ++dbgCalls;
 if (wcscmp(name, L"hold") == 0) { queryEntered.set_value(); releaseQuery.wait(); }
 info->Size = 64; return TRUE;
}

#define SymbolHelper LockFixtureSymbolHelper
#define GetTempPathW FixtureGetTempPathW
#define WinHttpCrackUrl FixtureCrackUrl
#define WinHttpOpen FixtureHttpOpen
#define WinHttpConnect FixtureHttpConnect
#define WinHttpOpenRequest FixtureHttpRequest
#define WinHttpSendRequest FixtureHttpSend
#define WinHttpCloseHandle FixtureHttpClose
#define SymGetOptions FixtureSymGetOptions
#define SymSetOptions FixtureSymSetOptions
#define SymInitializeW FixtureSymInitialize
#define SymCleanup FixtureSymCleanup
#define SymLoadModuleExW FixtureSymLoad
#define SymGetModuleInfoW64 FixtureSymModuleInfo
#define SymGetTypeFromNameW FixtureSymType
#include "../../NtWarden/SymbolHelper.cpp"
#undef SymbolHelper

extern ULONG (*symbolTypeQuery)(DWORD64,const wchar_t*);
void ProbeTypeSelectionAgainstDbgHelp(const std::function<void()>&);
static LockFixtureSymbolHelper* typeInspector;
void SymbolLockChecks() {
 std::vector<BYTE> pe(1024);
 auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.data()); dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
 auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.data() + 0x80);
 nt->Signature = IMAGE_NT_SIGNATURE; nt->FileHeader.NumberOfSections = 1;
 nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
 nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
 nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG] = {0x1000, sizeof(IMAGE_DEBUG_DIRECTORY)};
 auto section = IMAGE_FIRST_SECTION(nt);
 section->VirtualAddress = 0x1000; section->Misc.VirtualSize = 0x200; section->PointerToRawData = 0x200;
 auto debug = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(pe.data() + 0x200);
 debug->Type = IMAGE_DEBUG_TYPE_CODEVIEW; debug->PointerToRawData = 0x240; debug->SizeOfData = 64;
 auto cv = reinterpret_cast<CV_INFO_PDB70*>(pe.data() + 0x240);
 cv->CvSignature = 'SDSR'; cv->Age = 1;
 constexpr char pdbName[] = "task5-gated.pdb";
 static_assert(0x240 + sizeof(CV_INFO_PDB70) + sizeof(pdbName) < 1024);
 memcpy(cv->PdbFileName, pdbName, sizeof(pdbName));
 auto image = std::filesystem::absolute("tests/desktop/out/symbol-lock-fixture.img");
 { std::ofstream file(image, std::ios::binary | std::ios::trunc); file.write(reinterpret_cast<const char*>(pe.data()), pe.size());
   if (!file) throw std::runtime_error("symbol-lock fixture file setup failed"); }
 GUID guid{}; DWORD age{}; std::string parsedName;
 if (!GetPdbInfoFromPE(image.wstring(), guid, age, parsedName) || parsedName != pdbName || age != 1)
  throw std::runtime_error("symbol-lock fixture requires valid bounded PE debug data");

 std::promise<void> release; releaseDownload = release.get_future().share();
 std::promise<void> unlockFallback; releaseFallback = unlockFallback.get_future().share();
 auto fallbackStarted = fallbackEntered.get_future();
 auto entered = downloadEntered.get_future();
 LockFixtureSymbolHelper loader(reinterpret_cast<HANDLE>(1)), inspector(reinterpret_cast<HANDLE>(2));
 if (!loader.IsInitialized() || !inspector.IsInitialized()) throw std::runtime_error("symbol boundary initialization failed");
 LoadedModuleInfo module; module.Name = L"fixture"; module.FullPath = image.wstring(); module.BaseAddress = 0x100000;
 auto loading = std::async(std::launch::async, [&] { return loader.LoadSymbolsForModule(module); });
 if (entered.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
  release.set_value(); unlockFallback.set_value(); loading.get(); throw std::runtime_error("symbol fixture never reached gated download boundary");
 }
 auto inspection = std::async(std::launch::async, [&] { return inspector.GetStructSize(0x200000, L"ready"); });
 bool responsive = inspection.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
 release.set_value();
 if (fallbackStarted.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
  unlockFallback.set_value(); loading.get(); inspection.get(); throw std::runtime_error("symbol fixture never reached fallback DbgHelp boundary");
 }
 auto fallbackCalls = dbgCalls.load();
 auto duringFallback = std::async(std::launch::async, [&] { return inspector.GetStructSize(0x200000, L"during fallback"); });
 bool fallbackSerialized = duringFallback.wait_for(std::chrono::milliseconds(200)) != std::future_status::ready && dbgCalls.load() == fallbackCalls;
 typeInspector=&inspector;
 symbolTypeQuery=+[](DWORD64 base,const wchar_t* name) { return typeInspector->GetStructSize(base,name); };
 ProbeTypeSelectionAgainstDbgHelp([&] { unlockFallback.set_value(); });
 symbolTypeQuery=nullptr; typeInspector=nullptr;
 bool loaded = loading.get(); auto size = inspection.get(); auto fallbackSize = duringFallback.get();
 if (!responsive || size != 64) throw std::runtime_error("gated PDB download must not block another helper's DbgHelp query");
 if (!fallbackSerialized || fallbackSize != 64) throw std::runtime_error("fallback symbol load must retain DbgHelp serialization");
 if (!loaded || module.Loading || !module.SymbolsLoaded) throw std::runtime_error("symbol fallback must complete after download gate release");

 std::promise<void> unlockQuery; releaseQuery = unlockQuery.get_future().share();
 auto queryStarted = queryEntered.get_future();
 auto holding = std::async(std::launch::async, [&] { return loader.GetStructSize(0x100000, L"hold"); });
 if (queryStarted.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
  unlockQuery.set_value(); holding.get(); throw std::runtime_error("symbol fixture never reached gated DbgHelp query");
 }
 auto before = dbgCalls.load();
 std::promise<void> contenderStarted; auto contenderRunning = contenderStarted.get_future();
 auto competing = std::async(std::launch::async, [&] { contenderStarted.set_value(); return inspector.GetStructSize(0x200000, L"contender"); });
 contenderRunning.wait();
 bool serialized = competing.wait_for(std::chrono::milliseconds(200)) != std::future_status::ready && dbgCalls.load() == before;
 unlockQuery.set_value(); auto heldSize = holding.get(); auto competingSize = competing.get();
 if (!serialized || heldSize != 64 || competingSize != 64)
  throw std::runtime_error("actual DbgHelp calls must remain serialized across helpers");
}
