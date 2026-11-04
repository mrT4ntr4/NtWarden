#include "pch.h"
#include <future>
#include <stdexcept>
#include <atomic>
#include <functional>
#include <Psapi.h>
#define private public
#include "SymbolView.h"
#undef private
static std::promise<void>* localModulesEntered;
static std::shared_future<void> localModulesGate;
static BOOL WINAPI FixtureSymbolModules(HANDLE,HMODULE* modules,DWORD,DWORD* needed,DWORD) {
 if(localModulesEntered) { localModulesEntered->set_value(); localModulesGate.wait(); }
 modules[0]=reinterpret_cast<HMODULE>(0xB000); *needed=sizeof(HMODULE); return TRUE;
}
static DWORD WINAPI FixtureSymbolPath(HANDLE,HMODULE,LPWSTR path,DWORD count) { wcscpy_s(path,count,L"B.dll"); return 5; }
static BOOL WINAPI FixtureSymbolInfo(HANDLE,HMODULE,MODULEINFO* info,DWORD) { *info={}; info->lpBaseOfDll=reinterpret_cast<void*>(0xB000); info->SizeOfImage=0x1000; return TRUE; }
#undef EnumProcessModulesEx
#undef GetModuleFileNameExW
#undef GetModuleInformation
#define EnumProcessModulesEx FixtureSymbolModules
#define GetModuleFileNameExW FixtureSymbolPath
#define GetModuleInformation FixtureSymbolInfo
#ifdef SYMBOL_VIEW_BASELINE
#include "out/SymbolView-baseline.cpp"
#else
#include "../../NtWarden/SymbolView.cpp"
#endif
#undef EnumProcessModulesEx
#undef GetModuleFileNameExW
#undef GetModuleInformation

// Keep this a lifecycle test: no DbgHelp initialization or host enumeration.
WindowsBuildInfo WindowsVersionDetector::Detect() { return {}; }
SymbolHelper::SymbolHelper() {}
SymbolHelper::SymbolHelper(HANDLE) {}
SymbolHelper::~SymbolHelper() {}
DWORD64 SymbolHelper::GetSymbolAddressFromName(DWORD64,const wchar_t*) { return 0; }
bool SymbolHelper::LoadSymbolsFromPdb(const std::wstring&, const wchar_t*, DWORD64, DWORD) { return false; }
std::wstring SymbolHelper::DownloadPdb(const std::wstring&, const std::wstring&) { return {}; }
std::wstring SymbolHelper::DownloadPdbBySignature(const GUID&, DWORD, const char*, const std::wstring&) { return {}; }
ULONG SymbolHelper::GetStructMemberOffset(DWORD64, const wchar_t*, const wchar_t*) { return 0; }
static std::promise<void>* symbolLoadEntered;
static std::shared_future<void> symbolLoadGate;
static bool overlapLoad;
bool SymbolHelper::LoadSymbolsForModule(LoadedModuleInfo& module) {
 if(!overlapLoad) return false;
 if(symbolLoadEntered) { symbolLoadEntered->set_value(); symbolLoadGate.wait(); }
 module.SymbolsLoaded=true; return true;
}
std::vector<SymbolEntry> SymbolHelper::EnumerateSymbols(const LoadedModuleInfo&) { if(!overlapLoad) return {}; SymbolEntry entry; entry.Name=L"A-symbol"; return {entry}; }
std::vector<SymbolEntry> SymbolHelper::EnumerateTypes(const LoadedModuleInfo&) { if(!overlapLoad) return {}; SymbolEntry entry; entry.Name=L"A-type"; return {entry}; }
ULONG (*symbolTypeQuery)(DWORD64,const wchar_t*);
ULONG SymbolHelper::GetStructSize(DWORD64 base, const wchar_t* name) { return symbolTypeQuery ? symbolTypeQuery(base,name) : 0; }
std::vector<TypeMemberEntry> SymbolHelper::EnumerateTypeMembers(DWORD64, const wchar_t*) { return {}; }

extern std::promise<void>* moduleEntered;
extern std::shared_future<void> moduleGate;
extern std::vector<KERNEL_MODULE_ENTRY> moduleRows;
void SetDesktopRequestSuccess(bool);
void SetDesktopRemoteMode(bool);
void AdvanceDesktopEpoch();
void SymbolChecks() {
 SetDesktopRemoteMode(true); SetDesktopRequestSuccess(true);
 moduleRows.resize(1); strcpy_s(moduleRows[0].Name,"fixture");
 SymbolView view;
 std::promise<void> entered,moduleRelease;
 moduleEntered=&entered; moduleGate=moduleRelease.get_future().share();
 auto refresh=std::async(std::launch::async,[&] { view.EnsureScope(SymbolScope::Kernel); });
 entered.get_future().wait();
 bool responsive=refresh.wait_for(std::chrono::milliseconds(200))==std::future_status::ready;
 moduleRelease.set_value(); refresh.get(); view._moduleFuture.wait(); view.PollAsyncResults(); moduleEntered=nullptr;
 if(!responsive) throw std::runtime_error("symbol scope enumeration blocks behind collector");
 if(view._modules.size()!=1 || view._modules[0].Name!=L"fixture") throw std::runtime_error("symbol owned module result must publish while hidden");
 SetDesktopRequestSuccess(false); view.RefreshNow(SymbolScope::Kernel); view._moduleFuture.wait(); view.PollAsyncResults();
 if(view._modules.size()!=1) throw std::runtime_error("failed symbol module refresh must retain cached rows");
 SetDesktopRequestSuccess(true); moduleRows.clear(); view.RefreshNow(SymbolScope::Kernel); view._moduleFuture.wait(); view.PollAsyncResults();
 if(!view._modules.empty()) throw std::runtime_error("valid empty symbol module refresh must clear rows");
 moduleRows.resize(1); strcpy_s(moduleRows[0].Name,"old scope");
 std::promise<void> oldEntered,oldRelease; moduleEntered=&oldEntered; moduleGate=oldRelease.get_future().share();
 view.RefreshNow(SymbolScope::Kernel); oldEntered.get_future().wait(); view.EnsureScope(SymbolScope::User);
 oldRelease.set_value(); view._moduleFuture.wait(); moduleEntered=nullptr; view.PollAsyncResults();
 if(!view._modules.empty() || !view._moduleFuture.valid() || view._activeScope!=SymbolScope::User) throw std::runtime_error("old scope enumeration must retire and queue latest scope while hidden");
 view._moduleFuture.wait(); view.PollAsyncResults();
 if(!view._modules.empty() || view._moduleFuture.valid()) throw std::runtime_error("remote user scope valid empty must publish");
 std::promise<void> targetEntered,targetRelease; moduleEntered=&targetEntered; moduleGate=targetRelease.get_future().share();
 view.RefreshNow(SymbolScope::Kernel); targetEntered.get_future().wait(); AdvanceDesktopEpoch(); view.ResetForTargetChange(); view.EnsureScope(SymbolScope::Kernel);
 targetRelease.set_value(); view._moduleFuture.wait(); moduleEntered=nullptr; view.PollAsyncResults();
 if(!view._modules.empty() || !view._moduleFuture.valid()) throw std::runtime_error("old target module result must retire before newest queued target");
 view._moduleFuture.wait(); view.PollAsyncResults(); moduleRows.clear();
 view._modules.clear(); view._modules.emplace_back(); view._selectedModuleIndex = 0;
 std::promise<SymbolView::LoadResult> result;
 view._loadFuture = result.get_future();
 SymbolView::LoadResult old;
 old.Target = TargetToken::Capture(); old.Revision = view._revision; old.Index = 0;
 old.Module.Name = L"stale";
 view.ResetForTargetChange(); view._modules.emplace_back();
 result.set_value(std::move(old)); view.PollAsyncResults();
 if (!view._modules.front().Name.empty() || view._loadFuture.valid() || view._selectedModuleIndex != -1)
  throw std::runtime_error("symbol refresh must discard copied module results from an older revision");

 std::promise<void> release;
 auto gate = release.get_future().share();
 std::atomic<bool> completed = false;
 auto owned = std::make_unique<SymbolView>();
 owned->_loadFuture = std::async(std::launch::async, [gate, &completed] {
  gate.wait(); completed = true; return SymbolView::LoadResult{};
 });
 auto destroy = std::async(std::launch::async, [job = std::move(owned)]() mutable { job.reset(); });
 release.set_value(); destroy.get();
 if (!completed) throw std::runtime_error("symbol destruction must drain owned work before helper destruction");
}


void ProbeTypeSelectionAgainstDbgHelp(const std::function<void()>& unlock) {
 SymbolView view;
 view._symbolHelper=std::make_shared<SymbolHelper>();
 view._modules.emplace_back(); view._modules[0].BaseAddress=0x200000; view._selectedModuleIndex=0;
 auto select=std::async(std::launch::async,[&] { view.SelectType(L"contended"); });
 bool immediate=select.wait_for(std::chrono::milliseconds(200))==std::future_status::ready;
 unlock(); select.get();
 if(!immediate) throw std::runtime_error("type selection must return while another helper holds DbgHelp");
 view._typeFuture.wait(); view.PollAsyncResults();
 if(view._selectedTypeSize!=64 || !view._typeMembers[0].contains(L"contended")) throw std::runtime_error("type selection must publish copied members and size from hidden pump");
 auto cached=std::async(std::launch::async,[&] { view.SelectType(L"contended"); }); cached.get();
 if(view._typeFuture.valid() || view._selectedTypeSize!=64) throw std::runtime_error("complete cached type inspection must not reacquire DbgHelp");
 // Exercise real queued type work: only the newest type selection may publish.
 std::promise<void> entered, release;
 static std::promise<void>* typeEntered; static std::shared_future<void> typeGate;
 typeEntered=&entered; typeGate=release.get_future().share();
 auto original=symbolTypeQuery;
 symbolTypeQuery=+[](DWORD64,const wchar_t* name)->ULONG { if(wcscmp(name,L"first")==0) { typeEntered->set_value(); typeGate.wait(); } return wcscmp(name,L"second")==0 ? 96 : 32; };
 view.SelectType(L"first"); entered.get_future().wait(); view.SelectType(L"second");
 release.set_value(); view._typeFuture.wait(); view.PollAsyncResults();
 if(view._typeMembers[0].contains(L"first") || !view._typeFuture.valid()) throw std::runtime_error("old type selection must retire before queued new selection");
 view._typeFuture.wait(); view.PollAsyncResults();
 if(view._selectedTypeSize!=96 || !view._typeMembers[0].contains(L"second")) throw std::runtime_error("newest explicit type selection must publish");
 view.SelectType(L"retired"); view._typeFuture.wait(); view.ResetForTargetChange(); view.PollAsyncResults();
 symbolTypeQuery=original;
 if(!view._typeMembers.empty() || view._typeFuture.valid() || view._selectedTypeSize) throw std::runtime_error("type completion from prior scope/revision must drain hidden without publication");
}

void SymbolRefreshOverlapChecks() {
 SetDesktopRemoteMode(false);
 bool preserved=true,blocked=true;
 for(bool bothReady : {false,true}) {
  SymbolView view; view._activeScope=SymbolScope::User; view._modulesEnumerated=true;
  LoadedModuleInfo old; old.Name=L"A.dll"; old.BaseAddress=0xA000; view._modules.push_back(old); view._selectedModuleIndex=0;
  view._symbolHelper=std::make_shared<SymbolHelper>();
  std::promise<void> modulesEntered,modulesRelease,loadEntered,loadRelease;
  localModulesEntered=&modulesEntered; localModulesGate=modulesRelease.get_future().share();
  symbolLoadEntered=&loadEntered; symbolLoadGate=loadRelease.get_future().share(); overlapLoad=true;
  view.RefreshNow(SymbolScope::User); modulesEntered.get_future().wait();
  view.LoadSymbolsAsync(0);
  bool started=view._loadFuture.valid(); if(started) loadEntered.get_future().wait();
  view.SelectType(L"A-type");
  blocked=blocked && !started && !view._typeFuture.valid() && !view._typeInspectionRequested;
  modulesRelease.set_value(); view._moduleFuture.wait(); localModulesEntered=nullptr;
  if(!bothReady) view.PollAsyncResults();
  loadRelease.set_value(); if(view._loadFuture.valid()) view._loadFuture.wait();
  if(view._typeFuture.valid()) view._typeFuture.wait();
  view.PollAsyncResults();
  preserved=preserved && view._modules.size()==1 && view._modules[0].Name==L"B.dll" && view._moduleSymbols.empty() && view._moduleTypes.empty() && view._typeMembers.empty();
  symbolLoadEntered=nullptr; overlapLoad=false;
 }
 SetDesktopRemoteMode(true);
 if(!preserved || !blocked) throw std::runtime_error("pending module refresh must reject old A load/type requests and preserve B for both completion orders");
}
