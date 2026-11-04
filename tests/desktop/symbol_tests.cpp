#include "pch.h"
#include <future>
#include <stdexcept>
#include <atomic>
#define private public
#include "SymbolView.h"
#undef private
#include "../../NtWarden/SymbolView.cpp"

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
bool SymbolHelper::LoadSymbolsForModule(LoadedModuleInfo&) { return false; }
std::vector<SymbolEntry> SymbolHelper::EnumerateSymbols(const LoadedModuleInfo&) { return {}; }
std::vector<SymbolEntry> SymbolHelper::EnumerateTypes(const LoadedModuleInfo&) { return {}; }
ULONG SymbolHelper::GetStructSize(DWORD64, const wchar_t*) { return 0; }
std::vector<TypeMemberEntry> SymbolHelper::EnumerateTypeMembers(DWORD64, const wchar_t*) { return {}; }

void SymbolChecks() {
 SymbolView view;
 view._modules.emplace_back(); view._selectedModuleIndex = 0;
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
