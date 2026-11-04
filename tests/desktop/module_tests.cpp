#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "ModulesView.h"
#undef private
#include "TabManager.h"
static std::vector<KERNEL_MODULE_ENTRY> moduleFixtureRows;
static int companyLookups;
class FixtureModuleDriver {
public:
 static std::vector<KERNEL_MODULE_ENTRY> GetModuleSnapshot(bool* ok) { *ok=true; return moduleFixtureRows; }
};
static BOOL WINAPI FixtureVersionInfo(LPCWSTR,DWORD,DWORD,LPVOID) { ++companyLookups; return FALSE; }
#undef GetFileVersionInfo
#define GetFileVersionInfo FixtureVersionInfo
#define DriverHelper FixtureModuleDriver
#include "../../NtWarden/ModulesView.cpp"
#undef DriverHelper
#undef GetFileVersionInfo
void SetDesktopRemoteMode(bool);
void ModuleCacheChecks() {
 SetDesktopRemoteMode(false);
 ModulesView view;
 auto refresh=[&](const std::string& path) {
  moduleFixtureRows.resize(1); strcpy_s(moduleFixtureRows[0].FullPath,path.c_str());
  view.RefreshModules(); view._refreshFuture.wait(); view.PollByovdResult();
  if(view._modules.size()!=1) throw std::runtime_error("module fixture must publish real refresh");
 };
 companyLookups=0;
 for(int i=0;i<512;++i) refresh("fixture"+std::to_string(i));
 if(view._companyCache->size()!=512 || companyLookups!=512) throw std::runtime_error("company cache must populate512 unique paths");
 refresh("fixture511");
 if(view._companyCache->size()!=512 || companyLookups!=512) throw std::runtime_error("company cache hit must avoid repeated native lookup at cap");
 auto evicted=view._companyCache->begin()->first;
 refresh("new-path");
 if(view._companyCache->size()!=512 || view._companyCache->contains(evicted) || companyLookups!=513)
  throw std::runtime_error("actual company cache must evict one entry on saturation");
 std::string evictedPath;
 for(auto character:evicted) evictedPath.push_back(static_cast<char>(character)); // Fixture paths are ASCII.
 refresh(evictedPath);
 if(view._companyCache->size()!=512 || companyLookups!=514) throw std::runtime_error("evicted company path must be looked up again");
 view.ResetForTargetChange();
 if(!view._companyCache->empty()) throw std::runtime_error("company cache clears on target change");
 SetDesktopRemoteMode(true);
}
