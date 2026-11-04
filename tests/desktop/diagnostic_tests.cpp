#include "pch.h"
#include <future>
#include <stdexcept>
#include <atomic>
#define private public
#include "CiPolicyView.h"
#include "DseStatusView.h"
#include "KernelIntegrityView.h"
#include "HypervisorHookView.h"
#undef private
#define GetNtQSI CiFixtureNtQSI
#include "../../NtWarden/CiPolicyView.cpp"
#undef GetNtQSI
#define GetNtQSI DseFixtureNtQSI
#include "../../NtWarden/DseStatusView.cpp"
#undef GetNtQSI
#define GetNtQSI IntegrityFixtureNtQSI
#include "../../NtWarden/KernelIntegrityView.cpp"
#undef GetNtQSI
#include "../../NtWarden/HypervisorHookView.cpp"
#include "../../NtWarden/Callbacks.cpp"
void SetDesktopRequestSuccess(bool);
void AdvanceDesktopEpoch();
void SetDesktopRemoteMode(bool);
void SetCallbackProducerFixture(int);
static bool diagnosticSuccess,diagnosticEmpty;
static uint32_t diagnosticOptions;
bool RemoteClient::GetCiPolicy(uint32_t& value) { value=diagnosticOptions; SetDesktopRequestSuccess(diagnosticSuccess); return diagnosticSuccess; }
bool RemoteClient::GetDseStatus(DseStatusNet& value) { value={}; value.gCiOptionsValue=diagnosticOptions; SetDesktopRequestSuccess(diagnosticSuccess); return diagnosticSuccess; }
std::vector<KernelIntegrityNet> RemoteClient::GetKernelIntegrity() { SetDesktopRequestSuccess(diagnosticSuccess); return diagnosticEmpty ? std::vector<KernelIntegrityNet>{} : std::vector<KernelIntegrityNet>{{}}; }
std::vector<HypervisorHookEntryNet> RemoteClient::GetHypervisorHooks() { SetDesktopRequestSuccess(diagnosticSuccess); return diagnosticEmpty ? std::vector<HypervisorHookEntryNet>{} : std::vector<HypervisorHookEntryNet>{{}}; }
MODULE_INFO* RemoteClient::GetCallbacks(const CALLBACK_QUERY&) { static MODULE_INFO rows[200]{}; memset(rows,0,sizeof(rows)); if(!diagnosticEmpty) {rows[0].addr=42; strcpy_s(rows[0].name,"fixture");} SetDesktopRequestSuccess(diagnosticSuccess); return diagnosticSuccess ? rows : nullptr; }
void DiagnosticChecks() {
 diagnosticSuccess=false; diagnosticEmpty=true;
 CiPolicyView ci; ci._ciPolicy.CiOptions=0x40; ci._ciPolicy.Scanned=true;
 ci.ScanCiPolicy(); ci._refreshFuture.wait(); ci.PollAsyncResults();
 if(ci._ciPolicy.CiOptions!=0x40 || !ci._refreshFailed) throw std::runtime_error("failed CI refresh must retain cached flags");
 diagnosticSuccess=true; diagnosticOptions=0x105;
 ci.ScanCiPolicy(); ci._refreshFuture.wait(); ci.PollAsyncResults();
 if(!ci._ciPolicy.CodeIntegrityEnabled || !ci._ciPolicy.UmciEnabled || !ci._ciPolicy.HvciRunning) throw std::runtime_error("CI owned worker must publish decoded current result");
 DseStatusView dse; dse.ScanDseStatus(); dse._refreshFuture.wait(); dse.PollAsyncResults();
 if(!dse._dseInfo.Scanned || !dse._dseInfo.DseEnabled || !dse._dseInfo.HvciEnabled) throw std::runtime_error("DSE owned worker result");
 diagnosticSuccess=false;
 dse.ScanDseStatus(); dse._refreshFuture.wait(); dse.PollAsyncResults();
 if(!dse._dseInfo.DseEnabled) throw std::runtime_error("DSE failure preserves successful snapshot");
 KernelIntegrityView integrity; integrity._kernelIntegrity.emplace_back();
 integrity.ScanKernelIntegrity(); integrity._refreshFuture.wait(); integrity.PollAsyncResults();
 if(integrity._kernelIntegrity.size()!=1) throw std::runtime_error("kernel integrity failure preserves rows");
 diagnosticSuccess=true;
 integrity.ScanKernelIntegrity(); integrity._refreshFuture.wait(); integrity.PollAsyncResults();
 if(!integrity._kernelIntegrity.empty()) throw std::runtime_error("kernel integrity valid empty clears rows");
 HypervisorHookView hypervisor; hypervisor._hypervisorHooks.emplace_back(); diagnosticSuccess=false;
 hypervisor.ScanHypervisorHooks(); hypervisor._refreshFuture.wait(); hypervisor.PollAsyncResults();
 if(hypervisor._hypervisorHooks.size()!=1) throw std::runtime_error("hypervisor failure preserves rows");
 diagnosticSuccess=true; hypervisor.ScanHypervisorHooks(); hypervisor._refreshFuture.wait(); hypervisor.PollAsyncResults();
 if(!hypervisor._hypervisorHooks.empty()) throw std::runtime_error("hypervisor valid empty clears rows");
 g_callbacksSymbolsResolved=true; g_callbackQuery={}; g_callbacksStatus="fixture"; obcallbacks_info[0].addr=77;
 diagnosticSuccess=false; Callbacks::Refresh(); g_callbackFuture.wait(); Callbacks::PollAsyncResults();
 if(obcallbacks_info[0].addr!=77) throw std::runtime_error("callback failure preserves copied table");
 diagnosticSuccess=true; Callbacks::Refresh(); g_callbackFuture.wait(); Callbacks::PollAsyncResults();
 if(g_callbacksStatus.find("failed")!=std::string::npos) throw std::runtime_error("successful callback retry must replace failed status");
 if(obcallbacks_info[0].addr || !g_integrityEntries.empty()) throw std::runtime_error("callback successful empty clears both cached views");
 std::promise<TargetResult<CallbackSnapshot>> stale; auto old=TargetToken::Capture();
 g_callbackFuture=stale.get_future(); AdvanceDesktopEpoch(); Callbacks::ResetForTargetChange();
 CallbackSnapshot data; data.Rows[0].addr=999; stale.set_value({old,std::move(data),true}); Callbacks::PollAsyncResults();
 if(obcallbacks_info[0].addr || g_callbackFuture.valid()) throw std::runtime_error("hidden callback pump discards old target and drains work");
 Callbacks::Shutdown();
 SetDesktopRemoteMode(false); Callbacks::ResetForTargetChange(); g_callbacksSymbolsResolved=true;
 auto localRefresh=[&](int mode) { SetCallbackProducerFixture(mode); Callbacks::Refresh(); g_callbackFuture.wait(); Callbacks::PollAsyncResults(); };
 localRefresh(0);
 if(obcallbacks_info[0].addr!=0x42 || g_integrityEntries.size()!=1) throw std::runtime_error("local callback producer fixture setup");
 for(int failure:{1,5,3,4}) {
  localRefresh(failure);
  if(obcallbacks_info[0].addr!=0x42 || g_integrityEntries.size()!=1) throw std::runtime_error("local callback producer failure must retain callback and integrity snapshots");
 }
 localRefresh(2);
 if(obcallbacks_info[0].addr || !g_integrityEntries.empty()) throw std::runtime_error("local successful empty callback result clears snapshots");
 SetCallbackProducerFixture(0); SetDesktopRemoteMode(true); Callbacks::ResetForTargetChange(); Callbacks::Shutdown();
}
