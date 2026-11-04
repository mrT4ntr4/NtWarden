#include "pch.h"
#include <future>
#include "NativeSystem.h"
#include <stdexcept>
#define private public
#include "ProcessProperties.h"
#undef private
static int handleMode,handleQueries;
static std::shared_future<void> handleGate;
static std::promise<void>* handleEntered;
static HANDLE WINAPI FixtureHandleOpen(DWORD,BOOL,DWORD) { return handleMode==2 ? nullptr : CreateEventW(nullptr,FALSE,FALSE,nullptr); }
static BOOL WINAPI FixtureHandleTimes(HANDLE,LPFILETIME created,LPFILETIME,LPFILETIME,LPFILETIME) { *created={456,0}; return TRUE; }
static NTSTATUS NTAPI FixtureHandleQuery(SYSTEM_INFORMATION_CLASS,PVOID output,ULONG capacity,PULONG bytes) {
 ++handleQueries;
 if(handleEntered) { handleEntered->set_value(); handleGate.wait(); }
 if(handleMode==1) return STATUS_ACCESS_DENIED;
 memset(output,0,capacity);
 auto info=static_cast<SYSTEM_HANDLE_INFORMATION_EX*>(output);
 info->NumberOfHandles=handleMode==3 ? 0 : 1;
 info->Handles[0].UniqueProcessId=123; info->Handles[0].HandleValue=handleMode==4 ? 99 : 42;
 *bytes=static_cast<ULONG>(offsetof(SYSTEM_HANDLE_INFORMATION_EX,Handles)+info->NumberOfHandles*sizeof(info->Handles[0]));
 if(handleMode==4) return STATUS_INFO_LENGTH_MISMATCH;
 if(handleMode==5) *bytes=0;
 if(handleMode==6) info->NumberOfHandles=capacity;
 if(handleMode==7) *bytes=capacity+1;
 return STATUS_SUCCESS;
}
static NTSTATUS NTAPI FixtureHandleDup(HANDLE,HANDLE,HANDLE,PHANDLE,ACCESS_MASK,ULONG,ULONG) { return STATUS_ACCESS_DENIED; }
static NTSTATUS NTAPI FixtureHandleObject(HANDLE,ULONG,PVOID,ULONG,PULONG) { return STATUS_ACCESS_DENIED; }
static FARPROC WINAPI FixtureHandleProc(HMODULE,LPCSTR name) { return !strcmp(name,"NtDuplicateObject") ? reinterpret_cast<FARPROC>(FixtureHandleDup) : reinterpret_cast<FARPROC>(FixtureHandleObject); }
#define MatchesProcessIdentity FixtureHandleIdentity
#define OpenProcess FixtureHandleOpen
#define GetProcessTimes FixtureHandleTimes
#define NtQuerySystemInformation FixtureHandleQuery
#define GetProcAddress FixtureHandleProc
#include "../../NtWarden/ProcessProperties.cpp"
#undef MatchesProcessIdentity
#undef OpenProcess
#undef GetProcessTimes
#undef NtQuerySystemInformation
#undef GetProcAddress
void SetDesktopRemoteMode(bool);

void AdvanceDesktopEpoch();
void PropertyChecks() {
 SetDesktopRemoteMode(false);
 auto probeProcess=std::make_shared<WinSys::ProcessInfo>(); probeProcess->Id=123; probeProcess->CreateTime=456;
 ProcessProperties probe("handles",probeProcess);
 auto refresh=[&] { probe.ForceRefreshHandles(); probe._handleFuture.wait(); probe.RefreshHandles(); };
 handleMode=0; refresh(); bool initial=probe.GetHandles().size()==1;
 std::promise<void> entered,release; handleEntered=&entered; handleGate=release.get_future().share();
 probe.ForceRefreshHandles(); entered.get_future().wait(); bool pendingRetained=probe.GetHandles().size()==1;
 release.set_value(); probe._handleFuture.wait(); probe.RefreshHandles(); handleEntered=nullptr;
 bool retained=true;
 for(int mode : {1,2,4,5,6,7}) { handleMode=mode; handleQueries=0; refresh(); retained=retained && probe.GetHandles().size()==1 && probe.GetHandles()[0].HandleValue==42; if(mode==4 && handleQueries!=8) retained=false; }
 handleMode=4; handleQueries=0;
 auto exhausted=ProcessProperties::EnumHandlesAsync(TargetToken::Capture(),123,456);
 if(exhausted.Succeeded || !exhausted.Value.empty() || handleQueries!=8) throw std::runtime_error("exhausted handle query resizing must report failure before interpreting partial output");
 handleMode=0;
 auto wrongIdentity=ProcessProperties::EnumHandlesAsync(TargetToken::Capture(),123,457);
 if(wrongIdentity.Succeeded || !wrongIdentity.Value.empty()) throw std::runtime_error("handle producer must reject reused creation identity");
 handleMode=3; refresh(); bool empty=probe.GetHandles().empty();
 handleMode=0;
 std::promise<void> closedEntered,closedRelease; handleEntered=&closedEntered; handleGate=closedRelease.get_future().share();
 probe.ForceRefreshHandles(); closedEntered.get_future().wait(); probe.WindowOpen=false;
 closedRelease.set_value(); probe._handleFuture.wait(); probe.PollAsyncResults(); handleEntered=nullptr;
 if(probe.HasPendingAsync() || probe.GetHandles().size()!=1) throw std::runtime_error("closed property must drain actual handle producer from hidden pump");
 std::promise<void> staleEntered,staleRelease; handleEntered=&staleEntered; handleGate=staleRelease.get_future().share();
 probe.ForceRefreshHandles(); staleEntered.get_future().wait(); AdvanceDesktopEpoch(); probe.ResetForTargetChange();
 staleRelease.set_value(); probe._handleFuture.wait(); probe.PollAsyncResults(); handleEntered=nullptr;
 if(probe.HasPendingAsync() || !probe.GetHandles().empty()) throw std::runtime_error("retired property must discard actual old handle producer result");
 SetDesktopRemoteMode(true);
 if(!initial || !pendingRetained || !retained || !empty) throw std::runtime_error("handle pending/failure/retry exhaustion must retain cache; valid empty must clear");
 auto process = std::make_shared<WinSys::ProcessInfo>();
 process->Id = 123; process->CreateTime = 456;
 ProcessProperties props("fixture", process); // Remote fixture avoids opening a host process.
 props.WindowOpen = false;
 std::promise<TargetResult<std::vector<ProcessProperties::HandleEntry>>> result;
 props._handleFuture = result.get_future(); props._handleRefreshPending = true;
 result.set_value({TargetToken::Capture(),{{}},true}); props.RefreshHandles();
 if (props.IsHandleRefreshPending() || props.GetHandles().size() != 1 || props._handleFuture.valid())
  throw std::runtime_error("closed property window must drain completed owned work without rendering");
 std::promise<TargetResult<std::vector<ProcessProperties::HandleEntry>>> old;
 props._handleFuture = old.get_future(); props._handleRefreshPending = true;
 AdvanceDesktopEpoch(); props.ResetForTargetChange();
 old.set_value({{},{{}},true}); props.RefreshHandles();
 if (props.IsHandleRefreshPending() || !props.GetHandles().empty() || props.WindowOpen)
  throw std::runtime_error("property target reset must invalidate stale handles and drain retained work");
 props._valid=true; props._target=TargetToken::Capture();
 props._regions.push_back(std::make_shared<WinSys::MemoryRegionItem>());
 using Regions=std::vector<std::shared_ptr<WinSys::MemoryRegionItem>>;
 std::promise<TargetResult<Regions>> failedRegions; props._regionFuture=failedRegions.get_future();
 failedRegions.set_value({TargetToken::Capture(),{},false}); props.PollAsyncResults();
 if(props.GetMemoryRegions().size()!=1) throw std::runtime_error("failed region collection must preserve property snapshot");
 std::promise<TargetResult<Regions>> emptyRegions; props._regionFuture=emptyRegions.get_future();
 emptyRegions.set_value({TargetToken::Capture(),{},true}); props.PollAsyncResults();
 if(!props.GetMemoryRegions().empty()) throw std::runtime_error("valid completed empty region result must clear property cache");
 if (!FixtureHandleIdentity(reinterpret_cast<HANDLE>(1),456) || FixtureHandleIdentity(reinterpret_cast<HANDLE>(1),457) || FixtureHandleIdentity(reinterpret_cast<HANDLE>(1),0))
  throw std::runtime_error("PID action identity guard must reject reused or unknown creation times");
}
