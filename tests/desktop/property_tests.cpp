#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "ProcessProperties.h"
#undef private
#include "../../NtWarden/ProcessProperties.cpp"

void AdvanceDesktopEpoch();
void PropertyChecks() {
 auto process = std::make_shared<WinSys::ProcessInfo>();
 process->Id = 123; process->CreateTime = 456;
 ProcessProperties props("fixture", process); // Remote fixture avoids opening a host process.
 props.WindowOpen = false;
 std::promise<std::vector<ProcessProperties::HandleEntry>> result;
 props._handleFuture = result.get_future(); props._handleRefreshPending = true;
 result.set_value({{}}); props.RefreshHandles();
 if (props.IsHandleRefreshPending() || props.GetHandles().size() != 1 || props._handleFuture.valid())
  throw std::runtime_error("closed property window must drain completed owned work without rendering");
 std::promise<std::vector<ProcessProperties::HandleEntry>> old;
 props._handleFuture = old.get_future(); props._handleRefreshPending = true;
 AdvanceDesktopEpoch(); props.ResetForTargetChange();
 old.set_value({{}}); props.RefreshHandles();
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
 FILETIME created{}, exited{}, kernel{}, user{};
 if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) throw std::runtime_error("fixture process time unavailable");
 auto identity = (uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
 if (!MatchesProcessIdentity(GetCurrentProcess(), identity) || MatchesProcessIdentity(GetCurrentProcess(), identity + 1) || MatchesProcessIdentity(GetCurrentProcess(), 0))
  throw std::runtime_error("PID action identity guard must reject reused or unknown creation times");
}
