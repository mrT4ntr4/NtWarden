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
 FILETIME created{}, exited{}, kernel{}, user{};
 if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) throw std::runtime_error("fixture process time unavailable");
 auto identity = (uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
 if (!MatchesProcessIdentity(GetCurrentProcess(), identity) || MatchesProcessIdentity(GetCurrentProcess(), identity + 1) || MatchesProcessIdentity(GetCurrentProcess(), 0))
  throw std::runtime_error("PID action identity guard must reject reused or unknown creation times");
}
