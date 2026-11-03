#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "ProcessObjectsView.h"
#undef private
#include "../../NtWarden/ProcessObjectsView.cpp"

bool RemoteClient::GetKernelBase(KernelBaseInfoNet&) { return false; }
std::vector<KERNEL_PROCESS_ENTRY> RemoteClient::GetProcessObjects() { return {}; }
DriverHelper::CrossCheckResult RemoteClient::CrossCheckProcesses() { return {}; }
bool RemoteClient::SendEprocessOffsets(const EPROCESS_OFFSETS&, uint64_t) { return false; }

void ObjectChecks() {
 ProcessObjectsView view;
 view._crossCheckEntries.emplace_back(); view._crossCheckRan = true;
 view.RunCrossCheck();
 view._crossCheckFuture.wait(); view.PollAsyncResults();
 if (view._crossCheckEntries.size() != 1 || !view._crossCheckRan || view._crossCheckRunning)
  throw std::runtime_error("failed remote cross-check must drain while retaining cached process-object evidence");
 view._processes.push_back(std::make_shared<ProcessObjectsView::ProcessRow>());
 view._selectedProcess = view._processes.back();
 view.ResetForTargetChange();
 if (!view._processes.empty() || view._selectedProcess || !view._crossCheckEntries.empty() || view._crossCheckRan)
  throw std::runtime_error("target reset must clear process-object selection and cross-check evidence");
}
