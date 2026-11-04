#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "ProcessObjectsView.h"
#undef private
#include "../../NtWarden/ProcessObjectsView.cpp"

bool RemoteClient::GetKernelBase(KernelBaseInfoNet&) { return false; }
static std::promise<void>* processEntered;
static std::shared_future<void> processGate;
static std::vector<KERNEL_PROCESS_ENTRY> processRows;
std::vector<KERNEL_PROCESS_ENTRY> RemoteClient::GetProcessObjects() {
 if(processEntered) { processEntered->set_value(); processGate.wait(); }
 return processRows;
}
DriverHelper::CrossCheckResult RemoteClient::CrossCheckProcesses() { return {}; }
bool RemoteClient::SendEprocessOffsets(const EPROCESS_OFFSETS&, uint64_t) { return false; }

void SetInspectionProducerFixture(int);
void SetDesktopRemoteMode(bool);
void SetDesktopRequestSuccess(bool);
void AdvanceDesktopEpoch();
extern std::promise<void>* inspectionEntered;
extern std::shared_future<void> inspectionGate;
void ObjectChecks() {
 ProcessObjectsView view;
 std::promise<void> entered,release;
 processEntered=&entered; processGate=release.get_future().share();
 auto initialRefresh=std::async(std::launch::async,[&] { view.RefreshProcesses(); });
 entered.get_future().wait();
 bool responsive=initialRefresh.wait_for(std::chrono::milliseconds(200))==std::future_status::ready;
 release.set_value(); initialRefresh.get(); processEntered=nullptr;
 view._processFuture.wait(); view.PollAsyncResults();
 if(!responsive) throw std::runtime_error("process-object refresh blocks behind collector");
 SetDesktopRequestSuccess(false);
 view._crossCheckEntries.emplace_back(); view._crossCheckRan = true;
 view.RunCrossCheck();
 view._crossCheckFuture.wait(); view.PollAsyncResults();
 if (view._crossCheckEntries.size() != 1 || !view._crossCheckRan || view._crossCheckRunning)
  throw std::runtime_error("failed remote cross-check must drain while retaining cached process-object evidence");
 SetDesktopRemoteMode(false);
 view.ResetForTargetChange();
 auto refresh=[&] { view.RefreshProcesses(); view._processFuture.wait(); view.PollAsyncResults(); };
 SetInspectionProducerFixture(0); refresh();
 if(view._processes.size()!=1 || view._processes[0]->ProcessId!=123) throw std::runtime_error("real process producer success must publish owned rows");
 SetInspectionProducerFixture(1); refresh();
 if(view._processes.size()!=1) throw std::runtime_error("real local process producer failure must retain rows");
 SetInspectionProducerFixture(2); refresh();
 if(!view._processes.empty()) throw std::runtime_error("real local process valid empty must clear rows");
 SetInspectionProducerFixture(0); view.RunCrossCheck(); view._crossCheckFuture.wait(); view.PollAsyncResults();
 SetInspectionProducerFixture(1); view.RunCrossCheck(); view._crossCheckFuture.wait(); view.PollAsyncResults();
 if(view._crossCheckEntries.size()!=1 || view._crossCheckHeader.SuspiciousCount!=1 || !view._showCrossCheck) throw std::runtime_error("failed real local cross-check must retain evidence and panel");
 SetInspectionProducerFixture(2); view.RunCrossCheck(); view._crossCheckFuture.wait(); view.PollAsyncResults();
 if(!view._crossCheckEntries.empty() || view._crossCheckHeader.SuspiciousCount) throw std::runtime_error("valid empty cross-check must publish");
 SetInspectionProducerFixture(0);
 std::promise<void> enteredPdb,releasePdb; inspectionEntered=&enteredPdb; inspectionGate=releasePdb.get_future().share();
 std::promise<ProcessObjectsView::PdbResult> pdb; view._pdbFuture=pdb.get_future(); view._pdbResolving=true;
 ProcessObjectsView::PdbResult resolved; resolved.Target=TargetToken::Capture(); resolved.resolved=true; pdb.set_value(resolved);
 auto pump=std::async(std::launch::async,[&] { view.PollAsyncResults(); });
 enteredPdb.get_future().wait(); bool immediate=pump.wait_for(std::chrono::milliseconds(200))==std::future_status::ready;
 releasePdb.set_value(); pump.get(); view._processFuture.wait(); view.PollAsyncResults(); inspectionEntered=nullptr;
 if(!immediate || view._processes.size()!=1) throw std::runtime_error("hidden PDB completion pump must enqueue without waiting for process collector");
 std::promise<void> enteredOld,releaseOld; inspectionEntered=&enteredOld; inspectionGate=releaseOld.get_future().share();
 view.RefreshProcesses(); enteredOld.get_future().wait(); AdvanceDesktopEpoch(); view.ResetForTargetChange();
 view.RefreshProcesses(); view.RefreshProcesses();
 releaseOld.set_value(); view._processFuture.wait(); inspectionEntered=nullptr; view.PollAsyncResults();
 if(!view._processes.empty() || !view._processFuture.valid()) throw std::runtime_error("stale process result must retire and hidden pump must launch one newest-target request");
 view._processFuture.wait(); view.PollAsyncResults();
 if(view._processes.size()!=1 || view._processFuture.valid()) throw std::runtime_error("new target process result must publish once");
 view._processes.push_back(std::make_shared<ProcessObjectsView::ProcessRow>());
 view._selectedProcess = view._processes.back();
 view.ResetForTargetChange();
 if (!view._processes.empty() || view._selectedProcess || !view._crossCheckEntries.empty() || view._crossCheckRan)
  throw std::runtime_error("target reset must clear process-object selection and cross-check evidence");
 SetDesktopRemoteMode(true);
}

void ObjectRefreshSortChecks() {
 SetDesktopRemoteMode(true); SetDesktopRequestSuccess(true);
 ProcessObjectsView view;
 auto refresh=[&](std::initializer_list<ULONG> ids) {
  processRows.clear();
  for(auto id:ids) { KERNEL_PROCESS_ENTRY entry{}; entry.ProcessId=id; processRows.push_back(entry); }
  view.RefreshProcesses(); view._processFuture.wait(); view.PollAsyncResults();
 };
 refresh({20,3,10}); view.DoSort(1,true);
 refresh({30,5,25});
 bool ascending=view._processes.size()==3 && view._processes[0]->ProcessId==5 && view._processes[1]->ProcessId==25 && view._processes[2]->ProcessId==30;
 view.DoSort(1,false); refresh({2,9,5});
 bool descending=view._processes.size()==3 && view._processes[0]->ProcessId==9 && view._processes[1]->ProcessId==5 && view._processes[2]->ProcessId==2;
 SetDesktopRequestSuccess(false); refresh({88,99});
 bool retained=view._processes.size()==3 && view._processes[0]->ProcessId==9;
 processRows.clear();
 if(!ascending || !descending || !retained) throw std::runtime_error("process-object publication must preserve chosen ascending/descending sort and retain failed snapshot");
}
