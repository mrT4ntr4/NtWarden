#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#define protected public
#include "ProcessesView.h"
#undef protected
#undef private
#include "../../NtWarden/ProcessesView.cpp"
#include "UiWork.h"
Globals& Globals::Get() { throw std::runtime_error("fixture must not render Globals UI"); }
Settings& Globals::GetSettings() { throw std::runtime_error("fixture must not render Globals settings"); }
std::vector<ProcessInfoNet> RemoteClient::GetProcesses() { throw std::runtime_error("fixture must not enumerate processes"); }
const char* RemoteClient::GetConnectedAddress() { return "fixture"; }
void SetDesktopRemoteMode(bool);
void AdvanceDesktopEpoch();
void ProcessChecks() {
 Settings settings;
 if(settings.ShowPet || settings.VmMode || !settings.ExtraViewports) throw std::runtime_error("native settings preserve default viewports and opt-in pet");
 SetDesktopRemoteMode(false);
 ProcessesView view;
 auto high=std::make_shared<WinSys::ProcessInfo>(),low=std::make_shared<WinSys::ProcessInfo>();
 high->Key={20,20}; low->Key={10,1}; high->CreateTime=20; low->CreateTime=10;
 high->SetProcessName(L"Z"); low->SetProcessName(L"A");
 high->Id=high->ParentId=high->SessionId=high->ThreadCount=high->HandleCount=20; high->PrivatePageCount=high->WorkingSetSize=20; high->CPU=20;
 low->Id=low->ParentId=low->SessionId=low->ThreadCount=low->HandleCount=1; low->PrivatePageCount=low->WorkingSetSize=1; low->CPU=1;
 auto seed=[&](auto process,const wchar_t* text,ProcessAttributes attributes) { auto& px=view.GetProcessInfoEx(process.get()); px._metadataComplete=true; px._username=px._executablePath=text; px._attributes=attributes; };
 seed(high,L"Z",ProcessAttributes::Service); seed(low,L"A",ProcessAttributes::None);
 for(int column=0;column<12;++column) {
  view._processes={high,low}; view.DoSort(column,true);
  if(view._processes.front()!=low) throw std::runtime_error("twelve-column process ascending mapping");
  view.DoSort(column,false);
  if(view._processes.front()!=high) throw std::runtime_error("twelve-column process descending mapping");
 }
 auto unavailable=std::make_shared<WinSys::ProcessInfo>(); unavailable->Id=77; unavailable->Key={77,77};
 auto& failedMetadata=view.GetProcessInfoEx(unavailable.get()); failedMetadata._metadataComplete=true;
 for(int frame=0;frame<600;++frame) { failedMetadata.UserName(); failedMetadata.GetExecutablePath(); failedMetadata.GetAttributes(); }
 if(MetadataWorkers().Pending()) throw std::runtime_error("unavailable metadata is terminal across repeated frames");
 // Real publication pump sorts before the production filter-index generator.
 view._sortColumn=1; view._sortAscending=true; strcpy_s(view.FilterBuffer(),32,"a");
 std::promise<TargetResult<ProcessRecords>> result; view._localFuture=result.get_future();
 result.set_value({TargetToken::Capture(),{high,low},true}); view.PollAsyncResults();
 auto rows=view.BuildVisibleIndices();
 if(rows.size()!=1 || rows[0]!=0 || view._processes[rows[0]]->Id!=1) throw std::runtime_error("process publication sorts before filtered indices");
 if(MetadataWorkers().Pending()) throw std::runtime_error("cached/frozen process sort metadata must not schedule OS jobs");
 std::promise<TargetResult<std::vector<ProcessInfoNet>>> exceptional;
 view._remoteFuture=exceptional.get_future(); view._remoteFetchPending=true;
 exceptional.set_exception(std::make_exception_ptr(std::runtime_error("fixture remote failure"))); view.PollAsyncResults();
 if(view._remoteFetchPending || view._processes.size()!=2) throw std::runtime_error("exceptional process result must drain and preserve cached rows");
 SetDesktopRemoteMode(true);
 // Closed property and retired-property futures must drain from the view pump.
 auto props=std::make_shared<ProcessProperties>("closed",low); props->WindowOpen=false;
 std::promise<TargetResult<std::vector<ProcessProperties::HandleEntry>>> handles; props->_handleFuture=handles.get_future(); props->_handleRefreshPending=true;
 view._processProperties[low->Key]=props; handles.set_value({TargetToken::Capture(),{{}},true}); view.PollAsyncResults();
 if(!view._processProperties.empty() || props->HasPendingAsync()) throw std::runtime_error("closed child must drain without tab rendering");
  auto dead=std::make_shared<WinSys::ProcessInfo>(); dead->Key={99,99}; dead->Id=99;
 view.GetProcessInfoEx(dead.get()); auto closedDead=std::make_shared<ProcessProperties>("dead",dead); closedDead->WindowOpen=false;
 view._processProperties[dead->Key]=closedDead; view.PollAsyncResults();
 if(view._processesEx.count(dead->Key)) throw std::runtime_error("metadata owned only by closed dead-process windows must be released");
 auto retired=std::make_shared<ProcessProperties>("retired",high);
 std::promise<TargetResult<std::vector<ProcessProperties::HandleEntry>>> old; retired->_handleFuture=old.get_future(); retired->_handleRefreshPending=true;
 view._processProperties[high->Key]=retired;
 auto analysis=std::make_shared<ProcessesView::ProcessSecurityWindow>("retired-analysis",high);
 analysis->View.SetTargetPid(high->Id);
 std::promise<std::vector<ProcessSecurityView::UnbackedMemEntry>> scan;
 analysis->View._unbackedFuture=scan.get_future(); analysis->View._unbackedScanning=true;
 analysis->View._unbackedGeneration=analysis->View._generation;
 view._processSecurityWindows[high->Key]=analysis;
 AdvanceDesktopEpoch(); view.ResetForTargetChange(); old.set_value({TargetToken::Capture(),{{}},true}); scan.set_value({{}}); view.PollAsyncResults();
 if(!view._retiredSecurityWindows.empty() || !analysis->View._unbackedMem.empty() || analysis->View.HasPendingAsync()) throw std::runtime_error("retired analysis must drain and discard stale evidence");
 if(!view._retiredProperties.empty() || !retired->GetHandles().empty()) throw std::runtime_error("retired child must drain and discard stale results");
}
