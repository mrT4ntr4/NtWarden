#include "pch.h"
#include "ActiveConnectionTracker.h"
#include <iostream>
#include <stdexcept>
#include "../../NtWarden/UiWork.h"
#include "../../NtWarden/RenderPolicy.h"
#include <condition_variable>
#include "../../WinSys/ProcessInfo.cpp"
#include "../../NtWarden/ProcessSnapshot.h"
#include "../../NtWarden/LogBuffer.h"
#include "../../NtWarden/CompletedCache.h"
#include "../../NtWarden/RotatingLogFile.h"
static void Check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
static std::vector<MIB_TCPROW_OWNER_MODULE> tcp4;
static std::vector<MIB_TCP6ROW_OWNER_MODULE> tcp6;
static bool fail6;
static DWORD WINAPI Tables(PVOID p, PDWORD bytes, BOOL, ULONG family, TCP_TABLE_CLASS, ULONG) {
 if (family == AF_INET6 && fail6) return ERROR_ACCESS_DENIED;
 auto n = family == AF_INET ? tcp4.size() : tcp6.size();
 auto stride = family == AF_INET ? sizeof(MIB_TCPROW_OWNER_MODULE) : sizeof(MIB_TCP6ROW_OWNER_MODULE);
 auto offset = family == AF_INET ? FIELD_OFFSET(MIB_TCPTABLE_OWNER_MODULE, table) : FIELD_OFFSET(MIB_TCP6TABLE_OWNER_MODULE, table);
 auto required = static_cast<DWORD>(offset + n * stride);
 if (*bytes < required) { *bytes = required; return ERROR_INSUFFICIENT_BUFFER; }
 *static_cast<DWORD*>(p) = static_cast<DWORD>(n);
 if (n) memcpy(static_cast<BYTE*>(p) + offset, family == AF_INET ? static_cast<const void*>(tcp4.data()) : static_cast<const void*>(tcp6.data()), n * stride);
 return NO_ERROR;
}
static DWORD WINAPI Owner4(PMIB_TCPROW_OWNER_MODULE, TCPIP_OWNER_MODULE_INFO_CLASS, PVOID, PDWORD) { return ERROR_ACCESS_DENIED; }
static DWORD WINAPI Owner6(PMIB_TCP6ROW_OWNER_MODULE, TCPIP_OWNER_MODULE_INFO_CLASS, PVOID, PDWORD) { return ERROR_ACCESS_DENIED; }
#define GetExtendedTcpTable Tables
#define GetOwnerModuleFromTcpEntry Owner4
#define GetOwnerModuleFromTcp6Entry Owner6
#include "../../WinSys/ActiveConnectionTracker.cpp"
#undef GetExtendedTcpTable
static MIB_TCPROW_OWNER_MODULE Row(DWORD remote, LONGLONG created = 10) { MIB_TCPROW_OWNER_MODULE r{}; r.dwOwningPid=42; r.dwLocalAddr=1; r.dwLocalPort=80; r.dwRemoteAddr=remote; r.dwRemotePort=443; r.liCreateTimestamp.QuadPart=created; r.dwState=MIB_TCP_STATE_ESTAB; return r; }
static void FrameWakeChecks() {
 using namespace std::chrono_literals;
 auto start=UiDeadline::Clock::time_point{}+1s;
 for(bool input:{true,false}) {
  RenderPolicy::FrameSchedule schedule; int frames=0;
  for(int millisecond=0;millisecond<1000;++millisecond) {
   auto time=start+std::chrono::milliseconds(millisecond);
   schedule.NotifyWake(time,input); // Dense input or completed metadata/log jobs.
   if(schedule.Due(time,true,false)) { ++frames; schedule.Submitted(time); }
  }
  Check(frames<=(input ? 31 : 5),input ? "dense input must retain interaction cap" : "dense completions must retain idle cap");
 }
 RenderPolicy::FrameSchedule transition; transition.Submitted(start);
 transition.NotifyWake(start+10ms,true);
 Check(!transition.Due(start+10ms,true,false) && transition.Due(start+34ms,true,false),"input adjusts interval from last submission without an unconditional frame");
}
static void ResizeOrderChecks() {
 bool bound=true,owned=true; std::vector<int> order;
 auto status=ResizeRenderTarget([&] {bound=false;order.push_back(1);},[&] {Check(!bound,"unbind before releasing the application RTV");owned=false;order.push_back(2);},
  [&] {Check(!bound && !owned,"resize owns no bound/application backbuffer references");order.push_back(3);return S_OK;},[&] {order.push_back(4);return S_OK;});
 Check(SUCCEEDED(status) && order==std::vector<int>{1,2,3,4},"production resize transaction order");
 int creates=0; status=ResizeRenderTarget([]{},[]{},[]{return E_FAIL;},[&] {++creates;return S_OK;});
 Check(FAILED(status) && creates==0,"failed resize must not create or use a target");
}
void ServiceProducerChecks();
int main() { try {
 FrameWakeChecks();
 ResizeOrderChecks();
 ServiceProducerChecks();
 WinSys::ActiveConnectionTracker t; t.SetTrackingFlags(WinSys::ConnectionType::Tcp | WinSys::ConnectionType::TcpV6);
 tcp4={Row(2),Row(3)}; Check(t.EnumConnections()==2, "fixture setup");
 tcp4={Row(2),Row(3),Row(4)}; t.EnumConnections();
 Check(t.GetNewConnections().size()==1, "remote endpoint identity must not merge");
 auto prior=t.GetConnections(); auto priorNew=t.GetNewConnections(); fail6=true; tcp4={Row(5)};
 Check(t.EnumConnections()<0, "failed requested table returns failure");
 Check(t.GetConnections()==prior && t.GetNewConnections().empty() && t.GetCloseConnections().empty(), "failed transaction preserves snapshot and deltas");
 fail6=false; tcp4.clear(); Check(t.EnumConnections()==0 && t.GetCloseConnections().size()==3, "successful empty removes previous rows");
 MIB_TCP6ROW_OWNER_MODULE a{}; a.dwOwningPid=42; a.ucLocalAddr[15]=1; a.ucRemoteAddr[15]=2; a.liCreateTimestamp.QuadPart=10;
 auto b=a; b.ucLocalAddr[15]=3; tcp6={a,b}; Check(t.EnumConnections()==2,"IPv6 setup");
 auto c=a; c.ucRemoteAddr[15]=4; tcp6={a,b,c}; t.EnumConnections(); Check(t.GetNewConnections().size()==1,"full IPv6 identity");
 auto old=t.GetConnections()[0]; tcp6[0].liCreateTimestamp.QuadPart=11; t.EnumConnections(); Check(t.GetNewConnections().size()==1 && t.GetCloseConnections().size()==1 && t.GetConnections()[0]!=old,"creation timestamp distinguishes lifetime reuse");
 WinSys::ActiveConnectionTracker emptyFirst; emptyFirst.SetTrackingFlags(WinSys::ConnectionType::Tcp); tcp4.clear(); emptyFirst.EnumConnections();
 tcp4={Row(9)}; emptyFirst.EnumConnections(); Check(emptyFirst.GetNewConnections().size()==1,"initial empty table still establishes baseline for additions");
 auto workerRow=std::make_shared<WinSys::ProcessInfo>(); workerRow->Id=42; workerRow->Key={10,42}; workerRow->CPU=1;
 auto published=CopyProcessRecords({workerRow}); workerRow->CPU=99;
 Check(published[0]->CPU==1,"published process records are isolated from worker mutation");
 ProcessPublication publication; publication.Apply(published); auto stable=publication.Current[0];
 auto updated=CopyProcessRecords({workerRow}); publication.Apply(updated);
 Check(publication.Current[0]==stable && stable->CPU==99 && publication.Added.empty(),"UI publication rebinds stable creation identity");
 workerRow->Key={11,42}; publication.Apply(CopyProcessRecords({workerRow}));
 Check(publication.Added.size()==1 && publication.Removed.size()==1 && publication.Current[0]!=stable,"PID reuse preserves exited lifetime");
 using namespace std::chrono_literals;
 UiDeadline sample; auto now=UiDeadline::Clock::time_point{}+1s;
 Check(sample.Take(now,1s),"initial sample"); Check(sample.Take(now+100s,1s),"resume sample");
 Check(!sample.Take(now+100s+10ms,1s),"large jump skips missed sample ticks");
 Check(RenderPolicy::FrameInterval(true,true)==std::chrono::microseconds(33333) && RenderPolicy::FrameInterval(true,false)==200ms,"VM interaction/idle cadence");
 Check(!RenderPolicy::SubmitMain(false,false) && !RenderPolicy::SubmitMain(true,true) && RenderPolicy::AnyVisible(false,true),"hidden main visible overlay policy");
 auto size=RenderPolicy::FitWindow(1024,728); Check(size.Width<=1024 && size.Height<=728 && size.MinWidth<=size.Width && size.MinHeight<=size.Height,"guest work area sizing");
 std::mutex gate; std::condition_variable cv; bool release=false; std::atomic<int> started=0;
 { UiWorkQueue q(2,3);
 struct ReleaseGate { std::mutex& Mutex; std::condition_variable& Ready; bool& Released; ~ReleaseGate() { {std::lock_guard lock(Mutex);Released=true;} Ready.notify_all(); } } releaseOnExit{gate,cv,release};
 auto block=[&] { ++started; std::unique_lock lock(gate); cv.wait(lock,[&]{return release;}); };
 Check(q.Submit(L"a",block) && q.Submit(L"b",block),"worker submission");
 auto startedBy=std::chrono::steady_clock::now()+2s;
 while(started.load()!=2) { Check(std::chrono::steady_clock::now()<startedBy,"workers start within fixture bound"); std::this_thread::yield(); }
 Check(q.Submit(L"c",[]{}) && !q.Submit(L"c",[]{}),"deduplicate pending");
 Check(q.Submit(L"d",[]{}) && q.Submit(L"e",[]{}) && !q.Submit(L"f",[]{}),"pending queue cap");
 {std::lock_guard lock(gate);release=true;} cv.notify_all(); q.Shutdown(); Check(q.Pending()==0,"owned workers join/drain before shutdown"); }
 LogBuffer logs;
 std::vector<std::thread> producers;
 for(int i=0;i<4;++i) producers.emplace_back([&,i] { for(int n=0;n<1000;++n) logs.Push(i%2,std::to_string(i)+":"+std::to_string(n)); });
 for(auto& producer:producers) producer.join();
 Check(logs.Pending()<=LogBuffer::BacklogLimit,"bounded concurrent log backlog");
 logs.Drain(); Check(logs.Dropped()>0,"dropped backlog diagnostic");
 for(int n=0;n<12000;++n) { logs.Push(n%2,std::to_string(n)); logs.Drain(); }
 Check(logs.History().size()==10000 && logs.History().back().Text=="11999","newest canonical log retention");
 auto priorSequence=uint64_t{}; for(const auto& entry:logs.History()) { Check(entry.Sequence>priorSequence,"concurrent chronology"); priorSequence=entry.Sequence; }
 logs.Clear(0); for(const auto& entry:logs.History()) Check(entry.Type==1,"typed clear preserves other chronology");
 auto logPath=std::filesystem::path("tests/performance/bin/rotation-fixture.log");
 Check(AppendRotatingLog(logPath,std::string(5*1024*1024,'x'),true),"batched log write");
 Check(std::filesystem::file_size(logPath)<=4*1024*1024 && std::filesystem::file_size(logPath.string()+".1")<=4*1024*1024,"bounded current and backup log files");
 Check(!AppendRotatingLog(logPath/"missing/file.log","message"),"file failure returns without throwing or dialogs");
 int createdTarget=0,releasedBuffer=0;
 Check(FAILED(CheckedRenderTarget([] {return E_FAIL;},[&] {++createdTarget;return S_OK;},[&] {++releasedBuffer;})) && createdTarget==0 && releasedBuffer==0,"failed backbuffer never used");
 Check(FAILED(CheckedRenderTarget([] {return S_OK;},[&] {++createdTarget;return E_FAIL;},[&] {++releasedBuffer;})) && createdTarget==1 && releasedBuffer==1,"failed target creation releases owned backbuffer");
 UiDeadline statusDeadline; int statusQueries=0;
 for(int frame=0;frame<600;++frame) if(statusDeadline.Take(now+std::chrono::milliseconds(frame*10),1s)) ++statusQueries;
 Check(statusQueries==6,"closed menu frames share throttled status cadence");
 ResetEvent(UiWakeEvent()); WakeUi(); Check(WaitForSingleObject(UiWakeEvent(),0)==WAIT_OBJECT_0,"async completion signals message-loop wake event");
 struct CacheEntry { bool Loading; uint64_t Age; };
 std::unordered_map<int,CacheEntry> cache;
 for(int n=0;n<512;++n) cache.emplace(n,CacheEntry{true,static_cast<uint64_t>(n)});
 auto loading=[](const auto& entry){return entry.Loading;}; auto age=[](const auto& entry){return entry.Age;};
 Check(!ReserveCompletedCacheEntry(cache,512,loading,age) && cache.size()==512,"loading icon cache entries stay pinned at cap");
 cache[7].Loading=false; Check(ReserveCompletedCacheEntry(cache,512,loading,age) && !cache.count(7) && cache.size()==511,"only completed icon cache work is evictable");
 Check(RenderPolicy::IsInteractionMessage(WM_MOUSEMOVE) && RenderPolicy::IsInteractionMessage(WM_KEYDOWN) && !RenderPolicy::IsInteractionMessage(WM_TIMER),"input on every native viewport selects interaction pacing");
 std::cout<<"performance fixtures passed\n"; return 0;
 } catch(const std::exception& e) { std::cerr<<"FAIL: "<<e.what()<<'\n'; return 1; } }
