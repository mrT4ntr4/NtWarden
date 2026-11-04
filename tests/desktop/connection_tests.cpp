#include "pch.h"
#include <future>
#include <stdexcept>
#include "ViewResult.h"
void AdvanceDesktopEpoch();
void ConnectionChecks() {
 std::promise<TargetResult<SysInfoNet>> completed;
 auto future=completed.get_future(); bool pending=true;
 auto generation=RemoteClient::GetSessionGeneration(); auto tracked=generation; int syncCalls=0,published=55;
 SysInfoNet info{}; info.BuildNumber=99;
 // Simulate Connect completing immediately after the first reset check. This
 // pump is invoked without BuildTabs/rendering, as in the fully hidden loop.
 auto sync=[&] { ++syncCalls; if(tracked!=RemoteClient::GetSessionGeneration()) { tracked=RemoteClient::GetSessionGeneration(); published=0; } if(syncCalls==1) { AdvanceDesktopEpoch(); completed.set_value({TargetToken::Capture(),info,true}); } };
 auto state=PumpTargetCompletion(future,pending,sync,[&](const SysInfoNet& value) {
  if(tracked!=RemoteClient::GetSessionGeneration() || published!=0) throw std::runtime_error("connect publication must follow current target reset in hidden pump");
  published=value.BuildNumber;
 },"fixture connection");
 if(state!=TargetCompletion::Published || pending || future.valid() || published!=99) throw std::runtime_error("hidden connection completion must publish and drain without a frame");
 std::promise<TargetResult<SysInfoNet>> stale; future=stale.get_future(); pending=true;
 auto old=TargetToken::Capture(); AdvanceDesktopEpoch(); stale.set_value({old,info,true});
 state=PumpTargetCompletion(future,pending,[&] { if(tracked!=RemoteClient::GetSessionGeneration()) { tracked=RemoteClient::GetSessionGeneration(); published=0; } },[&](const auto&) { published=999; },"fixture stale connection");
 if(state!=TargetCompletion::Discarded || pending || published!=0) throw std::runtime_error("stale hidden connect result must drain after reset without publication");
}
