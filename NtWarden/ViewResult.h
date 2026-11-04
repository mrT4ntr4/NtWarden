#pragma once
#include "TargetToken.h"
#include "LoggerView.h"
#include <future>
#include <exception>
// A failed owned refresh must drain just like an unsuccessful native response.
template<typename T> TargetResult<T> ConsumeViewResult(std::future<TargetResult<T>>& future,const char* view) {
 try { return future.get(); }
 catch(const std::exception& error) { LoggerView::AddLog(LoggerView::UserModeLog,"%s refresh failed: %s",view,error.what()); }
 catch(...) { LoggerView::AddLog(LoggerView::UserModeLog,"%s refresh failed",view); }
 return {};
}

enum class TargetCompletion { Pending,Discarded,Published };
// The caller supplies the UI target-reset boundary and publication action; this
// pump does not depend on a visible frame or any native window.
template<typename T,typename SyncTarget,typename Publish>
TargetCompletion PumpTargetCompletion(std::future<TargetResult<T>>& future,bool& pending,SyncTarget syncTarget,Publish publish,const char* name) {
 syncTarget();
 if(!pending || !future.valid() || future.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready) return TargetCompletion::Pending;
 pending=false;
 auto result=ConsumeViewResult(future,name);
 // Connect may advance the epoch between the first reset check and readiness.
 syncTarget();
 if(!result.CanPublish()) return TargetCompletion::Discarded;
 publish(result.Value); return TargetCompletion::Published;
}
