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
