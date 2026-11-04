#pragma once
#include <windows.h>
#include <chrono>
#include <algorithm>

// Shared by the message loop and workers; the event owns no UI resources.
inline HANDLE UiWakeEvent() {
 struct Event { HANDLE Value = ::CreateEvent(nullptr, FALSE, FALSE, nullptr); ~Event() { if (Value) ::CloseHandle(Value); } };
 static Event event; return event.Value;
}
inline void WakeUi() { if (auto event = UiWakeEvent()) ::SetEvent(event); }
class UiDeadline {
public:
 using Clock = std::chrono::steady_clock;
 bool Take(Clock::time_point now, Clock::duration interval) {
  if (_next != Clock::time_point{} && now < _next) return false;
  _next = now + interval; return true; // skip missed ticks after suspension
 }
 void Reset() { _next = {}; }
private:
 Clock::time_point _next{};
};
namespace RenderPolicy {
 inline bool IsInteractionMessage(UINT message) { return (message>=WM_MOUSEFIRST && message<=WM_MOUSELAST) || (message>=WM_KEYFIRST && message<=WM_KEYLAST) || message==WM_INPUT; }
 inline std::chrono::microseconds FrameInterval(bool vm, bool active) { return vm ? (active ? std::chrono::microseconds(33333) : std::chrono::microseconds(200000)) : std::chrono::microseconds(16667); }
 // Extracted from the main loop: wake handling and frame deadlines are tested together.
 class FrameSchedule {
 public:
  using Clock=UiDeadline::Clock;
  void NotifyWake(Clock::time_point now,bool input) { if(input) { _lastInput=now; _hasInput=true; } }
  bool Active(Clock::time_point now,bool held) const { return held || (_hasInput && now-_lastInput<std::chrono::seconds(1)); }
  Clock::time_point Deadline(bool vm,bool active) const { return _hasFrame ? _lastFrame+FrameInterval(vm,active) : Clock::time_point{}; }
  bool Due(Clock::time_point now,bool vm,bool held) const { return now>=Deadline(vm,Active(now,held)); }
  void Submitted(Clock::time_point now) { _lastFrame=now; _hasFrame=true; }
 private:
  Clock::time_point _lastFrame{},_lastInput{};
  bool _hasInput=false,_hasFrame=false;
 };
 inline bool SubmitMain(bool visible, bool occluded) { return visible && !occluded; }
 inline bool AnyVisible(bool main, bool overlay) { return main || overlay; }
 struct WindowSize { int Width, Height, MinWidth, MinHeight; };
 inline WindowSize FitWindow(int width, int height) {
  width=(std::max)(1,width); height=(std::max)(1,height);
  return { (std::min)(1523,width), (std::min)(1049,height), (std::min)(1200,width), (std::min)(760,height) };
 }
}

// The same checked resource transaction is used by D3D and deterministic tests.
template<typename GetBuffer,typename CreateTarget,typename ReleaseBuffer>
HRESULT CheckedRenderTarget(GetBuffer getBuffer,CreateTarget createTarget,ReleaseBuffer releaseBuffer) {
 auto result=getBuffer(); if(FAILED(result)) return result;
 result=createTarget(); releaseBuffer(); return result;
}

template<typename Unbind,typename ReleaseTarget,typename Resize,typename CreateTarget>
HRESULT ResizeRenderTarget(Unbind unbind,ReleaseTarget releaseTarget,Resize resize,CreateTarget createTarget) {
 unbind(); releaseTarget(); auto result=resize(); return FAILED(result) ? result : createTarget();
}
