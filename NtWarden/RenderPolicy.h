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
