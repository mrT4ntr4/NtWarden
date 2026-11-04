#include "imgui.h"
#include "imgui_internal.h"
#include "ImGuiFrame.h"
#include <initializer_list>
#include <iostream>
#include <stdexcept>
#include <string>

#ifdef NDEBUG
#error Viewport lifecycle regression requires ImGui assertions to stay enabled
#endif

namespace {
 int renderedWindows;
 bool frameViewports;

 // Headless platform callbacks: real ImGui owns window/viewport lifecycle;
 // these stand in only for OS windows and the renderer, with no HWND or D3D.
 struct HeadlessPlatform {
  HeadlessPlatform() {
   ImGui::CreateContext();
   auto& io=ImGui::GetIO();
   io.IniFilename=nullptr;
   io.DisplaySize=ImVec2(640,480);
   io.DeltaTime=1.0f/60;
   io.BackendFlags|=ImGuiBackendFlags_PlatformHasViewports | ImGuiBackendFlags_RendererHasViewports;
   io.ConfigViewportsNoAutoMerge=true;
   unsigned char* pixels; int width,height;
   io.Fonts->GetTexDataAsRGBA32(&pixels,&width,&height);
   auto& platform=ImGui::GetPlatformIO();
   platform.Platform_CreateWindow=[](ImGuiViewport* viewport) { viewport->PlatformHandle=viewport; };
   platform.Platform_DestroyWindow=[](ImGuiViewport* viewport) { viewport->PlatformHandle=nullptr; };
   platform.Platform_GetWindowPos=[](ImGuiViewport* viewport) { return viewport->Pos; };
   platform.Platform_SetWindowPos=[](ImGuiViewport*,ImVec2) {};
   platform.Platform_GetWindowSize=[](ImGuiViewport* viewport) { return viewport->Size; };
   platform.Platform_SetWindowSize=[](ImGuiViewport*,ImVec2) {};
   platform.Platform_ShowWindow=[](ImGuiViewport*) {};
   platform.Platform_SetWindowTitle=[](ImGuiViewport*,const char*) {};
   platform.Renderer_RenderWindow=[](ImGuiViewport*,void*) {
    if(!frameViewports) throw std::runtime_error("disabled frame rendered an extra viewport");
    ++renderedWindows;
   };
   ImGuiPlatformMonitor monitor;
   monitor.MainPos=monitor.WorkPos=ImVec2(0,0);
   monitor.MainSize=monitor.WorkSize=ImVec2(1920,1080);
   platform.Monitors.push_back(monitor);
   ImGui::GetMainViewport()->PlatformHandle=ImGui::GetMainViewport();
  }
  ~HeadlessPlatform() { ImGui::DestroyContext(); }
 };

 void CheckTransitions(const char* name,std::initializer_list<bool> modes) {
  HeadlessPlatform platform;
  renderedWindows=0;
  for(bool viewports:modes) {
   frameViewports=viewports;
   auto& io=ImGui::GetIO();
   if(viewports) io.ConfigFlags|=ImGuiConfigFlags_ViewportsEnable;
   else io.ConfigFlags&=~ImGuiConfigFlags_ViewportsEnable;
   ImGui::NewFrame();
   // An ImGui window outside the main viewport exercises platform rendering
   // without creating or showing any actual native window.
   ImGui::SetNextWindowPos(ImVec2(900,100));
   ImGui::SetNextWindowSize(ImVec2(100,100));
   ImGui::Begin("headless viewport fixture");
   ImGui::TextUnformatted("fixture");
   ImGui::End();
   ImGui::Render();
   CompleteImGuiPlatformFrame(viewports);
   const auto& context=*ImGui::GetCurrentContext();
   // Detect the actual imbalance before the next NewFrame() would assert.
   // ImGui's assertions remain enabled, and no internal counters are changed.
   if(context.FrameCountPlatformEnded!=context.FrameCount)
    throw std::runtime_error(std::string(name)+": platform bookkeeping mismatch: submitted frame="+
     std::to_string(context.FrameCount)+", completed platform frame="+std::to_string(context.FrameCountPlatformEnded));
  }
  if(renderedWindows==0) throw std::runtime_error(std::string(name)+": fixture never rendered an enabled extra viewport");
  std::cout << "PASS " << name << "\n";
 }
}

void ViewportLifecycleChecks() {
 int failures=0;
 auto check=[&](const char* name,std::initializer_list<bool> modes) {
  try { CheckTransitions(name,modes); }
  catch(const std::exception& error) { ++failures; std::cerr << "FAIL " << error.what() << "\n"; }
 };
 check("enabled-disabled-enabled",{true,true,false,false,false,true,true});
 // Keep disabled for several frames before enabling: this also avoids ImGui's
 // separate prohibition on turning viewports on exactly at startup frame 1.
 check("initially-disabled-enabled",{false,false,false,true,true});
 check("repeated-viewport-transitions",{true,true,false,false,true,false,true,false,false,true});
 if(failures) throw std::runtime_error("viewport lifecycle regression failed");
}
