#pragma once
#include "imgui.h"

inline void CompleteImGuiPlatformFrame(bool viewports) {
 // Disabled frames still owe ImGui its platform-frame bookkeeping.
 ImGui::UpdatePlatformWindows();
 if(viewports) ImGui::RenderPlatformWindowsDefault();
}
