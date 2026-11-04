#include "pch.h"
#include <stdexcept>
#include <future>
#include <deque>
#define private public
#include "MiniFilterView.h"
#undef private

static std::string clickedFilter;
namespace ImGui {
 bool FixtureSelectFilter(const char* label, bool, ImGuiSelectableFlags) { return clickedFilter == label; }
}
#define Selectable FixtureSelectFilter
#include "../../NtWarden/MiniFilterView.cpp"
#undef Selectable

void SetDesktopRequestSuccess(bool);
static bool instanceSuccess;
std::vector<MiniFilterNet> RemoteClient::GetMiniFilters() { return {}; }
std::vector<FilterInstanceNet> RemoteClient::GetFilterInstances(const std::string&) {
 SetDesktopRequestSuccess(instanceSuccess);
 if (!instanceSuccess) return {};
 FilterInstanceNet value{};
 strcpy_s(value.InstanceName, "instance-A"); strcpy_s(value.VolumeName, "volume-A");
 return {value};
}

void MiniFilterChecks() {
 MiniFilterView view;
 view._filters = {{L"A", L"100", 0, 1}, {L"B", L"200", 0, 1}};
 view._needsRefresh = false;
 if (view._filters.size() != 2) throw std::runtime_error("minifilter fixture requires two filters");
 ImGui::CreateContext();
 auto& io = ImGui::GetIO(); io.DisplaySize = {1024, 768}; io.DeltaTime = 1.f / 60;
 io.IniFilename = nullptr;
 unsigned char* pixels{}; int width{}, height{};
 io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
 if (!pixels || width <= 0 || height <= 0) { ImGui::DestroyContext(); throw std::runtime_error("minifilter fixture font setup failed"); }
 auto click = [&](const char* name, bool success) {
  clickedFilter = name; instanceSuccess = success;
  ImGui::NewFrame(); ImGui::SetNextWindowSize({1000, 700}); ImGui::Begin("fixture");
  view.BuildWindow(); ImGui::End(); ImGui::Render();
  if(view._refreshFuture.valid()) { view._refreshFuture.wait(); view.PollAsyncResults(); }
 };
 try {
  click("A", true);
  if (view._selectedFilterName != L"A" || view._instances.size() != 1 || view._instances.front().InstanceName != L"instance-A")
   throw std::runtime_error("minifilter fixture must successfully select and populate A");
  click("A", false);
  if (view._instances.size() != 1 || view._instances.front().InstanceName != L"instance-A")
   throw std::runtime_error("failed refresh of selected filter A must retain A instances");
  click("B", false);
  if (view._selectedFilterName != L"B" || !view._instances.empty())
   throw std::runtime_error("failed selection of filter B must never display A instances");
 } catch (...) { ImGui::DestroyContext(); throw; }
 ImGui::DestroyContext();
}
