#include "pch.h"
#include "TabManager.h"
#include "Globals.h"
#include "ImGuiExt.h"
#include "imgui_internal.h"
#include "LoggerView.h"
#include "DriverHelper.h"
#include "RemoteClient.h"
#include "Callbacks.h"
#include "ProcessInfoEx.h"

#include "SecurityHelper.h"
#include "PerformanceView.h"
#include "Utils.h"
#include <format>
#include <wincodec.h>
#include <WICTextureLoader.h>

extern ID3D11Device* g_pd3dDevice;

using namespace ImGui;
bool driver_check = true;

namespace {
	CStringA FormatProtocolVersion(USHORT version) {
		CStringA text;
		text.Format("%u.%u", (version >> 8) & 0xFF, version & 0xFF);
		return text;
	}

	std::string FormatRemoteWindowsVersion(const SysInfoNet& sysInfo) {
		auto build = std::format("{}.{}.{}.{}", sysInfo.MajorVersion, sysInfo.MinorVersion, sysInfo.BuildNumber, sysInfo.Revision);
		if (sysInfo.ProductName[0] != '\0' && sysInfo.DisplayVersion[0] != '\0')
			return std::format("{} {} (build {})", sysInfo.ProductName, sysInfo.DisplayVersion, build);
		if (sysInfo.ProductName[0] != '\0')
			return std::format("{} (build {})", sysInfo.ProductName, build);
		if (sysInfo.DisplayVersion[0] != '\0')
			return std::format("{} (build {})", sysInfo.DisplayVersion, build);
		return build;
	}

	void RenderRemoteUnavailable(const char* feature, const char* detail = nullptr) {
		ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Remote: %s", RemoteClient::GetConnectedAddress());
		ImGui::Separator();
		ImGui::TextWrapped("%s is not available over the current remote protocol.", feature);
		if (detail && detail[0] != '\0')
			ImGui::TextDisabled("%s", detail);
		ImGui::TextDisabled("Local machine data is hidden while a remote client is connected.");
	}
}

void TabManager::LogDriverFailure(const char* prefix) {
	auto error = Utils::WideToUtf8(DriverHelper::GetLastErrorText());
	LoggerView::AddLog(LoggerView::UserModeLog, "%s: %s", prefix, error.empty() ? "Unknown error" : error.c_str());
}

namespace {
 template<typename T> T* View(std::unique_ptr<T>& view) { if (!view) view=std::make_unique<T>(); return view.get(); }
}
void TabManager::SyncTarget() {
 auto target=TargetToken::Capture();
 if (_targetGeneration==target.Generation) return;
 _targetGeneration=target.Generation;
 Globals::Get().SetRemoteSysInfo({});
 if(_procView) _procView->ResetForTargetChange();
 if(_svcView) _svcView->ResetForTargetChange();
 if(_modView) _modView->ResetForTargetChange();
 if(_etwView) _etwView->ResetForTargetChange();
 if(_netView) _netView->ResetForTargetChange();
 if(_rootCertView) _rootCertView->ResetForTargetChange();
 if(_registryView) _registryView->ResetForTargetChange();
 if(_ndisView) _ndisView->ResetForTargetChange();
 if(_symbolView) _symbolView->ResetForTargetChange();
 if(_miniFilterView) _miniFilterView->ResetForTargetChange();
 if(_processObjectsView) _processObjectsView->ResetForTargetChange();
 if(_kernelMemoryView) _kernelMemoryView->ResetForTargetChange();
 if(_objectManagerView) _objectManagerView->ResetForTargetChange();
 if(_kernelTimersView) _kernelTimersView->ResetForTargetChange();
 if(_kernelHooksView) _kernelHooksView->ResetForTargetChange();
 if(_ipcView) _ipcView->ResetForTargetChange();
 if(_gdtIdtView) _gdtIdtView->ResetForTargetChange();
 if(_irpDispatchView) _irpDispatchView->ResetForTargetChange();
 if(_wfpView) _wfpView->ResetForTargetChange();
 if(_dseStatusView) _dseStatusView->ResetForTargetChange();
 if(_ciPolicyView) _ciPolicyView->ResetForTargetChange();
 if(_kernelIntegrityView) _kernelIntegrityView->ResetForTargetChange();
 if(_hypervisorHookView) _hypervisorHookView->ResetForTargetChange();
 if(_memoryView) _memoryView->ResetForTargetChange();
 Callbacks::ResetForTargetChange(); PerformanceView::ResetForTargetChange();
 _nextKernelLogSequence=_lastKernelLogSequenceSeen=0; _lastKernelLogPoll={}; _driver={}; InvalidateDriverStatus();
 driver_check=!target.Remote;
}
void TabManager::PollDriverStatus() {
 if (_driverFuture.valid() && _driverFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_driverFuture.get(); if(result.CanPublish() && result.Value.Revision==_driverRevision) { _driver=result.Value; _driverReady=true; } }
  catch(const std::exception& e) { LoggerView::AddLog(LoggerView::UserModeLog,"Driver status failed: %s",e.what()); }
 }
 if(RemoteClient::IsRemoteMode() || _driverFuture.valid() || !_driverDeadline.Take(UiDeadline::Clock::now(),std::chrono::seconds(1))) return;
 auto target=TargetToken::Capture(); auto revision=_driverRevision;
 _driverFuture=std::async(std::launch::async,[target,revision] {
  TargetResult<DriverStatus> result{target}; if(!target.IsCurrent()) return result;
  result.Value.Revision=revision; result.Value.Installed=DriverHelper::IsDriverInstalled(); result.Value.Loaded=DriverHelper::IsDriverLoaded();
  if(result.Value.Loaded) result.Value.Version=DriverHelper::GetVersion();
  result.Succeeded=true; WakeUi(); return result;
 });
}
void TabManager::PumpKernelLogs() {
 if(_kernelLogFuture.valid() && _kernelLogFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_kernelLogFuture.get(); if(result.CanPublish()) {
   if(result.Value.Next<_nextKernelLogSequence) _nextKernelLogSequence=0;
   else {
    for(auto& entry:result.Value.Entries) if(entry.Text[0] && (!entry.Sequence || entry.Sequence>_lastKernelLogSequenceSeen)) {
     LoggerView::AddLog(LoggerView::KernelModeLog,"%s",entry.Text); _lastKernelLogSequenceSeen=(std::max)(_lastKernelLogSequenceSeen,entry.Sequence);
    }
    _nextKernelLogSequence=result.Value.Next;
   }
  }} catch(const std::exception& e) { LoggerView::AddLog(LoggerView::UserModeLog,"Kernel log refresh failed: %s",e.what()); }
 }
 auto now=std::chrono::steady_clock::now();
 if(RemoteClient::IsRemoteMode() || !_driver.Loaded || _kernelLogFuture.valid() || (now-_lastKernelLogPoll)<std::chrono::milliseconds(250)) return;
 _lastKernelLogPoll=now;
 auto target=TargetToken::Capture(); auto sequence=_nextKernelLogSequence;
 _kernelLogFuture=std::async(std::launch::async,[target,sequence] {
  TargetResult<KernelLogs> result{target}; if(!target.IsCurrent()) return result;
  result.Succeeded=DriverHelper::QueryKernelLogs(sequence,result.Value.Entries,result.Value.Next); WakeUi(); return result;
 });
}
TabManager::TabManager() {
 _buildInfo=WindowsVersionDetector::Detect(); _elevated=SecurityHelper::IsRunningElevated();
 _procView=std::make_unique<ProcessesView>();
}
void TabManager::PollAsyncResults() {
 SyncTarget(); PollDriverStatus(); PumpKernelLogs();
 if(_procView) _procView->PollAsyncResults();
 if(_svcView) _svcView->PollAsyncResults();
 if(_netView) _netView->PollAsyncResults();
 if(_gdtIdtView) _gdtIdtView->PollAsyncResults();
 if(_wfpView) _wfpView->PollAsyncResults();
 if(_irpDispatchView) _irpDispatchView->PollAsyncResults();
 if(_kernelHooksView) _kernelHooksView->PollAsyncResults();
 if(_processObjectsView) _processObjectsView->PollAsyncResults();
 if(_symbolView) _symbolView->PollAsyncResults();
 if(_modView) _modView->PollByovdResult();
 if(_etwView) _etwView->PollAsyncResults();
 if(_ipcView) _ipcView->PollAsyncResults();
 if(_ndisView) _ndisView->PollAsyncResults();
 if(_rootCertView) _rootCertView->PollAsyncResults();
 if(_kernelMemoryView) _kernelMemoryView->PollAsyncResults();
 if(_kernelTimersView) _kernelTimersView->PollAsyncResults();
 if(_objectManagerView) _objectManagerView->PollAsyncResults();
 if(_miniFilterView) _miniFilterView->PollAsyncResults();
 if(_registryView) _registryView->PollAsyncResults();
 Callbacks::PollAsyncResults();
 if(_ciPolicyView) _ciPolicyView->PollAsyncResults();
 if(_dseStatusView) _dseStatusView->PollAsyncResults();
 if(_kernelIntegrityView) _kernelIntegrityView->PollAsyncResults();
 if(_hypervisorHookView) _hypervisorHookView->PollAsyncResults();
 PerformanceView::PollAsyncResults(); LoggerView::PollPending();
}
void TabManager::Shutdown() {
 // Destruction waits only here, while Globals/UI/D3D are still alive.
 _procView.reset(); _svcView.reset(); _modView.reset(); _etwView.reset(); _netView.reset(); _rootCertView.reset(); _registryView.reset(); _ndisView.reset(); _symbolView.reset(); _miniFilterView.reset(); _processObjectsView.reset(); _kernelMemoryView.reset(); _objectManagerView.reset(); _kernelTimersView.reset(); _kernelHooksView.reset(); _ipcView.reset(); _gdtIdtView.reset(); _irpDispatchView.reset(); _wfpView.reset(); _dseStatusView.reset(); _ciPolicyView.reset(); _kernelIntegrityView.reset(); _hypervisorHookView.reset(); _memoryView.reset(); _processSecurityView.reset();
 if(_remoteConnectFuture.valid()) _remoteConnectFuture.wait();
 if(_kernelLogFuture.valid()) _kernelLogFuture.wait();
 if(_driverFuture.valid()) _driverFuture.wait();
 Callbacks::Shutdown(); PerformanceView::Shutdown(); ProcessInfoEx::ShutdownWorkersAndIcons(); LoggerView::Shutdown();
}

bool TabManager::IsPerformanceOverlayEnabled() const {
	return _performanceOverlayEnabled;
}
bool TabManager::IsPerformanceOverlayVisible() const {
	if(!_performanceOverlayEnabled) return false;
	auto* window=ImGui::FindWindowByName("Performance Overlay");
	// Allow the first frame to create the dedicated viewport before visibility
	// can be queried. Thereafter, hidden/minimized native overlays do not submit.
	if(!window || !window->Viewport || window->Viewport==ImGui::GetMainViewport()) return true;
	auto* viewport=window->Viewport;
	auto hwnd=static_cast<HWND>(viewport->PlatformHandleRaw ? viewport->PlatformHandleRaw : viewport->PlatformHandle);
	return !hwnd || (::IsWindowVisible(hwnd) && !::IsIconic(hwnd));
}

void TabManager::BuildTabs() {
	SyncTarget();
	if (_remoteConnectPending && _remoteConnectFuture.valid() &&
		_remoteConnectFuture.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
		_remoteConnectPending=false;
		try {
			auto result=_remoteConnectFuture.get();
			if(result.CanPublish()) {
				Globals::Get().SetRemoteSysInfo(result.Value);
				Globals::Get().SetRemoteMode(true);
				Globals::Get().SetRemoteAddress(std::string(_remoteIP)+":"+std::to_string(_remotePort));
				LoggerView::AddLog(LoggerView::UserModeLog,"Connected to %s:%d",_remoteIP,_remotePort);
			} else LoggerView::AddLog(LoggerView::UserModeLog,"Remote connection/system information unavailable for %s:%d",_remoteIP,_remotePort);
		} catch(const std::exception& error) { LoggerView::AddLog(LoggerView::UserModeLog,"Remote connection failed: %s",error.what()); }
	}

	PollAsyncResults();

	static bool opt_fullscreen = true;
	static bool opt_padding = false;
	static ImGuiDockNodeFlags dockspace_flags = ImGuiDockNodeFlags_None;

	// We are using the ImGuiWindowFlags_NoDocking flag to make the parent window not dockable into,
	// because it would be confusing to have two docking targets within each others.
	ImGuiWindowFlags window_flags = ImGuiWindowFlags_NoDocking;
	const ImGuiViewport* viewport = ImGui::GetMainViewport();
	ImGui::SetNextWindowPos(viewport->WorkPos);
	ImGui::SetNextWindowSize(viewport->WorkSize);
	ImGui::SetNextWindowViewport(viewport->ID);
	ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
	ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
	window_flags |= ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove;
	window_flags |= ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus;

	// When using ImGuiDockNodeFlags_PassthruCentralNode, DockSpace() will render our background
	// and handle the pass-thru hole, so we ask Begin() to not render a background.
	if (dockspace_flags & ImGuiDockNodeFlags_PassthruCentralNode)
		window_flags |= ImGuiWindowFlags_NoBackground;

	// Important: note that we proceed even if Begin() returns false (aka window is collapsed).
	// This is because we want to keep our DockSpace() active. If a DockSpace() is inactive,
	// all active windows docked into it will lose their parent and become undocked.
	// We cannot preserve the docking relationship between an active window and an inactive docking, otherwise
	// any change of dockspace/settings would lead to windows being stuck in limbo and never being visible.
	if (!opt_padding)
		ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));

	ImGui::Begin("NtWardenDockSpace", nullptr, window_flags);
	if (!opt_padding)
		ImGui::PopStyleVar();

	if (opt_fullscreen)
		ImGui::PopStyleVar(2);

	// Submit the DockSpace
	ImGuiIO& io = ImGui::GetIO();
	if (io.ConfigFlags & ImGuiConfigFlags_DockingEnable)
	{
		ImGuiID dockspace_id = ImGui::GetID("NtWardenDockSpace");
		ImGui::DockSpace(dockspace_id, ImVec2(0.0f, 0.0f), dockspace_flags);

		static auto first_time = true;
		if (first_time)
		{
			first_time = false;

			ImGui::DockBuilderRemoveNode(dockspace_id); // clear any previous layout
			ImGui::DockBuilderAddNode(dockspace_id, dockspace_flags | ImGuiDockNodeFlags_DockSpace);
			ImGui::DockBuilderSetNodeSize(dockspace_id, viewport->Size);

			auto dock_id_down = ImGui::DockBuilderSplitNode(dockspace_id, ImGuiDir_Down, 0.28f, nullptr, &dockspace_id);
			auto dock_id_perf = ImGui::DockBuilderSplitNode(dock_id_down, ImGuiDir_Right, 0.36f, nullptr, &dock_id_down);

			ImGui::DockBuilderDockWindow("Explorer", dockspace_id);
			ImGui::DockBuilderDockWindow("Logger", dock_id_down);
			ImGui::DockBuilderDockWindow("Performance", dock_id_perf);
			if (auto node = ImGui::DockBuilderGetNode(dockspace_id))
				node->LocalFlags |= ImGuiDockNodeFlags_NoTabBar;
			ImGui::DockBuilderFinish(dockspace_id);

		}
	}

	if (::IsWindowVisible(Globals::Get().GetMainHwnd()) && !::IsIconic(Globals::Get().GetMainHwnd())) {
	BuildMainMenu();
	//Enable following code to make Processes window TOPMOST
	//ImGuiWindowClass topmost;
	//topmost.ClassId = ImHashStr("TopMost");
	//topmost.ViewportFlagsOverrideSet = ImGuiViewportFlags_TopMost;
	//ImGui::SetNextWindowClass(&topmost);
	ImGui::SetNextWindowBgAlpha(0.6f);
	ImGui::SetNextWindowSizeConstraints(ImVec2(860, 520), ImVec2(FLT_MAX, FLT_MAX));

	BuildMainModeWindow();

	ImGui::SetNextWindowSizeConstraints(ImVec2(320, 180), ImVec2(FLT_MAX, FLT_MAX));
	if (ImGui::Begin("Logger")) {
		LoggerView::RenderLogWindow();
	}
	ImGui::End();

	}
	if (_performanceOverlayEnabled) {
		BuildPerformanceOverlay();
	}
	else {
		ImGui::SetNextWindowBgAlpha(0.6f);
		ImGui::SetNextWindowSizeConstraints(ImVec2(520, 240), ImVec2(FLT_MAX, FLT_MAX));
		if (ImGui::Begin("Performance")) {
			PerformanceView::RenderPerfWindow(false);
		}
		ImGui::End();
	}

	static auto first_time = true;
	if (first_time)
	{
		first_time = false;
		ImGui::SetWindowFocus("System Details");
	}
	//End of Dockspace
	ImGui::End();
}

void TabManager::BuildPerformanceOverlay() {
	ImGuiWindowClass topmost;
	topmost.ClassId = ImHashStr("PerformanceOverlayClass");
	topmost.ParentViewportId = 0;
	topmost.ViewportFlagsOverrideSet = ImGuiViewportFlags_TopMost | ImGuiViewportFlags_NoTaskBarIcon | ImGuiViewportFlags_NoAutoMerge;
	ImGui::SetNextWindowClass(&topmost);

	const auto* viewport = ImGui::GetMainViewport();
	ImGui::SetNextWindowBgAlpha(_performanceOverlayAlpha);
	ImGui::SetNextWindowPos(ImVec2(viewport->WorkPos.x + viewport->WorkSize.x - 560.0f, viewport->WorkPos.y + 48.0f), ImGuiCond_FirstUseEver);
	ImGui::SetNextWindowSize(_performanceOverlayCompact ? ImVec2(540.0f, 250.0f) : ImVec2(620.0f, 320.0f), ImGuiCond_FirstUseEver);
	ImGui::SetNextWindowSizeConstraints(ImVec2(460.0f, 210.0f), ImVec2(900.0f, 520.0f));

	ImGuiWindowFlags flags = ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoSavedSettings;
	if (ImGui::Begin("Performance Overlay", &_performanceOverlayEnabled, flags)) {
		PerformanceView::RenderPerfWindow(_performanceOverlayCompact);
		if (ImGui::BeginPopupContextWindow("##PerformanceOverlayContext", ImGuiPopupFlags_MouseButtonRight | ImGuiPopupFlags_NoOpenOverItems)) {
			ImGui::Checkbox("Compact Overlay", &_performanceOverlayCompact);
			ImGui::SliderFloat("Transparency", &_performanceOverlayAlpha, 0.15f, 0.85f, "%.2f");
			ImGui::Separator();
			if (ImGui::MenuItem("Show Main Window")) {
				auto hwnd = Globals::Get().GetMainHwnd();
				::ShowWindow(hwnd, SW_RESTORE);
				::ShowWindow(hwnd, SW_SHOW);
				::SetForegroundWindow(hwnd);
			}
			if (ImGui::MenuItem("Exit NtWarden"))
				::PostQuitMessage(0);
			ImGui::Separator();
			if (ImGui::MenuItem("Disable Overlay"))
				_performanceOverlayEnabled = false;
			ImGui::EndPopup();
		}
	}
	ImGui::End();
	if (!_performanceOverlayEnabled && !::IsWindowVisible(Globals::Get().GetMainHwnd())) ::ShowWindow(Globals::Get().GetMainHwnd(),SW_RESTORE);
}

void TabManager::BuildMainModeWindow() {
	ImGui::SetNextWindowBgAlpha(0.6f);
	if (ImGui::Begin("Explorer")) {
		if (ImGui::BeginTabBar("ModeTabBar")) {
			if (ImGui::BeginTabItem("User Mode")) {
				_showingKernelMode = false;
				BuildUserModeContent();
				ImGui::EndTabItem();
			}
			if (ImGui::BeginTabItem("Kernel Mode")) {
				_showingKernelMode = true;
				BuildKernelModeContent();
				ImGui::EndTabItem();
			}
			ImGui::EndTabBar();
		}
	}
	ImGui::End();
}

	void TabManager::BuildUserModeContent() {
	std::string version;
	if (RemoteClient::IsRemoteMode()) {
		auto sysInfo = Globals::Get().GetRemoteSysInfo();
		version = FormatRemoteWindowsVersion(sysInfo);
	}
	else {
		auto versionText = _buildInfo.VersionString();
		version = Utils::WideToUtf8(versionText.c_str());
	}

	if (ImGui::Button("Refresh##CurrentUserTab")) {
		RefreshCurrentTab();
	}
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	if (RemoteClient::IsRemoteMode()) {
		ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Remote: %s", RemoteClient::GetConnectedAddress());
		ImGui::SameLine();
		ImGui::AlignTextToFramePadding();
		ImGui::TextDisabled("|");
		ImGui::SameLine();
		ImGui::AlignTextToFramePadding();
	}
	ImGui::Text("Windows: %s", version.c_str());
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	ImGui::TextDisabled("|");
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	if (RemoteClient::IsRemoteMode())
		ImGui::Text("KWinSys: Remote session");
	else
		ImGui::Text("KWinSys: %s", _driver.Loaded ? "Loaded" : "Not loaded");
	ImGui::SameLine();
	ImGui::TextDisabled("|");
	ImGui::Separator();
	if (ImGui::BeginTabBar("UserModeTabBar")) {
		if (ImGui::BeginTabItem("Processes")) {
			_activeUserTab = "Processes";
			View(_procView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Services")) {
			_activeUserTab = "Services";
			View(_svcView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Network")) {
			_activeUserTab = "Network";
				if (ImGui::BeginTabBar("NetworkTab")) {
					if (ImGui::BeginTabItem("Connections")) {
						_activeUserNetworkTab = "Connections";
						View(_netView)->BuildWindow();
						ImGui::EndTabItem();
					}
if (ImGui::BeginTabItem("Root Certificates")) {
						_activeUserNetworkTab = "Root Certificates";
						View(_rootCertView)->BuildWindow();
						ImGui::EndTabItem();
					}
					if (ImGui::BeginTabItem("NDIS")) {
						_activeUserNetworkTab = "NDIS";
						View(_ndisView)->BuildWindow();
						ImGui::EndTabItem();
					}
				ImGui::EndTabBar();
			}
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("ETW")) {
			_activeUserTab = "ETW";
			View(_etwView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("IPC")) {
			_activeUserTab = "IPC";
			View(_ipcView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Object Manager")) {
			_activeUserTab = "Object Manager";
			View(_objectManagerView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Registry")) {
			_activeUserTab = "Registry";
			View(_registryView)->BuildWindow();
			ImGui::EndTabItem();
		}
if (ImGui::BeginTabItem("Symbols")) {
			_activeUserTab = "Symbols";
			View(_symbolView)->BuildWindow(SymbolScope::User);
			ImGui::EndTabItem();
		}
		ImGui::EndTabBar();
	}
}

void TabManager::BuildKernelModeContent() {
	if (driver_check && _driverReady && !RemoteClient::IsRemoteMode()) {
		if (_driver.Installed) {
			if (DriverHelper::LoadDriver()) {
				if (DriverHelper::VerifyLoadedDriverVersion())
					LoggerView::AddLog(LoggerView::UserModeLog, "Kernel driver loaded and version verified");
				else
					LogDriverFailure("Kernel driver loaded, but verification failed");
			}
		}
		else if (_elevated) {
			LoggerView::AddLog(LoggerView::UserModeLog, "Driver not installed. Attempting automatic install...");
			if (DriverHelper::InstallDriver()) {
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver installed successfully");
				if (DriverHelper::LoadDriver()) {
					if (DriverHelper::VerifyLoadedDriverVersion())
						LoggerView::AddLog(LoggerView::UserModeLog, "Kernel driver loaded and version verified");
					else
						LogDriverFailure("Kernel driver loaded, but verification failed");
				}
				else {
					LogDriverFailure("Driver installed but failed to start");
				}
			}
			else {
				LogDriverFailure("Automatic driver installation failed");
			}
		}
		driver_check = false;
		InvalidateDriverStatus();
	}

	const bool elevated = _elevated;
	const bool driverInstalled = _driver.Installed;
	const bool driverLoaded = _driver.Loaded;
	const auto driverVersion = _driver.Version;
	const auto expectedDriverVersion = DriverHelper::GetCurrentVersion();
	const bool driverVersionMismatch = driverLoaded && driverVersion != 0 && driverVersion != expectedDriverVersion;
	const bool driverVersionUnknown = driverLoaded && driverVersion == 0;
	const bool remoteConnected = RemoteClient::IsRemoteMode();
	const char* driverStatus = driverLoaded ? "Running" : (driverInstalled ? "Installed" : "Not installed");
	auto driverVersionText = FormatProtocolVersion(driverVersion);
	auto expectedDriverVersionText = FormatProtocolVersion(expectedDriverVersion);
	if (ImGui::Button("Refresh##CurrentKernelTab"))
		RefreshCurrentTab();
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	if (RemoteClient::IsRemoteMode()) {
		ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Remote: %s", RemoteClient::GetConnectedAddress());
	}
	else {
		ImGui::Text("Driver status: %s", driverStatus);
	}
	std::string version;
	if (RemoteClient::IsRemoteMode()) {
		auto sysInfo = Globals::Get().GetRemoteSysInfo();
		version = FormatRemoteWindowsVersion(sysInfo);
	}
	else {
		auto versionText = _buildInfo.VersionString();
		version = Utils::WideToUtf8(versionText.c_str());
	}
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	ImGui::TextDisabled("|");
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	ImGui::Text("Windows: %s", version.c_str());
	ImGui::SameLine();
	ImGui::AlignTextToFramePadding();
	ImGui::TextDisabled("|");
	ImGui::SameLine();
	if (remoteConnected)
		ImGui::AlignTextToFramePadding(),
		ImGui::Text("KWinSys: Remote session");
	else if (driverLoaded && driverVersion != 0)
		ImGui::AlignTextToFramePadding(),
		ImGui::Text("KWinSys: %s", driverVersionText.GetString());
	else if (driverLoaded)
		ImGui::AlignTextToFramePadding(),
		ImGui::Text("KWinSys: Unknown");
	else
		ImGui::AlignTextToFramePadding(),
		ImGui::Text("KWinSys: Not loaded");
	ImGui::Separator();

	static bool loggedMissingDriver = false;
	static bool loggedVersionMismatch = false;
	static bool loggedUnknownVersion = false;
	if (!driverLoaded) {
		if (!loggedMissingDriver) {
			LoggerView::AddLog(LoggerView::UserModeLog, "Kernel inspection is optional. Install and load the driver from the Driver menu to enable kernel-backed tabs.");
			loggedMissingDriver = true;
		}
		loggedVersionMismatch = false;
		loggedUnknownVersion = false;
	}
	else if (driverVersionMismatch) {
		if (!loggedVersionMismatch) {
			LoggerView::AddLog(LoggerView::UserModeLog,
				"Loaded driver is outdated. Found %s, expected %s. Use the Driver menu to update it.",
				driverVersionText.GetString(), expectedDriverVersionText.GetString());
			loggedVersionMismatch = true;
		}
		loggedMissingDriver = false;
		loggedUnknownVersion = false;
	}
	else if (driverVersionUnknown) {
		if (!loggedUnknownVersion) {
			auto error = Utils::WideToUtf8(DriverHelper::GetLastErrorText());
			LoggerView::AddLog(LoggerView::UserModeLog,
				"Loaded driver did not respond to the version query. Use the Driver menu to reinstall or update it.");
			if (!error.empty())
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver version query details: %s", error.c_str());
			loggedUnknownVersion = true;
		}
		loggedMissingDriver = false;
		loggedVersionMismatch = false;
	}
	else {
		loggedMissingDriver = false;
		loggedVersionMismatch = false;
		loggedUnknownVersion = false;
	}

	const bool kernelDriverUsable = driverLoaded && !driverVersionMismatch && !driverVersionUnknown;
	const bool kernelAvailable = kernelDriverUsable || remoteConnected;

	if (ImGui::BeginTabBar("KernelModeTabBar", ImGuiTabBarFlags_FittingPolicyWrap)) {
		if (ImGui::BeginTabItem("Process Objects")) {
			_activeKernelTab = "Process Objects";
			if (kernelAvailable)
				View(_processObjectsView)->BuildWindow();
			else
				ImGui::TextUnformatted("Process object inspection requires a verified driver.");
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Modules")) {
			_activeKernelTab = "Modules";
			if (kernelAvailable)
				View(_modView)->BuildWindow();
			else
				ImGui::TextUnformatted("Kernel modules require a verified driver.");
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Callbacks")) {
			_activeKernelTab = "Callbacks";
			if (kernelAvailable) {
				Callbacks::RenderCallbackTables();
				ImGui::Spacing();
				ImGui::Separator();
				Callbacks::RenderIntegrityTable();
			}
			else
				ImGui::TextUnformatted("Kernel callbacks require a verified driver.");
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("SSDT")) {
			_activeKernelTab = "SSDT";
			if (kernelAvailable)
				View(_kernelHooksView)->BuildWindow();
			else
				ImGui::TextUnformatted("SSDT inspection requires a verified driver.");
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Symbols")) {
			_activeKernelTab = "Symbols";
			View(_symbolView)->BuildWindow(SymbolScope::Kernel);
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Kernel Pool")) {
			_activeKernelTab = "Kernel Pool";
			View(_kernelMemoryView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Memory R/W")) {
			_activeKernelTab = "Memory R/W";
			if (kernelAvailable)
				View(_memoryView)->BuildWindow();
			else
				ImGui::TextUnformatted("Memory inspection requires a verified driver.");
			ImGui::EndTabItem();
		}
if (ImGui::BeginTabItem("Timers")) {
			_activeKernelTab = "Timers";
			View(_kernelTimersView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Filter")) {
			_activeKernelTab = "Filter";
			View(_miniFilterView)->BuildWindow();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Descriptor Tables")) {
			_activeKernelTab = "Descriptor Tables";
			if (kernelAvailable)
				View(_gdtIdtView)->BuildWindow();
			else
				ImGui::TextUnformatted("Descriptor table inspection requires a verified driver.");
			ImGui::EndTabItem();
		}
if (ImGui::BeginTabItem("IRP Dispatch")) {
			_activeKernelTab = "IRP Dispatch";
			if (kernelAvailable)
				View(_irpDispatchView)->BuildWindow();
			else
				ImGui::TextUnformatted("IRP dispatch inspection requires a verified driver.");
			ImGui::EndTabItem();
		}

		if (ImGui::BeginTabItem("WFP")) {
			_activeKernelTab = "WFP";
			if (kernelAvailable)
				View(_wfpView)->BuildWindow();
			else
				ImGui::TextUnformatted("WFP inspection requires a verified driver.");
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("DSE Status")) {
			_activeKernelTab = "DSE Status";
			View(_dseStatusView)->BuildDsePanel();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("CI Policy")) {
			_activeKernelTab = "CI Policy";
			View(_ciPolicyView)->BuildCiPolicyPanel();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Kernel Integrity")) {
			_activeKernelTab = "Kernel Integrity";
			View(_kernelIntegrityView)->BuildKernelIntegrityTable();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Hypervisor Hooks")) {
			_activeKernelTab = "Hypervisor Hooks";
			View(_hypervisorHookView)->BuildHypervisorHookTable();
			ImGui::EndTabItem();
		}
		ImGui::EndTabBar();
	}
}

void TabManager::RefreshCurrentTab() {
	if (_showingKernelMode) {
		if (_activeKernelTab == "Process Objects")
			View(_processObjectsView)->RefreshProcesses();
		else if (_activeKernelTab == "Modules")
			View(_modView)->RefreshNow();
		else if (_activeKernelTab == "Callbacks") {
			Callbacks::Refresh();
		}
		else if (_activeKernelTab == "SSDT")
			View(_kernelHooksView)->RefreshNow();
		else if (_activeKernelTab == "Symbols")
			View(_symbolView)->RefreshNow(SymbolScope::Kernel);
		else if (_activeKernelTab == "Kernel Pool")
			View(_kernelMemoryView)->Refresh();
		else if (_activeKernelTab == "Memory R/W")
			View(_memoryView)->RefreshNow();
else if (_activeKernelTab == "Timers")
			View(_kernelTimersView)->Refresh();
		else if (_activeKernelTab == "Filter")
			View(_miniFilterView)->Refresh();
		else if (_activeKernelTab == "Descriptor Tables")
			View(_gdtIdtView)->RefreshNow();
else if (_activeKernelTab == "IRP Dispatch")
			View(_irpDispatchView)->RefreshNow();

		else if (_activeKernelTab == "WFP")
			View(_wfpView)->RefreshNow();
		else if (_activeKernelTab == "DSE Status")
			View(_dseStatusView)->ScanDseStatus();
		else if (_activeKernelTab == "CI Policy")
			View(_ciPolicyView)->ScanCiPolicy();
		else if (_activeKernelTab == "Kernel Integrity")
			View(_kernelIntegrityView)->RefreshNow();
		else if (_activeKernelTab == "Hypervisor Hooks")
			View(_hypervisorHookView)->ScanHypervisorHooks();
	}
	else {
		if (_activeUserTab == "Processes")
			View(_procView)->RefreshNow(true);
		else if (_activeUserTab == "Services")
			View(_svcView)->RefreshNow();
		else if (_activeUserTab == "Network") {
			if (_activeUserNetworkTab == "Connections")
				View(_netView)->RefreshNow();
			else if (_activeUserNetworkTab == "Root Certificates")
				View(_rootCertView)->RefreshNow();
			else if (_activeUserNetworkTab == "NDIS")
				View(_ndisView)->RefreshNow();
		}
		else if (_activeUserTab == "ETW")
			View(_etwView)->RefreshNow();
		else if (_activeUserTab == "IPC")
			View(_ipcView)->RefreshNow();
		else if (_activeUserTab == "Object Manager")
			View(_objectManagerView)->Refresh();
		else if (_activeUserTab == "Registry")
			View(_registryView)->Refresh();
		else if (_activeUserTab == "Symbols")
			View(_symbolView)->RefreshNow(SymbolScope::User);
	}
}

void TabManager::BuildOptionsMenu() {
	if (BeginMenu("Options")) {
		auto& settings=Globals::Get().GetSettings();
		ImGui::Checkbox("VM mode",&settings.VmMode);
		ImGui::BeginDisabled(settings.VmMode);
		ImGui::Checkbox("Show pet",&settings.ShowPet);
		ImGui::Checkbox("Extra native viewports",&settings.ExtraViewports);
		ImGui::EndDisabled();
		if(settings.VmMode) ImGui::TextDisabled("VM mode suppresses the pet and extra viewports; overlay stays available.");
		if (MenuItem("Always On Top", nullptr, &_alwaysOnTop)) {
			::SetWindowPos(Globals::Get().GetMainHwnd(), !_alwaysOnTop ? HWND_NOTOPMOST : HWND_TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE);
		}
		Separator();
		if (BeginMenu("Performance Overlay")) {
			if (MenuItem("Enable Overlay", nullptr, _performanceOverlayEnabled))
				_performanceOverlayEnabled = !_performanceOverlayEnabled;
			ImGui::BeginDisabled(!_performanceOverlayEnabled);
			ImGui::Checkbox("Compact Mode", &_performanceOverlayCompact);
			ImGui::SliderFloat("Transparency", &_performanceOverlayAlpha, 0.15f, 0.85f, "%.2f");
			ImGui::EndDisabled();
			ImGui::Separator();
			ImGui::TextDisabled("Overlay is topmost and uses the same");
			ImGui::TextDisabled("existing performance samplers.");
			ImGui::EndMenu();
		}
		Separator();
		if (BeginMenu("Theme")) {
			if (MenuItem("Classic", nullptr, _theme == Theme::Classic)) {
				Utils::ApplyClassicTheme();
				_theme = Theme::Classic;
			}
			if (MenuItem("Light", nullptr, _theme == Theme::Light)) {
				Utils::ApplyLightTheme();
				_theme = Theme::Light;
			}
			if (MenuItem("Dark", nullptr, _theme == Theme::Dark)) {
				Utils::ApplyDarkTheme();
				_theme = Theme::Dark;
			}
			if (MenuItem("Red Samurai", nullptr, _theme == Theme::RedSamurai)) {
				Utils::ApplyRedSamuraiTheme();
				_theme = Theme::RedSamurai;
			}
			if (MenuItem("Neon Blue Green", nullptr, _theme == Theme::NeonBlueGreen)) {
				Utils::ApplyNeonBlueGreenTheme();
				_theme = Theme::NeonBlueGreen;
			}

			ImGui::EndMenu();
		}

		ImGui::EndMenu();
	}
}

void TabManager::BuildDriverMenu() {
	const bool elevated = _elevated;
	const bool installed = _driver.Installed;
	const bool loaded = _driver.Loaded;
	const auto driverVersion = _driver.Version;
	const auto expectedDriverVersion = DriverHelper::GetCurrentVersion();

	if (BeginMenu("Driver")) {
		ImGui::BeginDisabled(RemoteClient::IsRemoteMode());
		if (MenuItem(installed ? "Reinstall Driver" : "Install Driver")) {
			InvalidateDriverStatus();
			if (!elevated)
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver install requires elevation");
			else if (DriverHelper::InstallDriver()) {
				if (DriverHelper::LoadDriver() && DriverHelper::VerifyLoadedDriverVersion())
					LoggerView::AddLog(LoggerView::UserModeLog, "Driver installed successfully and version verified");
				else
					LogDriverFailure("Driver installed, but verification failed");
			}
			else {
				LogDriverFailure("Driver install failed");
			}
		}

		if (MenuItem(loaded ? "Stop Driver" : "Load Driver")) {
			InvalidateDriverStatus();
			if (!installed)
				LoggerView::AddLog(LoggerView::UserModeLog, "Install the driver before trying to load it");
			else if (DriverHelper::LoadDriver(!loaded)) {
				if (loaded) {
					LoggerView::AddLog(LoggerView::UserModeLog, "Driver stopped successfully");
				}
				else if (DriverHelper::VerifyLoadedDriverVersion()) {
					LoggerView::AddLog(LoggerView::UserModeLog, "Driver loaded successfully and version verified");
				}
				else {
					LogDriverFailure("Driver loaded, but verification failed");
				}
			}
			else
				LogDriverFailure("Driver action failed");
		}

		if (MenuItem("Update Driver")) {
			InvalidateDriverStatus();
			if (!elevated)
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver update requires elevation");
			else if (DriverHelper::UpdateDriver())
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver updated successfully and version verified");
			else
				LogDriverFailure("Driver update failed");
		}

		if (MenuItem("Remove Driver")) {
			InvalidateDriverStatus();
			if (!elevated)
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver removal requires elevation");
			else if (DriverHelper::RemoveDriver())
				LoggerView::AddLog(LoggerView::UserModeLog, "Driver removed successfully");
			else
				LogDriverFailure("Driver removal failed");
		}

		ImGui::Separator();
		ImGui::EndDisabled();
		ImGui::TextDisabled("Status: %s", loaded ? "Running" : (installed ? "Installed" : "Not installed"));
		if (loaded) {
			if (driverVersion == 0)
				ImGui::TextDisabled("Version: Unknown");
			else
				ImGui::TextDisabled("Version: %s", FormatProtocolVersion(driverVersion).GetString());
			ImGui::TextDisabled("Expected: %s", FormatProtocolVersion(expectedDriverVersion).GetString());
		}
		ImGui::EndMenu();
	}
}

void TabManager::BuildFileMenu() {
	if (BeginMenu("File")) {
		if (!_elevated) {
			// Lazily create the shield icon texture once
			static ID3D11ShaderResourceView* s_shieldTexture = nullptr;
			static bool s_shieldAttempted = false;
			if (!s_shieldAttempted) {
				s_shieldAttempted = true;
				HICON hIcon = SecurityHelper::GetShieldIcon();
				if (hIcon && g_pd3dDevice) {
					CComPtr<IWICImagingFactory> factory;
					if (SUCCEEDED(::CoCreateInstance(CLSID_WICImagingFactory, nullptr,
						CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)))) {
						CComPtr<IWICBitmap> bitmap;
						if (SUCCEEDED(factory->CreateBitmapFromHICON(hIcon, &bitmap))) {
							UINT w = 0, h = 0;
							bitmap->GetSize(&w, &h);
							if (w > 0 && h > 0) {
								CComPtr<IWICBitmapLock> lock;
								if (SUCCEEDED(bitmap->Lock(nullptr, WICBitmapLockRead, &lock))) {
									UINT bufSize = 0;
									WICInProcPointer data = nullptr;
									if (SUCCEEDED(lock->GetDataPointer(&bufSize, &data)) && data) {
										D3D11_TEXTURE2D_DESC desc{};
										desc.Width = w;
										desc.Height = h;
										desc.MipLevels = 1;
										desc.ArraySize = 1;
										desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
										desc.SampleDesc.Count = 1;
										desc.Usage = D3D11_USAGE_DEFAULT;
										desc.BindFlags = D3D11_BIND_SHADER_RESOURCE;
										D3D11_SUBRESOURCE_DATA initData{};
										initData.pSysMem = data;
										initData.SysMemPitch = w * 4;
										CComPtr<ID3D11Texture2D> texture;
										if (SUCCEEDED(g_pd3dDevice->CreateTexture2D(&desc, &initData, &texture))) {
											D3D11_SHADER_RESOURCE_VIEW_DESC srvDesc{};
											srvDesc.Format = desc.Format;
											srvDesc.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2D;
											srvDesc.Texture2D.MipLevels = 1;
											g_pd3dDevice->CreateShaderResourceView(texture, &srvDesc, &s_shieldTexture);
										}
									}
								}
							}
						}
					}
					::DestroyIcon(hIcon);
				}
			}

			if (s_shieldTexture) {
				ImGui::Image((ImTextureID)s_shieldTexture, ImVec2(16, 16));
				ImGui::SameLine();
			}
			if (MenuItem("Run as Administrator")) {
				SecurityHelper::RunElevated(nullptr, true);
				::PostQuitMessage(0);
			}
			Separator();
		}
		if (MenuItem("Exit", nullptr, nullptr)) {
			::PostQuitMessage(0);
		}
		ImGui::EndMenu();
	}
}

void TabManager::BuildWindowMenu() {
	std::vector<std::string> names;
	for (auto& [name, win] : _windows)
		if (!win->WindowOpen)
			names.push_back(name);

	for (auto& name : names)
		_windows.erase(name);

	if (_windows.empty())
		return;

	if (BeginMenu("Window")) {
		CStringA text;
		for (auto& [name, p] : _windows) {
			if (MenuItem(name.c_str()))
				SetWindowFocus(name.c_str());
		}
		ImGui::EndMenu();
	}
}

void TabManager::BuildHelpMenu() {
	static bool open = false;
	if (BeginMenu("Help")) {
		if (MenuItem("About NtWarden..."))
			open = true;
		ImGui::EndMenu();
	}

	if (open) {
		auto title = "About NtWarden";
		if (MessageBoxResult::OK == SimpleMessageBox::ShowModal(title,
			"NtWarden (C)2023 \n\nBy Suraj Malhotra (MrT4ntr4) \n\nInspired from Pavel Yosifovich (zodiacon)"))
			open = false;
	}
}

void TabManager::AddWindow(std::shared_ptr<WindowProperties> window) {
	_windows.insert({ window->GetName(), window });
}

void TabManager::BuildMainMenu() {
	if (ImGui::BeginMainMenuBar()) {
		BuildFileMenu();
		BuildDriverMenu();
		BuildRemoteMenu();
		SyncTarget();
		BuildOptionsMenu();
		BuildWindowMenu();
		BuildHelpMenu();
		ImGui::EndMainMenuBar();
	}
}

void TabManager::BuildRemoteMenu() {
	const bool connected = RemoteClient::IsConnected();

	if (BeginMenu("Remote")) {
		ImGui::Text("Server Address");
		ImGui::Separator();

		ImGui::BeginDisabled(connected || _remoteConnectPending);
		ImGui::SetNextItemWidth(160);
		ImGui::InputText("IP##remote", _remoteIP, sizeof(_remoteIP));
		ImGui::SameLine();
		ImGui::SetNextItemWidth(70);
		ImGui::InputInt("Port##remote", &_remotePort, 0, 0);
		if (_remotePort < 1) _remotePort = 1;
		if (_remotePort > 65535) _remotePort = 65535;
		ImGui::EndDisabled();

		ImGui::Separator();

		if (_remoteConnectPending) {
			const int numDots = (int)(ImGui::GetTime() * 3.0f) % 4;
			const char* dots[] = { "", ".", "..", "..." };
			ImGui::BeginDisabled(true);
			ImGui::MenuItem(std::format("Connecting{}", dots[numDots]).c_str());
			ImGui::EndDisabled();
		}
		else if (!RemoteClient::IsRemoteMode()) {
			if (ImGui::MenuItem("Connect")) {
				LoggerView::AddLog(LoggerView::UserModeLog, "Connecting to %s:%d...", _remoteIP, _remotePort);
				_remoteConnectPending = true;
				std::string ip = _remoteIP;
				uint16_t port = (uint16_t)_remotePort;
				_remoteConnectFuture = std::async(std::launch::async, [ip, port]() {
					TargetResult<SysInfoNet> result;
					if(!RemoteClient::Connect(ip.c_str(),port)) { WakeUi(); return result; }
					result.Target=TargetToken::Capture();
					if(result.Target.IsCurrent()) {
						result.Value=RemoteClient::GetSystemInfo(); result.Succeeded=RemoteClient::LastRequestSucceeded();
					}
					WakeUi(); return result;
				});
			}
		}
		else {
			if (ImGui::MenuItem("Disconnect")) {
				RemoteClient::Disconnect();
				Globals::Get().SetRemoteMode(false);
				Globals::Get().SetRemoteAddress("");
				LoggerView::AddLog(LoggerView::UserModeLog, "Disconnected from remote server");
			}
		}

		ImGui::Separator();
		if (connected)
			ImGui::TextColored(ImVec4(0.0f, 1.0f, 0.5f, 1.0f), "Status: Connected (%s)", RemoteClient::GetConnectedAddress());
		else if (_remoteConnectPending)
			ImGui::TextColored(ImVec4(1.0f, 1.0f, 0.0f, 1.0f), "Status: Connecting...");
		else
			ImGui::TextDisabled("Status: Not connected");

		ImGui::EndMenu();
	}
}
