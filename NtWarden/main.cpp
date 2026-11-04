#include "pch.h"
#include "imgui.h"
#include "implot.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"
#include <d3d11.h>
#include <tchar.h>
#include "Globals.h"
#include "resource.h"
#include "Utils.h"
#include "PixelOwl.h"
#include "Settings.h"
#include "RenderPolicy.h"
#include "LoggerView.h"
#include "imgui_internal.h"

// Data
ID3D11Device* g_pd3dDevice = nullptr;
static ID3D11DeviceContext* g_pd3dDeviceContext = nullptr;
static IDXGISwapChain* g_pSwapChain = nullptr;
static bool                     g_SwapChainOccluded = false;
static UINT                     g_ResizeWidth = 0, g_ResizeHeight = 0;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;

// Forward declarations of helper functions
bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
bool CreateRenderTarget();
void CleanupRenderTarget();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

static ULONGLONG g_LastInputTick=0;

// Main code
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPTSTR, int)
{
	::SetPriorityClass(::GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
	::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

	auto hBigIcon = (HICON)::LoadImage(hInstance, MAKEINTRESOURCE(IDI_ICON1), IMAGE_ICON, 32, 32, 0);
	auto hSmallIcon = (HICON)::LoadImage(hInstance, MAKEINTRESOURCE(IDI_ICON1), IMAGE_ICON, 16, 16, 0);

	// Create application window
	WNDCLASSEX wc = {
		sizeof(WNDCLASSEX), CS_CLASSDC, WndProc, 0L, 0L, hInstance,
		hBigIcon, nullptr, nullptr, nullptr, L"NtWarden", hSmallIcon
	};
	::RegisterClassEx(&wc);
	MONITORINFO monitor{sizeof(MONITORINFO)};
	::GetMonitorInfo(::MonitorFromPoint(POINT{0,0},MONITOR_DEFAULTTOPRIMARY),&monitor);
	auto fitted=RenderPolicy::FitWindow(monitor.rcWork.right-monitor.rcWork.left,monitor.rcWork.bottom-monitor.rcWork.top);
	RECT windowRect{monitor.rcWork.left,monitor.rcWork.top,monitor.rcWork.left+fitted.Width,monitor.rcWork.top+fitted.Height};
	HWND hwnd = ::CreateWindow(wc.lpszClassName, L"NtWarden", WS_OVERLAPPEDWINDOW,
		windowRect.left, windowRect.top,
		windowRect.right - windowRect.left,
		windowRect.bottom - windowRect.top,
		nullptr, nullptr, wc.hInstance, nullptr);

	// Initialize Direct3D
	if (!CreateDeviceD3D(hwnd))
	{
		CleanupDeviceD3D();
		::UnregisterClassW(wc.lpszClassName, wc.hInstance);
		return 1;
	}

	// Show the window
	::ShowWindow(hwnd, SW_SHOWDEFAULT);
	::UpdateWindow(hwnd);

	// Setup Dear ImGui context
	IMGUI_CHECKVERSION();
	ImGui::CreateContext();
	ImPlot::CreateContext();
	ImGuiIO& io = ImGui::GetIO(); (void)io;
	io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;     // Enable Keyboard Controls
	io.ConfigFlags |= ImGuiConfigFlags_NavEnableGamepad;      // Enable Gamepad Controls
	io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;         // Enable Docking
	io.ConfigFlags |= ImGuiConfigFlags_ViewportsEnable;       // Enable Multi-Viewport / Platform Windows

	// Setup Dear ImGui style
	Utils::ApplyNeonBlueGreenTheme();
	//ImGui::StyleColorsLight();

	// When viewports are enabled we tweak WindowRounding/WindowBg so platform windows can look identical to regular ones.
	ImGuiStyle& style = ImGui::GetStyle();
	if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable)
	{
		style.WindowRounding = 0.0f;
		style.Colors[ImGuiCol_WindowBg].w = 1.0f;
	}

	// Setup Platform/Renderer backends
	ImGui_ImplWin32_Init(hwnd);
	ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

	ImVec4 clear_color = ImVec4(0.45f, 0.55f, 0.60f, 1.00f);

	Globals g(hwnd);

	// Main loop
	bool done = false;
	int exitCode=0;
	auto nextFrame=UiDeadline::Clock::now();
	bool frameActive=false;
	ULONGLONG seenInput=0;
	while (!done)
	{
		// Poll and handle messages (inputs, window resize, etc.)
		// See the WndProc() function below for our to dispatch events to the Win32 backend.
		MSG msg;
		while (::PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE))
		{
			if(RenderPolicy::IsInteractionMessage(msg.message)) g_LastInputTick=::GetTickCount64();
			::TranslateMessage(&msg);
			::DispatchMessage(&msg);
			if (msg.message == WM_QUIT) { done=true; exitCode=static_cast<int>(msg.wParam); }
		}
		if (done)
			break;
		g.GetTabManager().PollAsyncResults();
		auto now=UiDeadline::Clock::now();
		if(seenInput!=g_LastInputTick) { seenInput=g_LastInputTick; nextFrame=now; }
		const bool mainVisible=::IsWindowVisible(hwnd) && !::IsIconic(hwnd);
		const bool overlayVisible=g.GetTabManager().IsPerformanceOverlayVisible();
		const bool anyVisible=RenderPolicy::AnyVisible(mainVisible,overlayVisible);
		if(now<nextFrame || !anyVisible) {
			auto milliseconds=std::chrono::duration_cast<std::chrono::milliseconds>(nextFrame-now).count();
			DWORD timeout=anyVisible ? static_cast<DWORD>((std::max)(1ll,(std::min)(50ll,milliseconds))) : 50;
			auto wake=UiWakeEvent();
			auto wait=::MsgWaitForMultipleObjectsEx(wake ? 1 : 0,wake ? &wake : nullptr,timeout,QS_ALLINPUT,MWMO_INPUTAVAILABLE);
			if(wake && wait==WAIT_OBJECT_0) nextFrame=UiDeadline::Clock::now();
			continue;
		}
		auto& settings=g.GetSettings();
		const bool active=frameActive || ::GetTickCount64()-g_LastInputTick<1000;
		nextFrame=now+RenderPolicy::FrameInterval(settings.VmMode,active);
		if(g_SwapChainOccluded && mainVisible) {
			auto test=g_pSwapChain->Present(0,DXGI_PRESENT_TEST);
			if(FAILED(test)) { LoggerView::AddLog(LoggerView::UserModeLog,"D3D presentation test failed (0x%08X)",static_cast<unsigned>(test)); exitCode=1; break; }
			g_SwapChainOccluded=test==DXGI_STATUS_OCCLUDED;
		}
		const bool drawMain=RenderPolicy::SubmitMain(mainVisible,g_SwapChainOccluded);
		if(!drawMain && !overlayVisible) { nextFrame=now+std::chrono::milliseconds(200); continue; }
		const bool viewports=g.GetTabManager().IsPerformanceOverlayEnabled() || (!settings.VmMode && settings.ExtraViewports);
		if(viewports) io.ConfigFlags|=ImGuiConfigFlags_ViewportsEnable;
		else io.ConfigFlags&=~ImGuiConfigFlags_ViewportsEnable;

		// Handle window resize (we don't resize directly in the WM_SIZE handler)
		if (g_ResizeWidth != 0 && g_ResizeHeight != 0)
		{
			CleanupRenderTarget();
			auto resize=g_pSwapChain->ResizeBuffers(0,g_ResizeWidth,g_ResizeHeight,DXGI_FORMAT_UNKNOWN,0);
			g_ResizeWidth=g_ResizeHeight=0;
			if(FAILED(resize) || !CreateRenderTarget()) {
				LoggerView::AddLog(LoggerView::UserModeLog,"D3D resize/resource failed (0x%08X); device reason 0x%08X",static_cast<unsigned>(resize),static_cast<unsigned>(g_pd3dDevice->GetDeviceRemovedReason()));
				exitCode=1; break;
			}
		}

		// Start the Dear ImGui frame
		ImGui_ImplDX11_NewFrame();
		ImGui_ImplWin32_NewFrame();
		ImGui::NewFrame();

		Globals::Get().GetTabManager().BuildTabs();
		if(drawMain && settings.ShowPet && !settings.VmMode) PixelOwl::Render();
		frameActive=ImGui::IsAnyItemActive() || ImGui::IsPopupOpen(nullptr,ImGuiPopupFlags_AnyPopupId);
		if(settings.VmMode || !settings.ExtraViewports) {
			auto& context=*ImGui::GetCurrentContext();
			for(auto* window:context.Windows) {
				bool overlay=window->RootWindowPopupTree && strcmp(window->RootWindowPopupTree->Name,"Performance Overlay")==0;
				for(auto* parent=window->ParentWindowInBeginStack; parent && !overlay; parent=parent->ParentWindowInBeginStack) overlay=strcmp(parent->Name,"Performance Overlay")==0;
				if(!overlay && window->Viewport!=context.Viewports[0]) {
					ImGui::SetWindowViewport(window,context.Viewports[0]);
					if(window->RootWindow==window) {
						auto* main=context.Viewports[0];
						ImVec2 position((std::max)(main->WorkPos.x,(std::min)(window->Pos.x,main->WorkPos.x+main->WorkSize.x-window->Size.x)),
							(std::max)(main->WorkPos.y,(std::min)(window->Pos.y,main->WorkPos.y+main->WorkSize.y-window->Size.y)));
						ImGui::SetWindowPos(window,position,ImGuiCond_Always);
					}
				}
			}
		}

		// Rendering
		ImGui::Render();
		const float clear_color_with_alpha[4] = { clear_color.x * clear_color.w, clear_color.y * clear_color.w, clear_color.z * clear_color.w, clear_color.w };
		if(drawMain && g_mainRenderTargetView) {
		g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
		g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color_with_alpha);
		ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
		}

		// Update and Render additional Platform Windows
		if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable)
		{
			ImGui::UpdatePlatformWindows();
			ImGui::RenderPlatformWindowsDefault();
		}

		if(drawMain) {
			auto hr=g_pSwapChain->Present(0,0);
			g_SwapChainOccluded=hr==DXGI_STATUS_OCCLUDED;
			if(FAILED(hr)) {
				LoggerView::AddLog(LoggerView::UserModeLog,"D3D device presentation failed (0x%08X); device reason 0x%08X. Restart NtWarden.",static_cast<unsigned>(hr),static_cast<unsigned>(g_pd3dDevice->GetDeviceRemovedReason()));
				exitCode=1; break;
			}
		}
	}

	g.GetTabManager().Shutdown();
	// Cleanup
	ImGui_ImplDX11_Shutdown();
	ImGui_ImplWin32_Shutdown();
	ImPlot::DestroyContext();
	ImGui::DestroyContext();

	CleanupDeviceD3D();
	::DestroyWindow(hwnd);
	::UnregisterClassW(wc.lpszClassName, wc.hInstance);
	::CoUninitialize();

	return exitCode;
}

// Helper functions
bool CreateDeviceD3D(HWND hWnd)
{
	// Setup swap chain
	DXGI_SWAP_CHAIN_DESC sd;
	ZeroMemory(&sd, sizeof(sd));
	sd.BufferCount = 2;
	sd.BufferDesc.Width = 0;
	sd.BufferDesc.Height = 0;
	sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
	sd.BufferDesc.RefreshRate.Numerator = 60;
	sd.BufferDesc.RefreshRate.Denominator = 1;
	sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
	sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
	sd.OutputWindow = hWnd;
	sd.SampleDesc.Count = 1;
	sd.SampleDesc.Quality = 0;
	sd.Windowed = TRUE;
	sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

	UINT createDeviceFlags = 0;
	//createDeviceFlags |= D3D11_CREATE_DEVICE_DEBUG;
	D3D_FEATURE_LEVEL featureLevel;
	const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0, };
	HRESULT res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags, featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
	if (FAILED(res)) { // Keep the software fallback for guests without hardware D3D.
		CleanupDeviceD3D();
		res = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags, featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
	}
	if (res != S_OK)
		return false;

	return CreateRenderTarget();
}

void CleanupDeviceD3D()
{
	CleanupRenderTarget();
	if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = nullptr; }
	if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
	if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = nullptr; }
}

bool CreateRenderTarget() {
	ID3D11Texture2D* buffer=nullptr;
	auto hr=CheckedRenderTarget([&] {
		auto status=g_pSwapChain->GetBuffer(0,IID_PPV_ARGS(&buffer));
		return SUCCEEDED(status) && !buffer ? E_FAIL : status;
	},[&] { return g_pd3dDevice->CreateRenderTargetView(buffer,nullptr,&g_mainRenderTargetView); },[&] { buffer->Release(); });
	if(FAILED(hr)) ::OutputDebugStringA("NtWarden: D3D backbuffer/render target unavailable\n");
	return SUCCEEDED(hr) && g_mainRenderTargetView;
}

void CleanupRenderTarget()
{
	if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

#ifndef WM_DPICHANGED
#define WM_DPICHANGED 0x02E0 // From Windows SDK 8.1+ headers
#endif

// Forward declare message handler from imgui_impl_win32.cpp
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
	if(RenderPolicy::IsInteractionMessage(msg)) g_LastInputTick=::GetTickCount64();
	if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
		return true;

	switch (msg)
	{
	case WM_SIZE:
		if (wParam == SIZE_MINIMIZED)
		{
			auto globals = Globals::TryGet();
			if (globals && globals->GetTabManager().IsPerformanceOverlayVisible()) {
				::ShowWindow(hWnd, SW_HIDE);
				return 0;
			}
			return 0;
		}
		g_ResizeWidth = (UINT)LOWORD(lParam); // Queue resize
		g_ResizeHeight = (UINT)HIWORD(lParam);
		return 0;
	case WM_SYSCOMMAND:
		if ((wParam & 0xfff0) == SC_MINIMIZE) {
			auto globals = Globals::TryGet();
			if (globals && globals->GetTabManager().IsPerformanceOverlayVisible()) {
				::ShowWindow(hWnd, SW_HIDE);
				return 0;
			}
		}
		if ((wParam & 0xfff0) == SC_KEYMENU) // Disable ALT application menu
			return 0;
		break;
	case WM_CLOSE:
	{
		auto globals = Globals::TryGet();
		if (globals && globals->GetTabManager().IsPerformanceOverlayVisible()) {
			::ShowWindow(hWnd, SW_HIDE);
			return 0;
		}
		break;
	}
	case WM_DESTROY:
		::PostQuitMessage(0);
		return 0;
	case WM_DPICHANGED:
		if (ImGui::GetIO().ConfigFlags & ImGuiConfigFlags_DpiEnableScaleViewports)
		{
			const RECT* suggested_rect = (RECT*)lParam;
			::SetWindowPos(hWnd, nullptr, suggested_rect->left, suggested_rect->top, suggested_rect->right - suggested_rect->left, suggested_rect->bottom - suggested_rect->top, SWP_NOZORDER | SWP_NOACTIVATE);
		}
		break;
	case WM_GETMINMAXINFO:
	{
		auto minMax = reinterpret_cast<MINMAXINFO*>(lParam);
		MONITORINFO monitor{sizeof(MONITORINFO)};
		::GetMonitorInfo(::MonitorFromWindow(hWnd,MONITOR_DEFAULTTONEAREST),&monitor);
		auto fitted=RenderPolicy::FitWindow(monitor.rcWork.right-monitor.rcWork.left,monitor.rcWork.bottom-monitor.rcWork.top);
		minMax->ptMinTrackSize.x=fitted.MinWidth;
		minMax->ptMinTrackSize.y=fitted.MinHeight;
		return 0;
	}
	}
	return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}
