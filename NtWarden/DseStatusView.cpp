#include "pch.h"
#include "imgui.h"
#include "DseStatusView.h"
#include "LoggerView.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include <winternl.h>

using namespace ImGui;

typedef NTSTATUS(NTAPI* NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);

static NtQuerySystemInformation_t GetNtQSI() {
	static auto fn = (NtQuerySystemInformation_t)::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
	return fn;
}

DseStatusView::DseStatusView() : ViewBase(0) {}

void DseStatusView::RefreshNow() { ScanDseStatus(); MarkUpdated(); }

void DseStatusView::BuildWindow() { BuildDsePanel(); }

void DseStatusView::DecodeDseInfo(unsigned long ciOptions,unsigned long secureBootReg,unsigned long vbsReg) { _dseInfo=Decode(ciOptions,secureBootReg,vbsReg); }
DseStatusView::DseInfo DseStatusView::Decode(unsigned long ciOptions,unsigned long secureBootReg,unsigned long vbsReg) {
 DseInfo result;

	result.CodeIntegrityOptions = ciOptions;
	result.DseEnabled = (ciOptions & 0x01) != 0;
	result.TestSigningEnabled = (ciOptions & 0x02) != 0;
	result.HvciEnabled = (ciOptions & 0x100) != 0;
	result.SecureBootEnabled = (secureBootReg != 0xFFFFFFFF) ? (secureBootReg != 0) : false;
	result.VbsEnabled = (vbsReg != 0xFFFFFFFF) ? (vbsReg != 0) : false;
	result.Scanned = true;

 return result;
}

void DseStatusView::ScanDseStatus() { _started=true; _refreshRequested=true; PollAsyncResults(); }
void DseStatusView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) { _dseInfo=std::move(result.Value); _refreshFailed=false; MarkUpdated(); } else if(result.Target.IsCurrent()) _refreshFailed=true; }
  catch(const std::exception& error) { _refreshFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"DseStatusView refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid() || !_refreshRequested) return;
 _refreshRequested=false; auto target=TargetToken::Capture();
 _refreshFuture=std::async(std::launch::async,[target] { auto result=Collect(target); WakeUi(); return result; });
}
TargetResult<DseStatusView::DseInfo> DseStatusView::Collect(TargetToken target) {
 TargetResult<DseInfo> result{target}; if(!target.IsCurrent()) return result; auto& _dseInfo=result.Value;

	if (target.Remote) {
		DseStatusNet net{};
		if (RemoteClient::GetDseStatus(net) && RemoteClient::LastRequestSucceeded()) {
			_dseInfo=Decode(net.gCiOptionsValue,net.SecureBootRegValue,net.VbsRegValue); result.Succeeded=true;
		}
		return result;
	}

	_dseInfo = {};
	unsigned long ciOptions = 0;
	auto NtQSI = GetNtQSI();
	if(!NtQSI) return result;
	if (NtQSI) {
		struct SYSTEM_CODEINTEGRITY_INFORMATION {
			ULONG Length;
			ULONG CodeIntegrityOptions;
		} ciInfo{};
		ciInfo.Length = sizeof(ciInfo);
		ULONG retLen = 0;
		if (NtQSI(103, &ciInfo, sizeof(ciInfo), &retLen) != 0) return result;
		ciOptions = ciInfo.CodeIntegrityOptions;
	}

	unsigned long secureBootReg = 0xFFFFFFFF;
	HKEY hKey = nullptr;
	if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
		DWORD val = 0, size = sizeof(val);
		if (::RegQueryValueExW(hKey, L"UEFISecureBootEnabled", nullptr, nullptr, (LPBYTE)&val, &size) == ERROR_SUCCESS)
			secureBootReg = val;
		::RegCloseKey(hKey);
	}

	unsigned long vbsReg = 0xFFFFFFFF;
	if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
		DWORD val = 0, size = sizeof(val);
		if (::RegQueryValueExW(hKey, L"EnableVirtualizationBasedSecurity", nullptr, nullptr, (LPBYTE)&val, &size) == ERROR_SUCCESS)
			vbsReg = val;
		::RegCloseKey(hKey);
	}

	_dseInfo=Decode(ciOptions,secureBootReg,vbsReg);

	result.Succeeded=true; return result;
}

void DseStatusView::BuildDsePanel() {
	PollAsyncResults();
	ImGui::TextDisabled("%s",_refreshFuture.valid()?"Refreshing...":_refreshFailed?"Refresh failed; cached data retained. Use Refresh to retry.":" ");
	if (!_started) ScanDseStatus();
	if (!_dseInfo.Scanned) return;

	Text("Driver Signature Enforcement (DSE) Status");
	Separator();

	Text("Code Integrity Options: 0x%08X", _dseInfo.CodeIntegrityOptions);
	Separator();

	auto StatusLine = [](const char* label, bool enabled, bool goodWhenEnabled) {
		Text("  %s: ", label);
		SameLine(0, 0);
		if (enabled == goodWhenEnabled)
			TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), enabled ? "Enabled" : "Disabled");
		else
			TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), enabled ? "Enabled" : "Disabled");
	};

	StatusLine("DSE (Code Integrity)", _dseInfo.DseEnabled, true);
	StatusLine("Test Signing", _dseInfo.TestSigningEnabled, false);
	StatusLine("Secure Boot", _dseInfo.SecureBootEnabled, true);
	StatusLine("HVCI (Hypervisor CI)", _dseInfo.HvciEnabled, true);
	StatusLine("VBS (Virtualization)", _dseInfo.VbsEnabled, true);

	Separator();
	if (!_dseInfo.DseEnabled)
		TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "WARNING: DSE is DISABLED - unsigned drivers can load!");
	if (_dseInfo.TestSigningEnabled)
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "WARNING: Test signing is enabled - test-signed drivers allowed.");
	if (_dseInfo.DseEnabled && !_dseInfo.TestSigningEnabled && _dseInfo.SecureBootEnabled)
		TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), "System is well-protected: DSE + Secure Boot active.");
}

void DseStatusView::ResetForTargetChange() { _started=_refreshRequested=_refreshFailed=false; _dseInfo = {}; }
