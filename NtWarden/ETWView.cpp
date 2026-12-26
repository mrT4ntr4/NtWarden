#include "pch.h"
#include "imgui.h"
#include "ETWView.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include "LoggerView.h"
#include <evntrace.h>
#include <tdh.h>

#pragma comment(lib, "Tdh.lib")

using namespace ImGui;

namespace {
	std::wstring GuidToString(const GUID& guid) {
		WCHAR buffer[64]{};
		::StringFromGUID2(guid, buffer, _countof(buffer));
		return buffer;
	}

	std::wstring LoggerModeToString(ULONG mode) {
		CStringW text;
		text.Format(L"0x%08X", mode);
		return std::wstring(text);
	}

	std::string WideToUtf8(const std::wstring& ws) {
		if (ws.empty()) return {};
		int len = ::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), nullptr, 0, nullptr, nullptr);
		std::string s(len, '\0');
		::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), s.data(), len, nullptr, nullptr);
		return s;
	}

	std::string WideToUtf8(const wchar_t* ws) {
		if (!ws || !*ws) return {};
		return WideToUtf8(std::wstring(ws));
	}

}

ETWView::ETWView() : ViewBase(10000)
{
}

void ETWView::RefreshNow() {
	Refresh();
	MarkUpdated();
}

void ETWView::BuildWindow()
{
	if(_refreshFuture.valid()) ImGui::TextDisabled("Refreshing...");
	else if(_refreshFailed) ImGui::TextDisabled("Refresh failed; cached data retained. Use Refresh to retry.");
	else ImGui::TextUnformatted(" ");
	PollAsyncResults();
	if (!_started) { _started=true; Refresh(); }
	BuildToolBar();
	if (IsUpdateDue()) {
		Refresh();
		MarkUpdated();
	}

	if (ImGui::BeginTabBar("EtwTabBar")) {
		if (ImGui::BeginTabItem("Sessions")) {
			BuildSessionsTable();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("Providers")) {
			BuildProvidersTable();
			ImGui::EndTabItem();
		}
ImGui::EndTabBar();
	}
}

void ETWView::BuildToolBar()
{
	DrawFilterToolbar();

	SameLine();
	DrawUpdateIntervalToolbar("##EtwUpdateInterval", false);
}

void ETWView::Refresh() { _refreshRequested=true; PollAsyncResults(); }
void ETWView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) { _sessions=std::move(result.Value._sessions); _providers=std::move(result.Value._providers); _refreshFailed=false; MarkUpdated(); } else if(result.Target.IsCurrent()) _refreshFailed=true; }
  catch(const std::exception& error) { _refreshFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"ETWView refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid() || !_refreshRequested) return;
 _refreshRequested=false; auto target=TargetToken::Capture();
 _refreshFuture=std::async(std::launch::async,[target] { auto result=Collect(target); WakeUi(); return result; }); MarkUpdated();
}

TargetResult<ETWView::Snapshot> ETWView::Collect(TargetToken target) {
	TargetResult<Snapshot> result{target};
	if (!target.IsCurrent()) return result;
	auto& _sessions=result.Value._sessions;
	auto& _providers=result.Value._providers;

	if (target.Remote) {
		auto remoteSessions = RemoteClient::GetEtwSessions();
		const bool firstOk = RemoteClient::LastRequestSucceeded();
		if (!firstOk || !target.IsCurrent()) return result;
		auto remoteProviders = RemoteClient::GetEtwProviders();
		const bool secondOk = RemoteClient::LastRequestSucceeded();
		if (!secondOk || !target.IsCurrent()) return result;
		_sessions.clear();
		_providers.clear();
		for (const auto& s : remoteSessions) {
			SessionInfo info;
			int chars = ::MultiByteToWideChar(CP_UTF8, 0, s.Name, -1, nullptr, 0);
			info.Name.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0)
				::MultiByteToWideChar(CP_UTF8, 0, s.Name, -1, info.Name.data(), chars);
			info.BufferSizeMb = s.BufferSize;
			info.BuffersWritten = s.BuffersWritten;
			info.EventsLost = s.EventsLost;
			info.LogFileMode = s.LogFileMode;
			_sessions.push_back(std::move(info));
		}


		for (const auto& p : remoteProviders) {
			ProviderInfo info;
			int chars = ::MultiByteToWideChar(CP_UTF8, 0, p.Name, -1, nullptr, 0);
			info.Name.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0)
				::MultiByteToWideChar(CP_UTF8, 0, p.Name, -1, info.Name.data(), chars);
			chars = ::MultiByteToWideChar(CP_UTF8, 0, p.Guid, -1, nullptr, 0);
			info.Guid.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0)
				::MultiByteToWideChar(CP_UTF8, 0, p.Guid, -1, info.Guid.data(), chars);
			_providers.push_back(std::move(info));
		}

		LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu ETW sessions, %zu providers (remote)", _sessions.size(), _providers.size());
		result.Succeeded=true; return result;
	}

	_sessions.clear();
	_providers.clear();

	constexpr ULONG maxSessionCount = 64;
	std::vector<std::vector<BYTE>> sessionBuffers;
	std::vector<PEVENT_TRACE_PROPERTIES> properties;
	sessionBuffers.reserve(maxSessionCount);
	properties.reserve(maxSessionCount);

	for (ULONG i = 0; i < maxSessionCount; i++) {
		sessionBuffers.emplace_back(sizeof(EVENT_TRACE_PROPERTIES) + 2048, 0);
		auto prop = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(sessionBuffers.back().data());
		prop->Wnode.BufferSize = static_cast<ULONG>(sessionBuffers.back().size());
		prop->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
		prop->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 1024;
		properties.push_back(prop);
	}

	ULONG sessionCount = maxSessionCount;
	auto status = ::QueryAllTraces(properties.data(), maxSessionCount, &sessionCount);
	if (status != ERROR_SUCCESS) return result;
	if (status == ERROR_SUCCESS) {
		for (ULONG i = 0; i < sessionCount; i++) {
			const auto prop = properties[i];
			SessionInfo info;
			info.Name = reinterpret_cast<PCWSTR>(reinterpret_cast<const BYTE*>(prop) + prop->LoggerNameOffset);
			info.BufferSizeMb = prop->BufferSize;
			info.BuffersWritten = prop->BuffersWritten;
			info.EventsLost = prop->EventsLost;
			info.LogFileMode = prop->LogFileMode;
			_sessions.push_back(std::move(info));
		}
	}

	ULONG providerSize = 0;
	status = ::TdhEnumerateProviders(nullptr, &providerSize);
	if (status == ERROR_INSUFFICIENT_BUFFER && providerSize > 0) {
		std::vector<BYTE> providerBuffer(providerSize);
		auto providerInfo = reinterpret_cast<PPROVIDER_ENUMERATION_INFO>(providerBuffer.data());
		status = ::TdhEnumerateProviders(providerInfo, &providerSize);
		if (status == ERROR_SUCCESS) {
			for (ULONG i = 0; i < providerInfo->NumberOfProviders; i++) {
				const auto& provider = providerInfo->TraceProviderInfoArray[i];
				ProviderInfo info;
				info.Name = reinterpret_cast<PCWSTR>(providerBuffer.data() + provider.ProviderNameOffset);
				info.Guid = GuidToString(provider.ProviderGuid);
				_providers.push_back(std::move(info));
			}
		}
	}

	if (status != ERROR_SUCCESS) return result;
	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu ETW sessions, %zu providers", _sessions.size(), _providers.size());

	result.Succeeded=true; return result;
}

void ETWView::BuildSessionsTable() {
	auto filter = GetFilterTextLower();
	if (BeginTable("etwSessionsTable", 5, ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable |
		ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
		ImGuiTableFlags_Hideable | ImGuiTableFlags_NoSavedSettings)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 385.0f);
		TableSetupColumn("Buffer Size (MB)");
		TableSetupColumn("Buffers Written");
		TableSetupColumn("Events Lost");
		TableSetupColumn("Mode");
		TableHeadersRow();

		for (const auto& session : _sessions) {
			if (!filter.IsEmpty()) {
				CString haystack((session.Name + L" " + LoggerModeToString(session.LogFileMode)).c_str());
				haystack.MakeLower();
				if (haystack.Find(filter) < 0)
					continue;
			}

			TableNextRow();
			TableSetColumnIndex(0);
			Text("%ws", session.Name.c_str());
			TableSetColumnIndex(1);
			Text("%u", session.BufferSizeMb);
			TableSetColumnIndex(2);
			Text("%u", session.BuffersWritten);
			TableSetColumnIndex(3);
			Text("%u", session.EventsLost);
			TableSetColumnIndex(4);
			Text("%ws", LoggerModeToString(session.LogFileMode).c_str());
		}

		EndTable();
	}
}

void ETWView::BuildProvidersTable() {
	auto filter = GetFilterTextLower();
	if (BeginTable("etwProvidersTable", 2, ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable |
		ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
		ImGuiTableFlags_Hideable | ImGuiTableFlags_NoSavedSettings)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 470.0f);
		TableSetupColumn("Guid", ImGuiTableColumnFlags_WidthFixed, 310.0f);
		TableHeadersRow();

		for (const auto& provider : _providers) {
			if (!filter.IsEmpty()) {
				CString haystack((provider.Name + L" " + provider.Guid).c_str());
				haystack.MakeLower();
				if (haystack.Find(filter) < 0)
					continue;
			}

			TableNextRow();
			TableSetColumnIndex(0);
			Text("%ws", provider.Name.c_str());
			TableSetColumnIndex(1);
			Text("%ws", provider.Guid.c_str());
		}

		EndTable();
	}
}



void ETWView::ResetForTargetChange() { _refreshRequested=_refreshFailed=false; _started=false; _sessions.clear(); _providers.clear(); }
