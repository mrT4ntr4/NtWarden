#include "pch.h"
#include "imgui.h"
#include "IPCView.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include "LoggerView.h"

#include <algorithm>
#include <Rpc.h>

#pragma comment(lib, "Rpcrt4.lib")

using namespace ImGui;

namespace {
	std::wstring GuidToString(const UUID& guid) {
		WCHAR buffer[64]{};
		::StringFromGUID2(guid, buffer, _countof(buffer));
		return buffer;
	}

	std::wstring RpcWideToString(const RPC_WSTR text) {
		if (!text || !text[0])
			return {};
		return std::wstring(reinterpret_cast<const wchar_t*>(text));
	}

	bool MatchFilter(const CString& filter, const std::wstring& value) {
		if (filter.IsEmpty())
			return true;

		CString text(value.c_str());
		text.MakeLower();
		return text.Find(filter) >= 0;
	}
}

IPCView::IPCView() : ViewBase(0) {
}

void IPCView::RefreshNow() {
	Refresh();
	MarkUpdated();
}

void IPCView::BuildWindow() {
	if(_refreshFuture.valid()) ImGui::TextDisabled("Refreshing...");
	else if(_refreshFailed) ImGui::TextDisabled("Refresh failed; cached data retained. Use Refresh to retry.");
	else ImGui::TextUnformatted(" ");
	PollAsyncResults();
	if (!_started) { _started=true; Refresh(); }
	BuildToolBar();
	if (BeginTabBar("IpcTabBar")) {
		if (BeginTabItem("RPC Endpoints")) {
			BuildRpcTable();
			EndTabItem();
		}
		if (BeginTabItem("Named Pipes")) {
			BuildNamedPipesTable();
			EndTabItem();
		}
		EndTabBar();
	}
}

void IPCView::BuildToolBar() {
	DrawFilterToolbar();
}

void IPCView::Refresh() { _refreshRequested=true; PollAsyncResults(); }
void IPCView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) { _rpcEndpoints=std::move(result.Value._rpcEndpoints); _namedPipes=std::move(result.Value._namedPipes); _refreshFailed=false; MarkUpdated(); } else if(result.Target.IsCurrent()) _refreshFailed=true; }
  catch(const std::exception& error) { _refreshFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"IPCView refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid() || !_refreshRequested) return;
 _refreshRequested=false; auto target=TargetToken::Capture();
 _refreshFuture=std::async(std::launch::async,[target] { auto result=Collect(target); WakeUi(); return result; }); MarkUpdated();
}

TargetResult<IPCView::Snapshot> IPCView::Collect(TargetToken target) {
	TargetResult<Snapshot> result{target};
	if (!target.IsCurrent()) return result;
	auto& _rpcEndpoints=result.Value._rpcEndpoints;
	auto& _namedPipes=result.Value._namedPipes;

	if (target.Remote) {
		auto remoteRpc = RemoteClient::GetRpcEndpoints();
		const bool firstOk = RemoteClient::LastRequestSucceeded();
		if (!firstOk || !target.IsCurrent()) return result;
		auto remotePipes = RemoteClient::GetNamedPipes();
		const bool secondOk = RemoteClient::LastRequestSucceeded();
		if (!secondOk || !target.IsCurrent()) return result;
		_rpcEndpoints.clear();
		_namedPipes.clear();
		for (const auto& r : remoteRpc) {
			RpcEndpointInfo item;
			int chars;
			chars = ::MultiByteToWideChar(CP_UTF8, 0, r.InterfaceId, -1, nullptr, 0);
			item.InterfaceId.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, r.InterfaceId, -1, item.InterfaceId.data(), chars);
			item.MajorVersion = r.MajorVersion;
			item.MinorVersion = r.MinorVersion;
			chars = ::MultiByteToWideChar(CP_UTF8, 0, r.Binding, -1, nullptr, 0);
			item.Binding.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, r.Binding, -1, item.Binding.data(), chars);
			chars = ::MultiByteToWideChar(CP_UTF8, 0, r.Annotation, -1, nullptr, 0);
			item.Annotation.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, r.Annotation, -1, item.Annotation.data(), chars);
			_rpcEndpoints.push_back(std::move(item));
		}


		for (const auto& p : remotePipes) {
			NamedPipeInfo item;
			int chars = ::MultiByteToWideChar(CP_UTF8, 0, p.Name, -1, nullptr, 0);
			item.Name.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, p.Name, -1, item.Name.data(), chars);
			_namedPipes.push_back(std::move(item));
		}
	}
	else {
		_rpcEndpoints.clear();
		_namedPipes.clear();
		RPC_EP_INQ_HANDLE inquiry = nullptr;
		auto status = ::RpcMgmtEpEltInqBegin(
			nullptr,
			RPC_C_EP_ALL_ELTS,
			nullptr,
			RPC_C_VERS_ALL,
			nullptr,
			&inquiry);

		if(status!=RPC_S_OK) return result;
		if (status == RPC_S_OK) {
			for (;;) {
				RPC_IF_ID ifId{};
				RPC_BINDING_HANDLE binding = nullptr;
				UUID objectUuid{};
				RPC_WSTR annotation = nullptr;

				status = ::RpcMgmtEpEltInqNext(
					inquiry,
					&ifId,
					&binding,
					&objectUuid,
					&annotation);
				if (status != RPC_S_OK)
					break;

				RPC_WSTR bindingText = nullptr;
				if (::RpcBindingToStringBindingW(binding, &bindingText) == RPC_S_OK) {
					RpcEndpointInfo item;
					item.InterfaceId = GuidToString(ifId.Uuid);
					item.MajorVersion = ifId.VersMajor;
					item.MinorVersion = ifId.VersMinor;
					item.Binding = RpcWideToString(bindingText);
					item.Annotation = RpcWideToString(annotation);
					_rpcEndpoints.push_back(std::move(item));
					::RpcStringFreeW(&bindingText);
				}

				if (annotation)
					::RpcStringFreeW(&annotation);
				if (binding)
					::RpcBindingFree(&binding);
			}
			::RpcMgmtEpEltInqDone(&inquiry);
			if(status!=RPC_X_NO_MORE_ENTRIES) return result;
		}

		WIN32_FIND_DATAW data{};
		auto find = ::FindFirstFileW(L"\\\\.\\pipe\\*", &data);
		if (find != INVALID_HANDLE_VALUE) {
			do {
				if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
					NamedPipeInfo item;
					item.Name = data.cFileName;
					_namedPipes.push_back(std::move(item));
				}
			} while (::FindNextFileW(find, &data));
			auto error=::GetLastError(); ::FindClose(find);
			if(error!=ERROR_NO_MORE_FILES) return result;
		} else if(::GetLastError()!=ERROR_FILE_NOT_FOUND) return result;
	}

	std::sort(_rpcEndpoints.begin(), _rpcEndpoints.end(), [](const auto& left, const auto& right) {
		auto cmp = _wcsicmp(left.InterfaceId.c_str(), right.InterfaceId.c_str());
		if (cmp != 0)
			return cmp < 0;
		return _wcsicmp(left.Binding.c_str(), right.Binding.c_str()) < 0;
	});
	std::sort(_namedPipes.begin(), _namedPipes.end(), [](const auto& left, const auto& right) {
		return _wcsicmp(left.Name.c_str(), right.Name.c_str()) < 0;
	});

	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu RPC endpoints and %zu named pipes", _rpcEndpoints.size(), _namedPipes.size());

	result.Succeeded=true; return result;
}

void IPCView::BuildRpcTable() {
	Text("RPC Endpoints: %zu", _rpcEndpoints.size());
	Separator();

	auto filter = GetFilterTextLower();
	if (BeginTable("ipcRpcTable", 4, ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable |
		ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
		ImGuiTableFlags_Hideable | ImGuiTableFlags_NoSavedSettings)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Interface", ImGuiTableColumnFlags_WidthFixed, CalcTextSize("{00000000-0000-0000-0000-000000000000}").x);
		TableSetupColumn("Version");
		TableSetupColumn("Binding");
		TableSetupColumn("Annotation");
		TableHeadersRow();

		const auto drawCell = [](const std::wstring& value) {
			const float available = GetContentRegionAvail().x;
			Text("%ws", value.c_str());
			if (GetItemRectSize().x > available && IsItemHovered(ImGuiHoveredFlags_DelayShort) && BeginTooltip()) {
				PushTextWrapPos(GetFontSize() * 45.0f);
				Text("%ws", value.c_str());
				PopTextWrapPos();
				EndTooltip();
			}
		};
		for (const auto& item : _rpcEndpoints) {
			CStringW version;
			version.Format(L"%u.%u", item.MajorVersion, item.MinorVersion);
			auto versionText = std::wstring(version.GetString());
			if (!filter.IsEmpty() &&
				!MatchFilter(filter, item.InterfaceId) &&
				!MatchFilter(filter, versionText) &&
				!MatchFilter(filter, item.Binding) &&
				!MatchFilter(filter, item.Annotation))
				continue;

			TableNextRow();
			TableSetColumnIndex(0);
			drawCell(item.InterfaceId);
			TableSetColumnIndex(1);
			Text("%ws", versionText.c_str());
			TableSetColumnIndex(2);
			drawCell(item.Binding);
			TableSetColumnIndex(3);
			drawCell(item.Annotation);
		}

		EndTable();
	}
}

void IPCView::BuildNamedPipesTable() {
	Text("Named Pipes: %zu", _namedPipes.size());
	Separator();

	auto filter = GetFilterTextLower();
	if (BeginTable("ipcNamedPipesTable", 1, ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable |
		ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg | ImGuiTableFlags_NoSavedSettings)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Pipe Name");
		TableHeadersRow();

		for (const auto& item : _namedPipes) {
			if (!filter.IsEmpty() && !MatchFilter(filter, item.Name))
				continue;

			TableNextRow();
			TableSetColumnIndex(0);
			Text("%ws", item.Name.c_str());
		}

		EndTable();
	}
}

void IPCView::ResetForTargetChange() { _refreshRequested=_refreshFailed=false; _started=false; _rpcEndpoints.clear(); _namedPipes.clear(); }
