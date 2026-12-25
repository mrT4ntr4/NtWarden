#include "pch.h"
#include "MiniFilterView.h"
#include "ImGuiExt.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include "LoggerView.h"
#include "Utils.h"
#include <fltUser.h>

#pragma comment(lib, "FltLib.lib")

ImGuiTableFlags MiniFilterView::table_flags =
	ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths |
	ImGuiTableFlags_ScrollY |
	ImGuiTableFlags_BordersV |
	ImGuiTableFlags_BordersOuterH |
	ImGuiTableFlags_RowBg |
	ImGuiTableFlags_Sortable |
	ImGuiTableFlags_ContextMenuInBody |
	ImGuiTableFlags_SortTristate |
	ImGuiTableFlags_Resizable;

void MiniFilterView::Refresh() { _requestFilters=true; PollAsyncResults(); }
TargetResult<MiniFilterView::Snapshot> MiniFilterView::CollectFilters(TargetToken target) {
 TargetResult<Snapshot> result{target}; if(!target.IsCurrent()) return result;

	if (target.Remote) {
		auto remote = RemoteClient::GetMiniFilters();
		const bool ok = RemoteClient::LastRequestSucceeded();
		if (!ok || !target.IsCurrent()) return result;
		result.Value.FilterRows.clear();
		for (const auto& m : remote) {
			MiniFilterEntry entry{};
			int chars;
			chars = ::MultiByteToWideChar(CP_UTF8, 0, m.Name, -1, nullptr, 0);
			entry.FilterName.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, m.Name, -1, entry.FilterName.data(), chars);
			chars = ::MultiByteToWideChar(CP_UTF8, 0, m.Altitude, -1, nullptr, 0);
			entry.Altitude.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, m.Altitude, -1, entry.Altitude.data(), chars);
			entry.NumberOfInstances = m.Instances;
			entry.FrameID = m.FrameId;
			result.Value.FilterRows.push_back(std::move(entry));
		}
	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu minifilter drivers (remote)", result.Value.FilterRows.size());
		result.Succeeded=true; return result;
	}

	result.Value.FilterRows.clear();
	HANDLE hFind = INVALID_HANDLE_VALUE;
	BYTE buffer[4096];
	PFILTER_AGGREGATE_STANDARD_INFORMATION info;
	DWORD bytesReturned = 0;

	HRESULT hr = FilterFindFirst(
		FilterAggregateStandardInformation,
		buffer,
		sizeof(buffer),
		&bytesReturned,
		&hFind);

	while (SUCCEEDED(hr)) {
		info = (PFILTER_AGGREGATE_STANDARD_INFORMATION)buffer;

		while ((PBYTE)info < buffer + bytesReturned) {
			MiniFilterEntry entry{};

			if (info->Flags == FLTFL_ASI_IS_MINIFILTER) {
				auto& mf = info->Type.MiniFilter;

				if (mf.FilterNameLength > 0) {
					entry.FilterName.assign(
						(PCWSTR)((PBYTE)info + mf.FilterNameBufferOffset),
						mf.FilterNameLength / sizeof(WCHAR));
				}
				if (mf.FilterAltitudeLength > 0) {
					entry.Altitude.assign(
						(PCWSTR)((PBYTE)info + mf.FilterAltitudeBufferOffset),
						mf.FilterAltitudeLength / sizeof(WCHAR));
				}
				entry.FrameID = mf.FrameID;
				entry.NumberOfInstances = mf.NumberOfInstances;
				result.Value.FilterRows.push_back(std::move(entry));
			}
			else if (info->Flags == FLTFL_ASI_IS_LEGACYFILTER) {
				auto& lf = info->Type.LegacyFilter;

				if (lf.FilterNameLength > 0) {
					entry.FilterName.assign(
						(PCWSTR)((PBYTE)info + lf.FilterNameBufferOffset),
						lf.FilterNameLength / sizeof(WCHAR));
				}
				if (lf.FilterAltitudeLength > 0) {
					entry.Altitude.assign(
						(PCWSTR)((PBYTE)info + lf.FilterAltitudeBufferOffset),
						lf.FilterAltitudeLength / sizeof(WCHAR));
				}
				entry.FrameID = 0;
				entry.NumberOfInstances = 0;
				result.Value.FilterRows.push_back(std::move(entry));
			}

			if (info->NextEntryOffset == 0)
				break;
			info = (PFILTER_AGGREGATE_STANDARD_INFORMATION)((PBYTE)info + info->NextEntryOffset);
		}

		hr = FilterFindNext(
			hFind,
			FilterAggregateStandardInformation,
			buffer,
			sizeof(buffer),
			&bytesReturned);
	}

	if (hFind != INVALID_HANDLE_VALUE)
		FilterFindClose(hFind);

	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu minifilter drivers", result.Value.FilterRows.size());

	result.Succeeded=hr==HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS); return result;
}

static void EnumFilterInstances(const std::wstring& filterName, std::vector<MiniFilterInstanceEntry>& instances, bool* succeeded=nullptr, TargetToken target=TargetToken::Capture()) {
	if(succeeded) *succeeded=false;
	if (target.Remote) {
		auto narrow = Utils::WideToUtf8(filterName.c_str());
		auto remote = RemoteClient::GetFilterInstances(narrow);
		const bool ok = RemoteClient::LastRequestSucceeded();
		if (!ok || !target.IsCurrent()) return;
		instances.clear();
		for (const auto& fi : remote) {
			MiniFilterInstanceEntry inst{};
			int chars;
			chars = ::MultiByteToWideChar(CP_UTF8, 0, fi.InstanceName, -1, nullptr, 0);
			inst.InstanceName.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, fi.InstanceName, -1, inst.InstanceName.data(), chars);
			chars = ::MultiByteToWideChar(CP_UTF8, 0, fi.VolumeName, -1, nullptr, 0);
			inst.VolumeName.resize(chars > 0 ? chars - 1 : 0);
			if (chars > 0) ::MultiByteToWideChar(CP_UTF8, 0, fi.VolumeName, -1, inst.VolumeName.data(), chars);
			instances.push_back(std::move(inst));
		}
		if(succeeded) *succeeded=true;
		return;
	}

	instances.clear();
	HANDLE hFind = INVALID_HANDLE_VALUE;
	BYTE buffer[4096];
	DWORD bytesReturned = 0;

	HRESULT hr = FilterInstanceFindFirst(
		filterName.c_str(),
		InstanceFullInformation,
		buffer,
		sizeof(buffer),
		&bytesReturned,
		&hFind);

	while (SUCCEEDED(hr)) {
		auto info = (PINSTANCE_FULL_INFORMATION)buffer;

		while ((PBYTE)info < buffer + bytesReturned) {
			MiniFilterInstanceEntry inst{};

			if (info->InstanceNameLength > 0) {
				inst.InstanceName.assign(
					(PCWSTR)((PBYTE)info + info->InstanceNameBufferOffset),
					info->InstanceNameLength / sizeof(WCHAR));
			}
			if (info->VolumeNameLength > 0) {
				inst.VolumeName.assign(
					(PCWSTR)((PBYTE)info + info->VolumeNameBufferOffset),
					info->VolumeNameLength / sizeof(WCHAR));
			}

			instances.push_back(std::move(inst));

			if (info->NextEntryOffset == 0)
				break;
			info = (PINSTANCE_FULL_INFORMATION)((PBYTE)info + info->NextEntryOffset);
		}

		hr = FilterInstanceFindNext(
			hFind,
			InstanceFullInformation,
			buffer,
			sizeof(buffer),
			&bytesReturned);
	}

	if (hFind != INVALID_HANDLE_VALUE)
		FilterInstanceFindClose(hFind);
	if(succeeded) *succeeded=hr==HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS);
}

void MiniFilterView::RequestInstances(const std::wstring& name) {
 // Row selection must not publish a completed refresh while the table owns
 // references into _filters. The next frame's poll starts this request.
 _requestInstances=name;
}
void MiniFilterView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) {
   if(result.Value.Filters) { _filters=std::move(result.Value.FilterRows); _instances.clear(); _selectedFilter=-1; _selectedFilterName.clear(); }
   else if(result.Value.Name==_selectedFilterName) _instances=std::move(result.Value.Instances);
   _loadFailed=false;
  } else if(result.Target.IsCurrent()) _loadFailed=true;
  } catch(const std::exception& error) { _loadFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"Filter refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid()) return;
 auto target=TargetToken::Capture();
 if(_requestFilters) {
  _requestFilters=false; _requestInstances.clear();
  _refreshFuture=std::async(std::launch::async,[target] { auto result=CollectFilters(target); WakeUi(); return result; });
 } else if(!_requestInstances.empty()) {
  auto name=std::move(_requestInstances); _requestInstances.clear();
  _refreshFuture=std::async(std::launch::async,[target,name] {
   TargetResult<Snapshot> result{target}; result.Value.Filters=false; result.Value.Name=name;
   if(!target.IsCurrent()) return result;
   EnumFilterInstances(name,result.Value.Instances,&result.Succeeded,target); WakeUi(); return result;
  });
 }
}
void MiniFilterView::BuildWindow() {
	PollAsyncResults();
	if(_loadFailed) ImGui::TextDisabled("Filter refresh failed; cached data retained.");
	if(_refreshFuture.valid()) ImGui::TextDisabled("Refreshing filters...");
	if (_needsRefresh) {
		Refresh();
		_needsRefresh = false;
	}

	ImGui::Text("MiniFilter Drivers (%d)", (int)_filters.size());

	const float TEXT_BASE_HEIGHT = ImGui::GetTextLineHeightWithSpacing();

	float filterTableHeight = TEXT_BASE_HEIGHT * 14;
	if (ImGui::BeginTable("MiniFiltersTable", 4, table_flags, ImVec2(0.0f, filterTableHeight))) {
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed);
		ImGui::TableSetupColumn("Altitude", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		ImGui::TableSetupColumn("Instances", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		ImGui::TableSetupColumn("Frame", ImGuiTableColumnFlags_WidthFixed, 60.0f);
		ImGui::TableHeadersRow();

		ImGuiListClipper clipper;
		clipper.Begin((int)_filters.size());
		while (clipper.Step()) {
			for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; row++) {
				auto& f = _filters[row];
				auto name = Utils::WideToUtf8(f.FilterName.c_str());
				auto alt = Utils::WideToUtf8(f.Altitude.c_str());

				ImGui::PushID(row);
				ImGui::TableNextRow();

				ImGui::TableNextColumn();
				bool selected = (_selectedFilter == row);
				if (ImGui::Selectable(name.c_str(), selected,
					ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowItemOverlap)) {
					if (_selectedFilterName != f.FilterName) _instances.clear();
					_selectedFilter = row;
					_selectedFilterName = f.FilterName;
					RequestInstances(_selectedFilterName);
				}

				ImGui::TableNextColumn();
				ImGui::Text("%s", alt.c_str());

				ImGui::TableNextColumn();
				ImGui::Text("%lu", f.NumberOfInstances);

				ImGui::TableNextColumn();
				ImGui::Text("%lu", f.FrameID);

				ImGui::PopID();
			}
		}
		ImGui::EndTable();
	}

	ImGui::Separator();

	if (_selectedFilter >= 0 && _selectedFilter < (int)_filters.size()) {
		auto selName = Utils::WideToUtf8(_filters[_selectedFilter].FilterName.c_str());
		ImGui::Text("Instances for: %s (%d)", selName.c_str(), (int)_instances.size());

		if (ImGui::BeginTable("FilterInstancesTable", 2, table_flags, ImVec2(0.0f, TEXT_BASE_HEIGHT * 8))) {
			ImGui::TableSetupScrollFreeze(0, 1);
			ImGui::TableSetupColumn("Instance Name", ImGuiTableColumnFlags_WidthFixed);
			ImGui::TableSetupColumn("Volume", ImGuiTableColumnFlags_WidthFixed);
			ImGui::TableHeadersRow();

			for (int i = 0; i < (int)_instances.size(); i++) {
				auto& inst = _instances[i];
				ImGui::TableNextRow();

				ImGui::TableNextColumn();
				auto instName = Utils::WideToUtf8(inst.InstanceName.c_str());
				ImGui::Text("%s", instName.c_str());

				ImGui::TableNextColumn();
				auto volName = Utils::WideToUtf8(inst.VolumeName.c_str());
				ImGui::Text("%s", volName.c_str());
			}
			ImGui::EndTable();
		}
	}
	else {
		ImGui::TextDisabled("Select a filter above to see its instances");
	}
}

void MiniFilterView::ResetForTargetChange() { _requestFilters=false; _requestInstances.clear(); _filters.clear(); _instances.clear(); _selectedFilter = -1; _selectedFilterName.clear(); _needsRefresh = true; _loadFailed = false; }
