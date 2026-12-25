#include "pch.h"
#include "KernelTimersView.h"

#include "ImGuiExt.h"
#include "NativeSystem.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include "LoggerView.h"

KernelTimersView::KernelTimersView() : ViewBase(3000) {
}

void KernelTimersView::Refresh() { _refreshRequested=true; PollAsyncResults(); }
void KernelTimersView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) { _rows=std::move(result.Value._rows); _refreshFailed=false; MarkUpdated(); } else if(result.Target.IsCurrent()) _refreshFailed=true; }
  catch(const std::exception& error) { _refreshFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"KernelTimersView refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid() || !_refreshRequested) return;
 _refreshRequested=false; auto target=TargetToken::Capture();
 _refreshFuture=std::async(std::launch::async,[target] { auto result=Collect(target); WakeUi(); return result; }); MarkUpdated();
}

TargetResult<KernelTimersView::Snapshot> KernelTimersView::Collect(TargetToken target) {
	TargetResult<Snapshot> result{target};
	if(!target.IsCurrent()) return result;
	auto& _rows=result.Value._rows;

	if (target.Remote) {
		auto remote = RemoteClient::GetInterruptInfo();
		const bool ok = RemoteClient::LastRequestSucceeded();
		if (!ok || !target.IsCurrent()) return result;
		_rows.clear();
		_rows.reserve(remote.size());
		for (ULONG i = 0; i < static_cast<ULONG>(remote.size()); i++) {
			TimerCpuRow row{};
			row.Cpu = i;
			row.ContextSwitches = remote[i].ContextSwitches;
			row.DpcCount = remote[i].DpcCount;
			row.DpcRate = remote[i].DpcRate;
			row.TimeIncrement = remote[i].TimeIncrement;
			row.DpcBypassCount = remote[i].DpcBypassCount;
			row.ApcBypassCount = remote[i].ApcBypassCount;
			_rows.push_back(std::move(row));
		}
		LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu DPC timer entries (remote)", _rows.size());
		result.Succeeded=true; return result;
	}

	_rows.clear();

	SYSTEM_INFO sysInfo{};
	::GetSystemInfo(&sysInfo);
	const auto cpuCount = sysInfo.dwNumberOfProcessors == 0 ? 1u : sysInfo.dwNumberOfProcessors;
	const auto bufferSize = sizeof(SYSTEM_INTERRUPT_INFORMATION_PRIVATE) * cpuCount;

	std::vector<BYTE> buffer(bufferSize);
	if (!NT_SUCCESS(::NtQuerySystemInformation(SystemInterruptInformationClass, buffer.data(), static_cast<ULONG>(buffer.size()), nullptr)))
		return result;

	auto entries = reinterpret_cast<SYSTEM_INTERRUPT_INFORMATION_PRIVATE*>(buffer.data());
	_rows.reserve(cpuCount);
	for (ULONG i = 0; i < cpuCount; i++) {
		TimerCpuRow row{};
		row.Cpu = i;
		row.ContextSwitches = entries[i].ContextSwitches;
		row.DpcCount = entries[i].DpcCount;
		row.DpcRate = entries[i].DpcRate;
		row.TimeIncrement = entries[i].TimeIncrement;
		row.DpcBypassCount = entries[i].DpcBypassCount;
		row.ApcBypassCount = entries[i].ApcBypassCount;
		_rows.push_back(std::move(row));
	}

	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %zu DPC timer entries across %lu CPUs", _rows.size(), cpuCount);

	result.Succeeded=true; return result;
}

void KernelTimersView::BuildWindow() {
	if(_refreshFuture.valid()) ImGui::TextDisabled("Refreshing...");
	else if(_refreshFailed) ImGui::TextDisabled("Refresh failed; cached data retained. Use Refresh to retry.");
	else ImGui::TextUnformatted(" ");
	PollAsyncResults();
	BuildToolBar();
	if (IsUpdateDue()) {
		Refresh();
		MarkUpdated();
	}
	BuildTable();
}

void KernelTimersView::BuildToolBar() {
	ImGui::Separator();
	DrawUpdateIntervalToolbar("##KernelTimersInterval", false);
}

void KernelTimersView::BuildTable() {
	ImGui::TextUnformatted("This pass exposes per-CPU interrupt and DPC timing counters. Full DPC and IO timer enumeration still needs new KWinSys driver IOCTLs.");
	ImGui::Separator();

	if (ImGui::BeginTable("##KernelTimersTable", 7,
		ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY |
		ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable)) {
		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("CPU");
		ImGui::TableSetupColumn("Context Switches");
		ImGui::TableSetupColumn("DPC Count");
		ImGui::TableSetupColumn("DPC Rate");
		ImGui::TableSetupColumn("Time Increment");
		ImGui::TableSetupColumn("DPC Bypass");
		ImGui::TableSetupColumn("APC Bypass");
		ImGui::TableHeadersRow();

		for (const auto& row : _rows) {
			ImGui::TableNextRow();
			ImGui::TableSetColumnIndex(0);
			ImGui::Text("%lu", row.Cpu);
			ImGui::TableSetColumnIndex(1);
			ImGui::Text("%lu", row.ContextSwitches);
			ImGui::TableSetColumnIndex(2);
			ImGui::Text("%lu", row.DpcCount);
			ImGui::TableSetColumnIndex(3);
			ImGui::Text("%lu", row.DpcRate);
			ImGui::TableSetColumnIndex(4);
			ImGui::Text("%lu", row.TimeIncrement);
			ImGui::TableSetColumnIndex(5);
			ImGui::Text("%lu", row.DpcBypassCount);
			ImGui::TableSetColumnIndex(6);
			ImGui::Text("%lu", row.ApcBypassCount);
		}
		ImGui::EndTable();
	}
}

void KernelTimersView::ResetForTargetChange() { _refreshRequested=_refreshFailed=false; _rows.clear(); }
