#include "pch.h"
#include "imgui.h"
#include "HypervisorHookView.h"
#include "RemoteClient.h"
#include "TargetToken.h"
#include "RenderPolicy.h"
#include "LoggerView.h"
#include "../WinSys/CpuTiming.h"
#include <intrin.h>

using namespace ImGui;

HypervisorHookView::HypervisorHookView() : ViewBase(0) {}

void HypervisorHookView::RefreshNow() { ScanHypervisorHooks(); MarkUpdated(); }

void HypervisorHookView::BuildWindow() { BuildHypervisorHookTable(); }

void HypervisorHookView::ScanHypervisorHooks() { _started=true; _refreshRequested=true; PollAsyncResults(); }
void HypervisorHookView::PollAsyncResults() {
 if(_refreshFuture.valid() && _refreshFuture.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
  try { auto result=_refreshFuture.get(); if(result.CanPublish()) { _hypervisorHooks=std::move(result.Value); _refreshFailed=false; MarkUpdated(); } else if(result.Target.IsCurrent()) _refreshFailed=true; }
  catch(const std::exception& error) { _refreshFailed=true; LoggerView::AddLog(LoggerView::UserModeLog,"HypervisorHookView refresh failed: %s",error.what()); }
 }
 if(_refreshFuture.valid() || !_refreshRequested) return;
 _refreshRequested=false; auto target=TargetToken::Capture();
 _refreshFuture=std::async(std::launch::async,[target] { auto result=Collect(target); WakeUi(); return result; });
}
TargetResult<std::vector<HypervisorHookView::HypervisorHookEntry>> HypervisorHookView::Collect(TargetToken target) {
 TargetResult<std::vector<HypervisorHookEntry>> result{target}; if(!target.IsCurrent()) return result; auto& _hypervisorHooks=result.Value;


	if (target.Remote) {
		auto remoteEntries = RemoteClient::GetHypervisorHooks();
		const bool ok = RemoteClient::LastRequestSucceeded();
		if (!ok || !target.IsCurrent()) return result;
		_hypervisorHooks.clear();
		for (auto& re : remoteEntries) {
			HypervisorHookEntry entry;
			entry.FunctionName = re.FunctionName;
			entry.AvgCycles = CpuTiming::IsUsable(re.AvgCycles) ? re.AvgCycles : 0;
			entry.BaselineCycles = CpuTiming::IsUsable(re.BaselineCycles) ? re.BaselineCycles : 0;
			entry.TimingAnomaly = entry.AvgCycles && entry.BaselineCycles && re.TimingAnomaly != 0;
			_hypervisorHooks.push_back(std::move(entry));
		}
		result.Succeeded=true;
		return result;
	}

	const auto baseline = CpuTiming::MeasureAverage(1000, [] {});
	constexpr struct { int leaf; const char* name; unsigned long long threshold; } leaves[] = {
		{ 0, "CPUID (leaf 0)", 1000 },
		{ 1, "CPUID (leaf 1)", 1000 },
		{ 0x40000000, "CPUID (leaf 0x40000000)", 1500 },
		{ static_cast<int>(0x80000001u), "CPUID (leaf 0x80000001)", 1000 },
	};
	for (const auto& leaf : leaves) {
		const auto cycles = CpuTiming::MeasureAverage(1000, [&] {
			int registers[4];
			__cpuid(registers, leaf.leaf);
		});
		_hypervisorHooks.push_back({ leaf.name, 0, cycles, baseline, baseline != 0 && cycles > leaf.threshold });
	}
	result.Succeeded=true; return result;
}

void HypervisorHookView::BuildHypervisorHookTable() {
	PollAsyncResults();
	ImGui::TextDisabled("%s",_refreshFuture.valid()?"Refreshing...":_refreshFailed?"Refresh failed; cached data retained. Use Refresh to retry.":" ");
	if (!_started) ScanHypervisorHooks();
	if (_hypervisorHooks.empty()) return;

	int anomalyCount = 0;
	int unavailableCount = 0;
	for (const auto& entry : _hypervisorHooks) {
		if (!entry.AvgCycles || !entry.BaselineCycles) ++unavailableCount;
		if (entry.TimingAnomaly) ++anomalyCount;
	}

	if (anomalyCount > 0)
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "%d measured operations exceeded their timing threshold.", anomalyCount);
	else if (!unavailableCount)
		TextUnformatted("All measured operations were within their timing thresholds.");

	TextDisabled("Timing varies by CPU and virtualization. Thresholds are heuristic.");
	Separator();

	if (BeginTable("hvHookTable", 4, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Operation");
		TableSetupColumn("Avg Cycles", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableSetupColumn("Baseline", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 120.0f);
		TableHeadersRow();

		for (const auto& entry : _hypervisorHooks) {
			TableNextRow();
			if (entry.TimingAnomaly) TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(180, 100, 0, 60));
			TableSetColumnIndex(0); Text("%s", entry.FunctionName.c_str());
			TableSetColumnIndex(1);
			if (entry.AvgCycles) Text("%llu", entry.AvgCycles); else TextDisabled("Unavailable");
			TableSetColumnIndex(2);
			if (entry.BaselineCycles) Text("%llu", entry.BaselineCycles); else TextDisabled("Unavailable");
			TableSetColumnIndex(3);
			if (!entry.AvgCycles || !entry.BaselineCycles)
				TextDisabled("Unavailable");
			else if (entry.TimingAnomaly)
				TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "Above threshold");
			else
				TextUnformatted("Within threshold");
		}
		EndTable();
	}
}

void HypervisorHookView::ResetForTargetChange() { _started=_refreshRequested=_refreshFailed=false; _hypervisorHooks.clear(); }
