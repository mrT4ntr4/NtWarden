#include "pch.h"
#include "imgui.h"
#include "GdtIdtView.h"
#include "DriverHelper.h"
#include "RemoteClient.h"
#include "LoggerView.h"
#include "DescriptorDecode.h"

namespace {

	using namespace NtWardenDescriptors;

	const char* GetGdtTypeString(const GdtDecoded& d) {
		if (!d.Present)
			return "Not Present";

		if (!d.System) {
			// System descriptor
			switch (d.Type) {
			case 0x2: return "LDT";
			case 0x9: return "TSS64 (Available)";
			case 0xB: return "TSS64 (Busy)";
			case 0xC: return "CallGate";
			case 0xE: return "InterruptGate";
			case 0xF: return "TrapGate";
			default:  return "System";
			}
		}

		// Code or Data descriptor (S=1)
		bool code = (d.Type & 0x8) != 0;
		if (code) {
			bool conforming = (d.Type & 0x4) != 0;
			bool readable = (d.Type & 0x2) != 0;
			if (conforming && readable) return "Code RXC";
			if (conforming)             return "Code XC";
			if (readable)               return "Code RX";
			return "Code X";
		}
		else {
			bool expandDown = (d.Type & 0x4) != 0;
			bool writable = (d.Type & 0x2) != 0;
			if (expandDown && writable) return "Data RWE";
			if (expandDown)             return "Data RE";
			if (writable)               return "Data RW";
			return "Data R";
		}
	}

	const char* GetIdtTypeString(unsigned char type) {
		switch (type) {
		case 0x5:  return "Task Gate";
		case 0xE:  return "Interrupt Gate";
		case 0xF:  return "Trap Gate";
		default:   return "Unknown";
		}
	}
}

void GdtIdtView::RefreshGdt() {
	if (_gdtLoading) return;
	_gdtLoading = true;
	auto target = TargetToken::Capture();
	_gdtFuture = std::async(std::launch::async, [target]() {
		TargetResult<GDT_INFO> result{ target };
		if (!target.IsCurrent()) return result;
		result.Succeeded = target.Remote ? RemoteClient::GetGdt(result.Value) : DriverHelper::GetGdt(result.Value);
		return result;
	});
}

void GdtIdtView::RefreshIdt() {
	if (_idtLoading) return;
	_idtLoading = true;
	auto target = TargetToken::Capture();
	_idtFuture = std::async(std::launch::async, [target]() {
		TargetResult<IDT_INFO> result{ target };
		if (!target.IsCurrent()) return result;
		result.Succeeded = target.Remote ? RemoteClient::GetIdt(result.Value) : DriverHelper::GetIdt(result.Value);
		return result;
	});
}

void GdtIdtView::RefreshNow() {
	RefreshGdt();
	RefreshIdt();
}

void GdtIdtView::PollAsyncResults() {
	if (_gdtLoading && _gdtFuture.valid() &&
		_gdtFuture.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
		auto result = _gdtFuture.get();
		_gdtLoading = false;
		if (result.CanPublish()) {
		_gdtInfo = std::move(result.Value);
		_gdtLoaded = _gdtInfo.EntryCount > 0;
		_gdtLoading = false;
		if (_gdtLoaded)
	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %u GDT 8-byte slots", _gdtInfo.EntryCount);
		}
	}
	if (_idtLoading && _idtFuture.valid() &&
		_idtFuture.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
		auto result = _idtFuture.get();
		_idtLoading = false;
		if (result.CanPublish()) {
		_idtInfo = std::move(result.Value);
		_idtLoaded = _idtInfo.EntryCount > 0;
		_idtLoading = false;
		if (_idtLoaded)
	LoggerView::AddLog(LoggerView::UserModeLog, "Enumerated %u IDT entries", _idtInfo.EntryCount);
		}
	}

}

void GdtIdtView::BuildWindow() {
	PollAsyncResults();
	if (ImGui::BeginTabBar("##DescTabs")) {
		if (ImGui::BeginTabItem("GDT")) {
			BuildGdtTab();
			ImGui::EndTabItem();
		}
		if (ImGui::BeginTabItem("IDT")) {
			BuildIdtTab();
			ImGui::EndTabItem();
		}
		ImGui::EndTabBar();
	}
}

void GdtIdtView::BuildGdtTab() {
	if (!_gdtLoaded) {
		RefreshGdt();
		if (_gdtLoading) {
			ImGui::TextDisabled("Reading GDT...");
			return;
		}
	}

	if (!_gdtLoaded) {
		ImGui::TextDisabled("Failed to read GDT");
		return;
	}

	ImGui::Text("GDT Base: 0x%016llX | Limit: 0x%04X | 8-byte slots: %u",
		_gdtInfo.Base, _gdtInfo.Limit, _gdtInfo.EntryCount);
	ImGui::Separator();

	if (ImGui::BeginTable("##GdtTable", 8,
		ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY |
		ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable)) {

		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("Slots (selector)");
		ImGui::TableSetupColumn("Raw Value");
		ImGui::TableSetupColumn("Base");
		ImGui::TableSetupColumn("Limit");
		ImGui::TableSetupColumn("Type");
		ImGui::TableSetupColumn("DPL");
		ImGui::TableSetupColumn("Present");
		ImGui::TableSetupColumn("Granularity");
		ImGui::TableHeadersRow();

		const auto rows = DecodeGdtRows(_gdtInfo.Entries, _gdtInfo.EntryCount, _gdtInfo.Limit, static_cast<unsigned>(std::size(_gdtInfo.Entries)));
		int count = static_cast<int>(rows.size());
		ImGuiListClipper clipper;
		clipper.Begin(count);
		while (clipper.Step()) {
			for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; i++) {
				const auto& row = rows[i];
				const auto& d = row.Descriptor;

				ImGui::TableNextRow();
				ImGui::TableSetColumnIndex(0);
				if (row.Slots == 2) ImGui::Text("%u-%u (0x%04X)", row.Slot, row.Slot + 1, row.Slot * 8);
				else ImGui::Text("%u (0x%04X)", row.Slot, row.Slot * 8);
				ImGui::TableSetColumnIndex(1);
				ImGui::Text("0x%016llX", row.Raw);
				if (row.Slots == 2 && ImGui::IsItemHovered()) ImGui::SetTooltip("Upper slot: 0x%016llX", row.Upper);
				ImGui::TableSetColumnIndex(2);
				if (row.HasBase) ImGui::Text("0x%016llX", d.Base);
				else ImGui::TextUnformatted("Unavailable");
				ImGui::TableSetColumnIndex(3);
				if (row.HasBase) ImGui::Text("0x%08X", d.Limit);
				else ImGui::TextUnformatted("Unavailable");
				ImGui::TableSetColumnIndex(4);
				ImGui::TextUnformatted(row.Status ? row.Status : GetGdtTypeString(d));
				ImGui::TableSetColumnIndex(5);
				ImGui::Text("%u", d.DPL);
				ImGui::TableSetColumnIndex(6);
				ImGui::TextUnformatted(d.Present ? "Yes" : "No");
				ImGui::TableSetColumnIndex(7);
				ImGui::TextUnformatted(row.HasBase ? (d.Granularity ? "Page" : "Byte") : "Unavailable");
			}
		}

		ImGui::EndTable();
	}
}

void GdtIdtView::BuildIdtTab() {
	if (!_idtLoaded) {
		RefreshIdt();
		if (_idtLoading) {
			ImGui::TextDisabled("Reading IDT...");
			return;
		}
	}

	if (!_idtLoaded) {
		ImGui::TextDisabled("Failed to read IDT");
		return;
	}

	ImGui::Text("IDT Base: 0x%016llX | Limit: 0x%04X | Entries: %u",
		_idtInfo.Base, _idtInfo.Limit, _idtInfo.EntryCount);
	ImGui::Separator();

	if (ImGui::BeginTable("##IdtTable", 7,
		ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY |
		ImGuiTableFlags_Resizable | ImGuiTableFlags_Reorderable)) {

		ImGui::TableSetupScrollFreeze(0, 1);
		ImGui::TableSetupColumn("Vector");
		ImGui::TableSetupColumn("ISR Address");
		ImGui::TableSetupColumn("Segment");
		ImGui::TableSetupColumn("IST");
		ImGui::TableSetupColumn("Type");
		ImGui::TableSetupColumn("DPL");
		ImGui::TableSetupColumn("Present");
		ImGui::TableHeadersRow();

		int count = static_cast<int>(_idtInfo.EntryCount);
		ImGuiListClipper clipper;
		clipper.Begin(count);
		while (clipper.Step()) {
			for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; i++) {
				auto& entry = _idtInfo.Entries[i];

				bool isGray = !entry.Present;
				bool isYellow = entry.Present && entry.DPL == 3;

				if (isGray)
					ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.5f, 0.5f, 0.5f, 1.0f));
				else if (isYellow)
					ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 0.0f, 1.0f));

				ImGui::TableNextRow();
				ImGui::TableSetColumnIndex(0);
				ImGui::Text("%d (0x%02X)", i, i);
				ImGui::TableSetColumnIndex(1);
				ImGui::Text("0x%016llX", entry.IsrAddress);
				ImGui::TableSetColumnIndex(2);
				ImGui::Text("0x%04X", entry.Segment);
				ImGui::TableSetColumnIndex(3);
				ImGui::Text("%u", entry.IST);
				ImGui::TableSetColumnIndex(4);
				ImGui::TextUnformatted(GetIdtTypeString(entry.Type));
				ImGui::TableSetColumnIndex(5);
				ImGui::Text("%u", entry.DPL);
				ImGui::TableSetColumnIndex(6);
				ImGui::TextUnformatted(entry.Present ? "Yes" : "No");

				if (isGray || isYellow)
					ImGui::PopStyleColor();
			}
		}

		ImGui::EndTable();
	}
}

void GdtIdtView::ResetForTargetChange() { _gdtInfo = {}; _idtInfo = {}; _gdtLoaded = _idtLoaded = false; }
