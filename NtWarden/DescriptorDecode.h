#pragma once
#include <algorithm>
#include <vector>

namespace NtWardenDescriptors {
	struct GdtDecoded {
		unsigned long long Base;
		unsigned long Limit;
		unsigned char Type;
		unsigned char DPL;
		bool Present;
		bool Granularity;
		bool System;		// S bit (bit 44): 1 = code/data, 0 = system
	};

	inline GdtDecoded DecodeGdtEntry(unsigned long long raw) {
		GdtDecoded d{};

		// Base = bits [63:56] | [39:32] | [31:16]
		unsigned long long base_hi = (raw >> 56) & 0xFF;
		unsigned long long base_mid = (raw >> 32) & 0xFF;
		unsigned long long base_lo = (raw >> 16) & 0xFFFF;
		d.Base = (base_hi << 24) | (base_mid << 16) | base_lo;

		// Limit = bits [51:48] | [15:0]
		unsigned long limit_hi = static_cast<unsigned long>((raw >> 48) & 0x0F);
		unsigned long limit_lo = static_cast<unsigned long>(raw & 0xFFFF);
		d.Limit = (limit_hi << 16) | limit_lo;

		d.Type = static_cast<unsigned char>((raw >> 40) & 0x0F);
		d.System = ((raw >> 44) & 1) != 0;
		d.DPL = static_cast<unsigned char>((raw >> 45) & 0x03);
		d.Present = ((raw >> 47) & 1) != 0;
		d.Granularity = ((raw >> 55) & 1) != 0;

		if (d.Granularity)
			d.Limit = (d.Limit << 12) | 0xFFF;

		return d;
	}


	struct GdtRow {
		unsigned Slot;
		unsigned Slots;
		unsigned long long Raw;
		unsigned long long Upper;
		GdtDecoded Descriptor;
		bool HasBase;
		const char* Status;
	};

	// EntryCount and GDTR limit both bound the available raw eight-byte slots.
	inline std::vector<GdtRow> DecodeGdtRows(const unsigned long long* raw,
		unsigned count, unsigned short limit, unsigned capacity) {
		count = (std::min)({count, capacity, 256u, (static_cast<unsigned>(limit) + 1) / 8});
		std::vector<GdtRow> rows;
		rows.reserve(count);
		for (unsigned slot = 0; slot < count;) {
			GdtRow row{slot, 1, raw[slot], 0, DecodeGdtEntry(raw[slot]), true, nullptr};
			auto& d = row.Descriptor;
			const bool segment = !d.System && (d.Type == 2 || d.Type == 9 || d.Type == 11);
			const bool gate = !d.System && (d.Type == 12 || d.Type == 14 || d.Type == 15);
			if (segment || gate) {
				row.HasBase = false;
				if (slot + 1 >= count) row.Status = "Truncated (missing upper slot)";
				else {
					row.Slots = 2;
					row.Upper = raw[slot + 1];
					if (row.Upper >> 32) row.Status = "Malformed (reserved upper bits)";
					else if (segment) {
						d.Base |= (row.Upper & 0xFFFFFFFFULL) << 32;
						row.HasBase = true;
					}
				}
				if (gate && !row.Status) row.Status = d.Type == 12 ? "Call gate (no segment base)" : "Invalid GDT gate type";
			}
			else if (!d.System) {
				row.HasBase = false;
				if (raw[slot] != 0) row.Status = "Reserved system type";
			}
			rows.push_back(row);
			slot += row.Slots;
		}
		return rows;
	}
}
