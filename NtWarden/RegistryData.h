#pragma once
#include <Windows.h>
#include <string>
#include <sstream>
#include <algorithm>
namespace RegistryData {
	inline std::wstring BytesToHex(const BYTE* data, DWORD size, DWORD maxBytes = 32) {
		std::wostringstream out;
		auto count = (std::min)(size, maxBytes);
		for (DWORD i = 0; i < count; i++) {
			if (i)
				out << L' ';
			out << std::hex << std::uppercase;
			out.width(2);
			out.fill(L'0');
			out << static_cast<unsigned>(data[i]);
		}
		if (size > maxBytes)
			out << L" ...";
		return out.str();
	}

	inline std::wstring MultiSzToText(const wchar_t* text, size_t chars) {
		std::wstring result;
		size_t index = 0;
		while (index < chars && text[index] != L'\0') {
			auto* current = text + index;
			size_t len = 0;
			while (len < chars - index && current[len]) ++len;
			if (!result.empty())
				result += L" | ";
			result.append(current, len);
			index += len + 1;
		}
		return result;
	}

	inline std::wstring RegDataToString(DWORD type, const BYTE* data, DWORD size) {
		if (data == nullptr || size == 0)
			return {};

		switch (type) {
		case REG_SZ:
		case REG_EXPAND_SZ:
			return std::wstring(reinterpret_cast<const wchar_t*>(data), wcsnlen(reinterpret_cast<const wchar_t*>(data), size / sizeof(wchar_t)));

		case REG_MULTI_SZ:
			return MultiSzToText(reinterpret_cast<const wchar_t*>(data), size / sizeof(wchar_t));

		case REG_DWORD:
			if (size >= sizeof(DWORD)) {
				auto value = *reinterpret_cast<const DWORD*>(data);
				wchar_t buffer[64];
				swprintf_s(buffer, L"0x%08X (%u)", value, value);
				return buffer;
			}
			break;

		case REG_QWORD:
			if (size >= sizeof(ULONGLONG)) {
				auto value = *reinterpret_cast<const ULONGLONG*>(data);
				wchar_t buffer[64];
				swprintf_s(buffer, L"0x%016llX (%llu)", value, value);
				return buffer;
			}
			break;
		}

		return BytesToHex(data, size);
	}

	inline std::wstring RegDataToEditString(DWORD type, const BYTE* data, DWORD size) {
		if (data == nullptr || size == 0)
			return {};

		switch (type) {
		case REG_SZ:
		case REG_EXPAND_SZ:
			return std::wstring(reinterpret_cast<const wchar_t*>(data), wcsnlen(reinterpret_cast<const wchar_t*>(data), size / sizeof(wchar_t)));

		case REG_DWORD:
			if (size >= sizeof(DWORD))
				return std::to_wstring(*reinterpret_cast<const DWORD*>(data));
			break;

		case REG_QWORD:
			if (size >= sizeof(ULONGLONG))
				return std::to_wstring(*reinterpret_cast<const ULONGLONG*>(data));
			break;

		case REG_BINARY:
			return BytesToHex(data, size, size);
		}

		return {};
	}

}

