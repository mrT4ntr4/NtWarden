#pragma once
#include <Windows.h>
#include <wil/resource.h>

/* Shared by GUI and server. Only a fully written sibling file replaces the destination. */
inline bool CopyDriverSidecar(const wchar_t* destination) {
	wchar_t source[MAX_PATH]{};
	DWORD length = ::GetModuleFileNameW(nullptr, source, _countof(source));
	if (!length || length >= _countof(source)) {
		::SetLastError(ERROR_BAD_PATHNAME);
		return false;
	}
	wchar_t* slash = wcsrchr(source, L'\\');
	if (!slash || wcscpy_s(slash + 1, _countof(source) - (slash + 1 - source), L"KWinSys.sys")) {
		::SetLastError(ERROR_BAD_PATHNAME);
		return false;
	}
	wil::unique_hfile input(::CreateFile(source, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
	if (!input)
		return false;
	LARGE_INTEGER size{};
	if (!::GetFileSizeEx(input.get(), &size))
		return false;
	if (size.QuadPart <= 0) {
		::SetLastError(ERROR_INVALID_DATA);
		return false;
	}
	wchar_t directory[MAX_PATH]{};
	if (wcscpy_s(directory, destination)) {
		::SetLastError(ERROR_BAD_PATHNAME);
		return false;
	}
	slash = wcsrchr(directory, L'\\');
	if (!slash) {
		::SetLastError(ERROR_BAD_PATHNAME);
		return false;
	}
	*slash = 0;
	wchar_t staged[MAX_PATH]{};
	if (!::GetTempFileNameW(directory, L"kws", 0, staged))
		return false;
	auto cleanup = wil::scope_exit([&] {
		auto error = ::GetLastError();
		::DeleteFileW(staged);
		::SetLastError(error);
	});
	wil::unique_hfile output(::CreateFile(staged, GENERIC_WRITE, 0, nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
	if (!output)
		return false;
	BYTE buffer[65536];
	LONGLONG copied = 0;
	for (;;) {
		DWORD read = 0, written = 0;
		if (!::ReadFile(input.get(), buffer, sizeof(buffer), &read, nullptr))
			return false;
		if (!read)
			break;
		if (!::WriteFile(output.get(), buffer, read, &written, nullptr))
			return false;
		if (written != read) {
			::SetLastError(ERROR_WRITE_FAULT);
			return false;
		}
		copied += written;
	}
	if (copied != size.QuadPart) {
		::SetLastError(ERROR_HANDLE_EOF);
		return false;
	}
	if (!::FlushFileBuffers(output.get()))
		return false;
	output.reset();
	return ::MoveFileExW(staged, destination, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
}
