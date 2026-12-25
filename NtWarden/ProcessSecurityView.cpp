#include "pch.h"
#include "imgui.h"
#include "ProcessSecurityView.h"
#include "AnalysisPe.h"
#include <stdexcept>
#include "LoggerView.h"
#include <TlHelp32.h>
#include <Psapi.h>
#include <winternl.h>
#include "../WinSys/CpuTiming.h"
#include <intrin.h>
#include <capstone/capstone.h>
#include "NativeSystem.h"

#pragma comment(lib, "Ntdll.lib")

// NT object query types
typedef NTSTATUS(NTAPI* NtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* NtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);

constexpr ULONG ObjectNameInformationClass = 1;
constexpr ULONG ObjectTypeInformationClass = 2;

struct OBJECT_TYPE_INFORMATION_T {
	UNICODE_STRING TypeName;
	// remaining fields not needed
};

using namespace ImGui;

// Undocumented NT types
typedef NTSTATUS(NTAPI* NtQueryInformationProcess_t)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

namespace {
	NtQueryInformationProcess_t GetNtQueryInformationProcess() {
		static auto fn = (NtQueryInformationProcess_t)::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
		return fn;
	}

	std::string ProtectToString(DWORD prot) {
		std::string s;
		if (prot & PAGE_EXECUTE) s += "X ";
		if (prot & PAGE_EXECUTE_READ) s += "RX ";
		if (prot & PAGE_EXECUTE_READWRITE) s += "RWX ";
		if (prot & PAGE_EXECUTE_WRITECOPY) s += "RWX(C) ";
		if (prot & PAGE_READONLY) s += "R ";
		if (prot & PAGE_READWRITE) s += "RW ";
		if (prot & PAGE_WRITECOPY) s += "RW(C) ";
		if (prot & PAGE_NOACCESS) s += "NA ";
		if (prot & PAGE_GUARD) s += "G ";
		if (!s.empty() && s.back() == ' ') s.pop_back();
		return s.empty() ? "?" : s;
	}

	bool IsExecuteProtect(DWORD prot) {
		return (prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
	}

	std::string WideToUtf8(const std::wstring& ws) {
		if (ws.empty()) return {};
		int len = ::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), nullptr, 0, nullptr, nullptr);
		std::string s(len, '\0');
		::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), (int)ws.size(), s.data(), len, nullptr, nullptr);
		return s;
	}

	std::string FormatBytes(const unsigned char* bytes, unsigned int count) {
		char buffer[24 * 3 + 1]{};
		char* cursor = buffer;
		for (unsigned int i = 0; i < count && i < 24; i++) {
			int written = sprintf_s(cursor, buffer + sizeof(buffer) - cursor, "%02X ", bytes[i]);
			if (written <= 0)
				break;
			cursor += written;
		}
		if (cursor != buffer && *(cursor - 1) == ' ')
			*(cursor - 1) = '\0';
		return buffer;
	}

	std::string DisassembleBytes(const unsigned char* bytes, unsigned int count, unsigned long long address, bool is64) {
		if (!bytes || count == 0)
			return {};

		csh handle{};
const cs_mode mode = is64 ? CS_MODE_64 : CS_MODE_32;
		auto err = cs_open(CS_ARCH_X86, mode, &handle);
		if (err != CS_ERR_OK)
			return "Capstone initialization failed";

		cs_insn* insn = nullptr;
		size_t insnCount = cs_disasm(handle, bytes, count, address, 0, &insn);
		if (insnCount == 0) {
			cs_close(&handle);
			return "Unable to disassemble bytes";
		}

		std::string text;
		for (size_t i = 0; i < insnCount; i++) {
			char line[256]{};
			sprintf_s(line, "0x%016llX: %-8s %s",
				static_cast<unsigned long long>(insn[i].address),
				insn[i].mnemonic,
				insn[i].op_str);
			if (!text.empty())
				text += "\n";
			text += line;
		}

		cs_free(insn, insnCount);
		cs_close(&handle);
		return text;
	}
}

ProcessSecurityView::ProcessSecurityView() : ViewBase(0) {
}

void ProcessSecurityView::SetTargetPid(DWORD pid) {
    if (pid == 0) _refreshRequested = false;
    if (_targetPid == pid) return;
    ++_generation;
    _unbackedMem.clear(); _hollowing = {}; _stompedSections.clear(); _directSyscalls.clear();
    _syscallStubs.clear(); _tokenInfo = {}; _jobInfo = {}; _cfgInfo = {};
    _selectedDirectSyscall = _disasmDirectSyscall = -1; _showDirectSyscallDisasm = false;
    _scanStatus = "Not scanned for this process";
	_targetPid = pid;
	_userHooksView.SetTargetPid(pid);
}

void ProcessSecurityView::RefreshNow() {
    if (_targetPid == 0) { _refreshRequested = false; return; }
    if (HasPendingAsync()) { _refreshRequested = true; return; }
    _refreshRequested = false;
    _scanStatus.clear();
	if (_targetPid > 0) {
		ScanUnbackedMemory(_targetPid);
		ScanHollowing(_targetPid);
		ScanTokens(_targetPid);
		ScanJobObjects(_targetPid);
		ScanCfgStatus(_targetPid);
		ScanModuleStomping(_targetPid);
		ScanDirectSyscalls(_targetPid);
		ScanSyscallStubs(_targetPid);
		_userHooksView.RefreshNow();
	}
	ScanDebugObjects();
	ScanHypervisor();
	MarkUpdated();
}

bool ProcessSecurityView::HasPendingAsync() const {
	return _unbackedScanning || _hollowingScanning || _stompingScanning || _syscallScanning ||
		_stubScanning || _tokenScanning || _debugScanning || _jobScanning || _cfgScanning ||
		_userHooksView.HasPendingAsync();
}

void ProcessSecurityView::PollAsyncResults() {
    _userHooksView.PollAsyncResults();
    auto retire = [this](auto& future, bool& pending, auto generation, auto& output) {
        if (!pending) return;
        if (future.valid() && future.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return;
        pending = false;
        try {
            auto result = future.get();
            if (generation == _generation) output = std::move(result);
        } catch (...) {
            if (generation == _generation) { output = {}; _scanStatus = "Scan failed: evidence unavailable"; }
        }
    };
    retire(_unbackedFuture, _unbackedScanning, _unbackedGeneration, _unbackedMem);
    retire(_hollowingFuture, _hollowingScanning, _hollowingGeneration, _hollowing);
    retire(_stompingFuture, _stompingScanning, _stompingGeneration, _stompedSections);
    retire(_syscallFuture, _syscallScanning, _syscallGeneration, _directSyscalls);
    retire(_stubFuture, _stubScanning, _stubGeneration, _syscallStubs);
    retire(_tokenFuture, _tokenScanning, _tokenGeneration, _tokenInfo);
    retire(_debugFuture, _debugScanning, _debugGeneration, _debugObjects);
    retire(_jobFuture, _jobScanning, _jobGeneration, _jobInfo);
    retire(_cfgFuture, _cfgScanning, _cfgGeneration, _cfgInfo);
    if (_refreshRequested && !HasPendingAsync()) RefreshNow();
}

void ProcessSecurityView::BuildWindow() {
    PollAsyncResults();
    BuildToolBar();
	constexpr float sidebarWidth = 190.0f;
	if (BeginChild("##SecuritySidebar", ImVec2(sidebarWidth, 0), true)) {
		if (Selectable("Unbacked Memory", _activeSection == Section::UnbackedMemory))
			_activeSection = Section::UnbackedMemory;
		if (Selectable("Hollowing", _activeSection == Section::Hollowing))
			_activeSection = Section::Hollowing;
		if (Selectable("Module Stomping", _activeSection == Section::ModuleStomping))
			_activeSection = Section::ModuleStomping;
		if (Selectable("Direct Syscalls", _activeSection == Section::DirectSyscalls))
			_activeSection = Section::DirectSyscalls;
		if (Selectable("Syscall Stubs", _activeSection == Section::SyscallStubs))
			_activeSection = Section::SyscallStubs;
		if (Selectable("User Hooks", _activeSection == Section::UserHooks))
			_activeSection = Section::UserHooks;
		if (Selectable("Tokens", _activeSection == Section::Tokens))
			_activeSection = Section::Tokens;
		if (Selectable("Debug Objects", _activeSection == Section::DebugObjects))
			_activeSection = Section::DebugObjects;
		if (Selectable("Hypervisor", _activeSection == Section::Hypervisor))
			_activeSection = Section::Hypervisor;
		if (Selectable("Job Objects", _activeSection == Section::JobObjects))
			_activeSection = Section::JobObjects;
		if (Selectable("CFG Status", _activeSection == Section::CfgStatus))
			_activeSection = Section::CfgStatus;
	}
	EndChild();

	SameLine();

	if (BeginChild("##SecurityContent", ImVec2(0, 0), false)) {
		switch (_activeSection) {
		case Section::UnbackedMemory: BuildUnbackedMemTable(); break;
		case Section::Hollowing: BuildHollowingPanel(); break;
		case Section::ModuleStomping: BuildModuleStompingTable(); break;
		case Section::DirectSyscalls: BuildDirectSyscallTable(); break;
		case Section::SyscallStubs: BuildSyscallStubTable(); break;
		case Section::UserHooks: _userHooksView.BuildWindow(); break;
		case Section::Tokens: BuildTokenPanel(); break;
		case Section::DebugObjects: BuildDebugObjectTable(); break;
		case Section::Hypervisor: BuildHypervisorPanel(); break;
		case Section::JobObjects: BuildJobObjectPanel(); break;
		case Section::CfgStatus: BuildCfgPanel(); break;
		}
	}
	EndChild();
}

void ProcessSecurityView::BuildToolBar() {
	Text("PID: %u", _targetPid);
	SameLine();
	if (Button("Refresh")) {
		RefreshNow();
		LoggerView::AddLog(LoggerView::UserModeLog, "Refreshed process analysis for PID %u", _targetPid);
	}
	if (HasPendingAsync()) {
		SameLine();
		TextDisabled("Scanning...");
	}
	if (!_scanStatus.empty()) TextDisabled("%s", _scanStatus.c_str());
	Separator();
}

/* =============== Unbacked Memory Scanner =============== */

void ProcessSecurityView::ScanUnbackedMemory(DWORD pid) {
	if (_unbackedScanning) return;
	_unbackedGeneration = _generation;
	_unbackedScanning = true;
	_unbackedFuture = std::async(std::launch::async, [pid]() -> std::vector<UnbackedMemEntry> {
		std::vector<UnbackedMemEntry> results;
		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		if (!hProc) return results;

		MEMORY_BASIC_INFORMATION mbi{};
		LPVOID addr = nullptr;
		while (::VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
			if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && IsExecuteProtect(mbi.Protect)) {
				UnbackedMemEntry entry;
				entry.BaseAddress = (unsigned long long)mbi.BaseAddress;
				entry.RegionSize = mbi.RegionSize;
				entry.Protect = mbi.Protect;
				entry.State = mbi.State;
				entry.Type = mbi.Type;
				entry.IsExecutable = true;
				entry.IsPrivate = true;
				entry.Details = "MEM_PRIVATE + EXECUTE - Not backed by file";
				results.push_back(std::move(entry));
			}
			auto base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
            if (!mbi.RegionSize || mbi.RegionSize > (~static_cast<ULONG_PTR>(0)) - base) break;
            auto next = base + mbi.RegionSize;
            if (next <= reinterpret_cast<ULONG_PTR>(addr)) break;
            addr = reinterpret_cast<LPVOID>(next);
		}
		::CloseHandle(hProc);
		return results;
	});
}

void ProcessSecurityView::BuildUnbackedMemTable() {
	if (_unbackedScanning) {
		Text("Scanning for unbacked executable memory...");
		return;
	}
	if (!_unbackedMem.empty())
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "%zu suspicious unbacked executable region(s)", _unbackedMem.size());
	else if (_targetPid > 0)
		TextDisabled("No findings returned. Coverage may be unavailable or incomplete.");

	if (BeginTable("unbackedMemTable", 5, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Base Address", ImGuiTableColumnFlags_WidthFixed, 140.0f);
		TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableSetupColumn("Protection");
		TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		TableSetupColumn("Details");
		TableHeadersRow();

		for (const auto& entry : _unbackedMem) {
			TableNextRow();
			TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(180, 100, 0, 60));
			TableSetColumnIndex(0); Text("0x%llX", entry.BaseAddress);
			TableSetColumnIndex(1); Text("0x%llX", entry.RegionSize);
			TableSetColumnIndex(2); Text("%s", ProtectToString(entry.Protect).c_str());
			TableSetColumnIndex(3); Text("PRIVATE");
			TableSetColumnIndex(4); Text("%s", entry.Details.c_str());
		}
		EndTable();
	}
}

/* =============== Process Hollowing Detection =============== */

void ProcessSecurityView::ScanHollowing(DWORD pid) {
	if (_hollowingScanning) return;
	_hollowingGeneration = _generation;
	_hollowingScanning = true;
	_hollowingFuture = std::async(std::launch::async, [pid]() -> HollowingResult {
		HollowingResult result{};
		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		if (!hProc) return result;

		auto NtQIP = GetNtQueryInformationProcess();
		if (!NtQIP) { ::CloseHandle(hProc); return result; }

        PROCESS_BASIC_INFORMATION pbi{}; ULONG retLen{}; SIZE_T bytesRead{};
        BOOL wow64{};
        if (!IsWow64Process(hProc, &wow64) || NtQIP(hProc, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen) != 0) { CloseHandle(hProc); return result; }
        ULONG_PTR peb = reinterpret_cast<ULONG_PTR>(pbi.PebBaseAddress);
        size_t width = sizeof(ULONG_PTR), offset = sizeof(ULONG_PTR) == 8 ? 0x10 : 0x08;
#ifdef _WIN64
        if (wow64) {
            if (NtQIP(hProc, static_cast<PROCESSINFOCLASS>(26), &peb, sizeof(peb), &retLen) != 0 || !peb) { CloseHandle(hProc); return result; }
            width = 4; offset = 0x08;
        }
#endif
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(peb + offset), &result.PebImageBase, width, &bytesRead) || bytesRead != width || !result.PebImageBase) { CloseHandle(hProc); return result; }
        // The snapshot's first module is the main executable's actual mapping.
        // Preferred OptionalHeader.ImageBase legitimately differs under ASLR.
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        MODULEENTRY32W module{}; module.dwSize = sizeof(module);
        if (snapshot != INVALID_HANDLE_VALUE) {
            if (Module32FirstW(snapshot, &module)) {
                MEMORY_BASIC_INFORMATION mapping{};
                if (VirtualQueryEx(hProc, module.modBaseAddr, &mapping, sizeof(mapping)) == sizeof(mapping) &&
                    mapping.Type == MEM_IMAGE && mapping.AllocationBase == module.modBaseAddr)
                    result.ActualImageBase = reinterpret_cast<ULONG_PTR>(module.modBaseAddr);
            }
            CloseHandle(snapshot);
        }

		WCHAR imagePath[MAX_PATH]{};
		DWORD pathSize = MAX_PATH;
		if (::QueryFullProcessImageNameW(hProc, 0, imagePath, &pathSize))
			result.ImagePath = WideToUtf8(imagePath);

		result.Mismatched = (result.PebImageBase != 0 && result.ActualImageBase != 0 &&
			result.PebImageBase != result.ActualImageBase);
		result.Scanned = result.PebImageBase != 0 && result.ActualImageBase != 0;
		::CloseHandle(hProc);
		return result;
	});
}

void ProcessSecurityView::BuildHollowingPanel() {
	if (_hollowingScanning) {
		Text("Checking process hollowing indicators...");
		return;
	}
	if (!_hollowing.Scanned) {
		TextDisabled("Process hollowing data is not available yet for this process.");
		return;
	}

	if (_hollowing.Mismatched) {
		TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "POSSIBLE PROCESS HOLLOWING DETECTED!");
		Text("PEB ImageBaseAddress and actual main-image mapping do not match.");
	}
	else {
		TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), "No hollowing indicators found.");
	}

	Separator();
	Text("Image Path: %s", _hollowing.ImagePath.c_str());
	Text("PEB ImageBaseAddress: 0x%llX", _hollowing.PebImageBase);
	Text("Actual Image Mapping: 0x%llX", _hollowing.ActualImageBase);
	Text("Match: %s", _hollowing.Mismatched ? "MISMATCH" : "OK");
}

/* =============== Module Stomping Detection =============== */

void ProcessSecurityView::ScanModuleStomping(DWORD pid) {
	if (_stompingScanning) return;
	_stompingGeneration = _generation;
	_stompingScanning = true;
	_stompingFuture = std::async(std::launch::async, [pid]() -> std::vector<StompedSection> {
        std::vector<StompedSection> results;
        wil::unique_tool_help_snapshot snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
        wil::unique_handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
        if (snapshot.get() == INVALID_HANDLE_VALUE || !process) throw std::runtime_error("module evidence unavailable");
        MODULEENTRY32W module{}; module.dwSize = sizeof(module);
        if (!Module32FirstW(snapshot.get(), &module)) throw std::runtime_error("module enumeration unavailable");
        do {
            std::vector<BYTE> disk; AnalysisPe::Image image;
            if (!AnalysisPe::LoadFile(module.szExePath, disk) || !AnalysisPe::Parse(disk.data(), disk.size(), image) ||
                !AnalysisPe::Relocate(disk, reinterpret_cast<ULONG_PTR>(module.modBaseAddr))) {
                StompedSection missing; missing.ModuleName = WideToUtf8(module.szModule); missing.SectionName = "unavailable"; results.push_back(std::move(missing)); continue;
            }
            for (auto& section : image.Sections) {
                if (!(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
                DWORD size = (std::min)(section.SizeOfRawData, section.Misc.VirtualSize ? section.Misc.VirtualSize : section.SizeOfRawData);
                if (!size) continue;
                StompedSection entry; entry.ModuleName = WideToUtf8(module.szModule);
                entry.SectionName.assign(reinterpret_cast<const char*>(section.Name), strnlen(reinterpret_cast<const char*>(section.Name), 8));
                entry.MemoryAddress = reinterpret_cast<ULONG_PTR>(module.modBaseAddr) + section.VirtualAddress; entry.SectionSize = size;
                std::vector<BYTE> memory(size); SIZE_T read{};
                if (!ReadProcessMemory(process.get(), reinterpret_cast<LPCVOID>(entry.MemoryAddress), memory.data(), size, &read) || read != size) {
                    entry.SectionName += " (unavailable)"; results.push_back(std::move(entry)); continue;
                }
                if (!AnalysisPe::Differences(disk.data(), disk.size(), section.VirtualAddress, memory.data(), size, entry.PatchedBytes)) throw std::runtime_error("comparison unavailable");
                entry.IsPatched = entry.PatchedBytes != 0;
                if (entry.IsPatched) results.push_back(std::move(entry));
            }
        } while (Module32NextW(snapshot.get(), &module));
        return results;
	});
}

void ProcessSecurityView::BuildModuleStompingTable() {
	if (_stompingScanning) {
		Text("Scanning modules... (comparing in-memory vs on-disk)");
		return;
	}

	if (!_stompedSections.empty())
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "%zu changed or unavailable section(s); review details", _stompedSections.size());
	else if (_targetPid > 0)
		TextDisabled("No findings returned. Coverage may be unavailable or incomplete.");

	if (BeginTable("stompingTable", 5, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Module");
		TableSetupColumn("Section", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 140.0f);
		TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		TableSetupColumn("Patched Bytes", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableHeadersRow();

		for (const auto& entry : _stompedSections) {
			TableNextRow();
			TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(180, 100, 0, 60));
			TableSetColumnIndex(0); Text("%s", entry.ModuleName.c_str());
			TableSetColumnIndex(1); Text("%s", entry.SectionName.c_str());
			TableSetColumnIndex(2); Text("0x%llX", entry.MemoryAddress);
			TableSetColumnIndex(3); Text("0x%X", entry.SectionSize);
			TableSetColumnIndex(4); if (entry.IsPatched) TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "%u", entry.PatchedBytes); else TextDisabled("Unavailable");
		}
		EndTable();
	}
}

/* =============== Direct Syscall Detection =============== */

void ProcessSecurityView::ScanDirectSyscalls(DWORD pid) {
	if (_syscallScanning) return;
	_selectedDirectSyscall = -1;
	_disasmDirectSyscall = -1;
	_showDirectSyscallDisasm = false;
	_syscallGeneration = _generation;
	_syscallScanning = true;
	_syscallFuture = std::async(std::launch::async, [pid]() -> std::vector<DirectSyscallEntry> {
		std::vector<DirectSyscallEntry> results;
		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
		if (!hProc) return results;

		BOOL wow64{};
        if (!IsWow64Process(hProc, &wow64)) { CloseHandle(hProc); return results; }
#ifdef _WIN64
        bool targetIs64 = wow64 == FALSE;
#else
        bool targetIs64 = false;
#endif
        // WOW64 can contain both native and 32-bit ntdll mappings.
        std::vector<std::pair<ULONGLONG, ULONGLONG>> ntdllRanges;
		{
			HANDLE hSnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
			if (hSnap != INVALID_HANDLE_VALUE) {
				MODULEENTRY32W me{};
				me.dwSize = sizeof(me);
				if (::Module32FirstW(hSnap, &me)) {
					do {
						CStringW name(me.szModule);
						name.MakeLower();
						if (name == L"ntdll.dll") {
							auto base = reinterpret_cast<ULONG_PTR>(me.modBaseAddr);
                            ntdllRanges.push_back({ base, base + me.modBaseSize });
						}
					} while (::Module32NextW(hSnap, &me));
				}
				::CloseHandle(hSnap);
			}
		}



		// Scan all executable memory regions for syscall instructions (0F 05)
		MEMORY_BASIC_INFORMATION mbi{};
		LPVOID addr = nullptr;
		while (::VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
			if (mbi.State == MEM_COMMIT && IsExecuteProtect(mbi.Protect) && mbi.RegionSize < 64 * 1024 * 1024) {
				unsigned long long regionBase = (unsigned long long)mbi.BaseAddress;
				// Skip ntdll itself
				bool isNtdll = std::any_of(ntdllRanges.begin(), ntdllRanges.end(), [regionBase](const auto& range) { return regionBase >= range.first && regionBase < range.second; });

				if (!isNtdll && mbi.RegionSize > 0) {
					std::vector<BYTE> regionData(mbi.RegionSize);
					SIZE_T bytesRead = 0;
					if (::ReadProcessMemory(hProc, mbi.BaseAddress, regionData.data(), mbi.RegionSize, &bytesRead) && bytesRead > 1) {
						for (SIZE_T i = 0; i + 1 < bytesRead; i++) {
							if (regionData[i] == 0x0F && regionData[i + 1] == 0x05) {
								DirectSyscallEntry entry;
								entry.Address = regionBase + i;
								entry.RegionBase = regionBase;
								entry.RegionSize = static_cast<unsigned long>(mbi.RegionSize);
								entry.Protect = mbi.Protect;
								entry.OutsideNtdll = true;

								// Try to identify the module
								WCHAR modName[MAX_PATH]{};
								if (::GetMappedFileNameW(hProc, (LPVOID)(regionBase), modName, MAX_PATH)) {
									entry.Module = WideToUtf8(modName);
								}
								else {
									entry.Module = "(unbacked)";
								}

								// Check surrounding bytes for mov eax, <syscall_number> pattern
								if (i >= 4 && regionData[i - 4] == 0xB8) {
									unsigned long sysNum = *(unsigned long*)&regionData[i - 3];
									char buf[64];
									sprintf_s(buf, "syscall #%u (mov eax, 0x%X)", sysNum, sysNum);
									entry.Context = buf;
								}
								else {
									entry.Context = "syscall instruction";
								}

								SIZE_T start = i >= 8 ? i - 8 : 0;
								SIZE_T available = bytesRead - start;
								SIZE_T sampleCount = available < 24 ? available : 24;
								entry.ByteCount = static_cast<unsigned int>(sampleCount);
								if (sampleCount > 0) {
									memcpy(entry.Bytes, regionData.data() + start, sampleCount);
									entry.Disassembly = DisassembleBytes(entry.Bytes, entry.ByteCount, regionBase + start, targetIs64);
								}

								results.push_back(std::move(entry));
								if (results.size() > 500) break; // limit results
							}
						}
					}
				}
			}
			auto base = reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
            if (!mbi.RegionSize || mbi.RegionSize > (~static_cast<ULONG_PTR>(0)) - base) break;
            auto next = base + mbi.RegionSize;
            if (next <= reinterpret_cast<ULONG_PTR>(addr)) break;
            addr = reinterpret_cast<LPVOID>(next);
			if (results.size() > 500) break;
		}

		::CloseHandle(hProc);
		return results;
	});
}

void ProcessSecurityView::BuildDirectSyscallTable() {
	if (_syscallScanning) {
		Text("Scanning process memory for direct syscall patterns (0F 05)...");
		return;
	}

	if (!_directSyscalls.empty())
		TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "%zu direct syscall(s) outside ntdll!", _directSyscalls.size());
	else if (_targetPid > 0)
		TextDisabled("No findings returned. Coverage may be unavailable or incomplete.");

	if (BeginTable("directSyscallTable", 4, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 140.0f);
		TableSetupColumn("Module");
		TableSetupColumn("Context");
		TableSetupColumn("Location", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableHeadersRow();

		for (int index = 0; index < (int)_directSyscalls.size(); index++) {
			auto& entry = _directSyscalls[index];
			TableNextRow();
			TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(180, 40, 40, 60));
			TableSetColumnIndex(0);
			char label[48]{};
			sprintf_s(label, "0x%llX##ds%d", entry.Address, index);
			Selectable(label, _selectedDirectSyscall == index, ImGuiSelectableFlags_SpanAllColumns);
			if (IsItemClicked())
				_selectedDirectSyscall = index;
			if (IsItemHovered() && IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
				_selectedDirectSyscall = index;
				_disasmDirectSyscall = index;
				_showDirectSyscallDisasm = true;
			}
			if (BeginPopupContextItem()) {
				_selectedDirectSyscall = index;
				if (MenuItem("Copy Address")) {
					char buf[32]{};
					sprintf_s(buf, "0x%016llX", entry.Address);
					ImGui::SetClipboardText(buf);
				}
				if (MenuItem("Disassemble")) {
					_disasmDirectSyscall = index;
					_showDirectSyscallDisasm = true;
				}
				EndPopup();
			}
			TableSetColumnIndex(1); Text("%s", entry.Module.c_str());
			TableSetColumnIndex(2); Text("%s", entry.Context.c_str());
			TableSetColumnIndex(3); TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "Outside ntdll");
		}
		EndTable();
	}

	BuildDirectSyscallDetails();
}

void ProcessSecurityView::BuildDirectSyscallDetails() {
	if (_showDirectSyscallDisasm && _disasmDirectSyscall >= 0 && _disasmDirectSyscall < (int)_directSyscalls.size()) {
		OpenPopup("Direct Syscall Disassembly");
		_showDirectSyscallDisasm = false;
	}

	if (BeginPopupModal("Direct Syscall Disassembly", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
		if (_disasmDirectSyscall >= 0 && _disasmDirectSyscall < (int)_directSyscalls.size()) {
			const auto& entry = _directSyscalls[_disasmDirectSyscall];
			Text("Address: 0x%llX", entry.Address);
			Text("Module: %s", entry.Module.c_str());
			Text("Context: %s", entry.Context.c_str());
			Text("Region: 0x%llX (+0x%X)", entry.RegionBase, entry.RegionSize);
			Text("Protection: %s", ProtectToString(entry.Protect).c_str());
			Separator();
			Text("Bytes: %s", FormatBytes(entry.Bytes, entry.ByteCount).c_str());
			Separator();
			TextUnformatted("Disassembly");
			BeginChild("##DirectSyscallDisasmText", ImVec2(620, 140), true);
			TextUnformatted(entry.Disassembly.empty() ? "No disassembly available" : entry.Disassembly.c_str());
			EndChild();
		}
		if (Button("Close"))
			CloseCurrentPopup();
		EndPopup();
	}

	if (_selectedDirectSyscall < 0 || _selectedDirectSyscall >= (int)_directSyscalls.size())
		return;

	const auto& entry = _directSyscalls[_selectedDirectSyscall];
	Separator();
	Text("Direct Syscall Details");
	Separator();
	if (BeginTable("directSyscallDetails", 2, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit)) {
		TableSetupColumn("Field", ImGuiTableColumnFlags_WidthFixed, 180.0f);
		TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);

		auto Row = [](const char* field, const char* fmt, ...) {
			TableNextRow();
			TableSetColumnIndex(0);
			TextUnformatted(field);
			TableSetColumnIndex(1);
			va_list args;
			va_start(args, fmt);
			TextV(fmt, args);
			va_end(args);
		};

		Row("Address", "0x%016llX", entry.Address);
		Row("Module", "%s", entry.Module.c_str());
		Row("Context", "%s", entry.Context.c_str());
		Row("Region Base", "0x%016llX", entry.RegionBase);
		Row("Region Size", "0x%X", entry.RegionSize);
		Row("Protection", "%s", ProtectToString(entry.Protect).c_str());
		Row("Bytes", "%s", FormatBytes(entry.Bytes, entry.ByteCount).c_str());

		EndTable();
	}
}

/* =============== Syscall Stub Integrity Check =============== */

void ProcessSecurityView::ScanSyscallStubs(DWORD pid) {
	if (_stubScanning) return;
	_stubGeneration = _generation;
	_stubScanning = true;
	_stubFuture = std::async(std::launch::async, [pid]() -> std::vector<SyscallStubEntry> {
        std::vector<SyscallStubEntry> results;
        wil::unique_handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
        if (!process) throw std::runtime_error("process unavailable");
        BOOL wow64{}; if (!IsWow64Process(process.get(), &wow64)) throw std::runtime_error("target bitness unavailable");
        wil::unique_tool_help_snapshot snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
        if (snapshot.get() == INVALID_HANDLE_VALUE) throw std::runtime_error("modules unavailable");
        MODULEENTRY32W module{}; module.dwSize = sizeof(module);
        bool found = false;
        if (Module32FirstW(snapshot.get(), &module)) do {
            if (_wcsicmp(module.szModule, L"ntdll.dll")) continue;
            std::vector<BYTE> disk; AnalysisPe::Image image; AnalysisPe::Exports exports;
            // Read the target module's own path independently: no loader cache reuse.
            if (!AnalysisPe::LoadFile(module.szExePath, disk) || !AnalysisPe::Parse(disk.data(), disk.size(), image)) continue;
#ifdef _WIN64
            if (image.Is64 == (wow64 != FALSE)) continue;
#endif
            if (!AnalysisPe::Relocate(disk, reinterpret_cast<ULONG_PTR>(module.modBaseAddr)) ||
                !AnalysisPe::GetExports(disk.data(), disk.size(), image, exports)) throw std::runtime_error("reference unavailable");
            found = true;
            for (DWORD i = 0; i < exports.Directory.NumberOfNames; ++i) {
                auto name = AnalysisPe::String(disk.data(), disk.size(), exports.Names[i]);
                if (!name || strncmp(name, "Nt", 2) || strncmp(name, "Ntdll", 5) == 0) continue;
                DWORD rva = exports.Functions[exports.Ordinals[i]];
                if (!AnalysisPe::Executable(image, rva)) continue;
                if (!AnalysisPe::Range(disk.size(), rva, 16)) throw std::runtime_error("stub out of range");
                SyscallStubEntry entry; entry.FunctionName = name; entry.Address = reinterpret_cast<ULONG_PTR>(module.modBaseAddr) + rva;
                memcpy(entry.DiskBytes, disk.data() + rva, 16); SIZE_T read{};
                if (!ReadProcessMemory(process.get(), reinterpret_cast<LPCVOID>(entry.Address), entry.MemoryBytes, 16, &read) || read != 16) {
                    entry.Available = false;
                } else { DWORD changes{}; entry.Available = AnalysisPe::Differences(disk.data(), disk.size(), rva, entry.MemoryBytes, 16, changes); entry.IsPatched = changes != 0; }
                if (entry.DiskBytes[0] == 0x4c && entry.DiskBytes[3] == 0xb8) memcpy(&entry.ServiceNumber, entry.DiskBytes + 4, 4);
                else if (!image.Is64 && entry.DiskBytes[0] == 0xb8) memcpy(&entry.ServiceNumber, entry.DiskBytes + 1, 4);
                results.push_back(std::move(entry));
            }
            break;
        } while (Module32NextW(snapshot.get(), &module));
        if (!found || results.empty()) throw std::runtime_error("target ntdll comparison unavailable");
        return results;
	});
}

void ProcessSecurityView::BuildSyscallStubTable() {
	if (_stubScanning) {
		Text("Comparing ntdll stubs in-memory vs on-disk...");
		return;
	}

	int patchedCount = 0;
	for (auto& e : _syscallStubs) if (e.IsPatched) patchedCount++;

	if (patchedCount > 0)
		TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "%d patched syscall stub(s)!", patchedCount);
	else TextDisabled("Review per-stub evidence below; unavailable reads are not clean results.");

	if (BeginTable("stubTable", 5, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("Function");
		TableSetupColumn("SSN", ImGuiTableColumnFlags_WidthFixed, 60.0f);
		TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 140.0f);
		TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 80.0f);
		TableSetupColumn("Disk vs Memory Bytes");
		TableHeadersRow();

		for (const auto& entry : _syscallStubs) {
			TableNextRow();
			if (entry.IsPatched) TableSetBgColor(ImGuiTableBgTarget_RowBg0, IM_COL32(180, 40, 40, 60));
			TableSetColumnIndex(0); Text("%s", entry.FunctionName.c_str());
			TableSetColumnIndex(1); Text("0x%X", entry.ServiceNumber);
			TableSetColumnIndex(2); Text("0x%llX", entry.Address);
			TableSetColumnIndex(3);
			if (!entry.Available) TextDisabled("Unavailable");
            else if (entry.IsPatched) TextColored(ImVec4(1.0f, 0.3f, 0.3f, 1.0f), "HOOKED");
			else TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), "Clean");
			TableSetColumnIndex(4);
			if (entry.IsPatched) {
				char buf[128]{};
				sprintf_s(buf, "Disk: %02X %02X %02X %02X | Mem: %02X %02X %02X %02X",
					entry.DiskBytes[0], entry.DiskBytes[1], entry.DiskBytes[2], entry.DiskBytes[3],
					entry.MemoryBytes[0], entry.MemoryBytes[1], entry.MemoryBytes[2], entry.MemoryBytes[3]);
				Text("%s", buf);
			}
			else {
				TextDisabled(entry.Available ? "Match" : "Unavailable");
			}
		}
		EndTable();
	}
}

/* =============== Token Manipulation Detection =============== */

void ProcessSecurityView::ScanTokens(DWORD pid) {
	if (_tokenScanning) return;
	_tokenGeneration = _generation;
	_tokenScanning = true;
	_tokenFuture = std::async(std::launch::async, [pid]() -> TokenInfo {
		TokenInfo info{};
		info.ProcessId = pid;

		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		if (!hProc) return info;

		WCHAR imagePath[MAX_PATH]{};
		DWORD pathSize = MAX_PATH;
		if (::QueryFullProcessImageNameW(hProc, 0, imagePath, &pathSize))
			info.ImageName = WideToUtf8(imagePath);

		HANDLE hToken = nullptr;
		if (!::OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) { ::CloseHandle(hProc); return info; }

		info.Scanned = true;
		BYTE userBuf[256]{};
		DWORD userSize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenUser, userBuf, sizeof(userBuf), &userSize); (info.Scanned &= known != FALSE), known) {
			auto* tokenUser = (TOKEN_USER*)userBuf;
			WCHAR name[128]{}, domain[128]{};
			DWORD nameLen = 128, domainLen = 128;
			SID_NAME_USE sidUse;
			if (::LookupAccountSidW(nullptr, tokenUser->User.Sid, name, &nameLen, domain, &domainLen, &sidUse))
				info.UserName = WideToUtf8(domain) + "\\" + WideToUtf8(name);
		}

		TOKEN_ELEVATION elevation{};
		DWORD elevSize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &elevSize); (info.Scanned &= known != FALSE), known)
			info.IsElevated = elevation.TokenIsElevated != 0;

		BYTE integrityBuf[256]{};
		DWORD integritySize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenIntegrityLevel, integrityBuf, sizeof(integrityBuf), &integritySize); (info.Scanned &= known != FALSE), known) {
			auto* tml = (TOKEN_MANDATORY_LABEL*)integrityBuf;
			auto* subAuthCount = ::GetSidSubAuthorityCount(tml->Label.Sid);
			if (subAuthCount && *subAuthCount > 0) {
				info.IntegrityLevel = *::GetSidSubAuthority(tml->Label.Sid, *subAuthCount - 1);
				if (info.IntegrityLevel >= SECURITY_MANDATORY_SYSTEM_RID) info.IntegrityString = "System";
				else if (info.IntegrityLevel >= SECURITY_MANDATORY_HIGH_RID) info.IntegrityString = "High";
				else if (info.IntegrityLevel >= SECURITY_MANDATORY_MEDIUM_RID) info.IntegrityString = "Medium";
				else if (info.IntegrityLevel >= SECURITY_MANDATORY_LOW_RID) info.IntegrityString = "Low";
				else info.IntegrityString = "Untrusted";
			}
		}

		DWORD sessionId = 0;
		DWORD sessionSize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenSessionId, &sessionId, sizeof(sessionId), &sessionSize); (info.Scanned &= known != FALSE), known)
			info.SessionId = sessionId;

		BYTE privBuf[2048]{};
		DWORD privSize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenPrivileges, privBuf, sizeof(privBuf), &privSize); (info.Scanned &= known != FALSE), known) {
			auto* privs = (TOKEN_PRIVILEGES*)privBuf;
			static const char* suspiciousPrivs[] = {
				"SeDebugPrivilege", "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege",
				"SeLoadDriverPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
				"SeTakeOwnershipPrivilege", "SeImpersonatePrivilege"
			};

			for (DWORD i = 0; i < privs->PrivilegeCount; i++) {
				WCHAR name[128]{};
				DWORD nameLen = 128;
				if (::LookupPrivilegeNameW(nullptr, &privs->Privileges[i].Luid, name, &nameLen)) {
					auto privName = WideToUtf8(name);
					info.Privileges.push_back(privName);
					if (privs->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) {
						info.EnabledPrivileges.push_back(privName);
						for (auto& sp : suspiciousPrivs) {
							if (privName == sp) info.SuspiciousPrivileges = true;
						}
					}
				}
			}
		}

		TOKEN_TYPE tokenType;
		DWORD typeSize = 0;
		if (BOOL known = ::GetTokenInformation(hToken, TokenType, &tokenType, sizeof(tokenType), &typeSize); (info.Scanned &= known != FALSE), known)
			info.IsImpersonating = (tokenType == TokenImpersonation);

		info.Scanned = info.Scanned && !info.UserName.empty() && !info.IntegrityString.empty();
        ::CloseHandle(hToken);
		::CloseHandle(hProc);
		return info;
	});
}

void ProcessSecurityView::BuildTokenPanel() {
	if (_tokenScanning) {
		Text("Inspecting token state...");
		return;
	}
	if (_tokenInfo.ProcessId == 0 || !_tokenInfo.Scanned) {
		TextDisabled("Token data is not available yet for this process.");
		return;
	}

	Text("Process: %s (PID %u)", _tokenInfo.ImageName.c_str(), _tokenInfo.ProcessId);
	Text("User: %s", _tokenInfo.UserName.c_str());
	Text("Session: %u", _tokenInfo.SessionId);
	Text("Integrity: %s (0x%X)", _tokenInfo.IntegrityString.c_str(), _tokenInfo.IntegrityLevel);
	Text("Elevated: %s", _tokenInfo.IsElevated ? "Yes" : "No");
	Text("Impersonating: %s", _tokenInfo.IsImpersonating ? "YES" : "No");

	if (_tokenInfo.SuspiciousPrivileges)
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "Suspicious enabled privileges detected");

	Separator();
	Text("Enabled Privileges (%zu):", _tokenInfo.EnabledPrivileges.size());
	for (auto& p : _tokenInfo.EnabledPrivileges) {
		bool isSuspicious = (p == "SeDebugPrivilege" || p == "SeTcbPrivilege" || p == "SeLoadDriverPrivilege" ||
			p == "SeAssignPrimaryTokenPrivilege" || p == "SeImpersonatePrivilege");
		if (isSuspicious)
			TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "  %s", p.c_str());
		else
			Text("  %s", p.c_str());
	}

	Separator();
	char treeLabel[64]{};
	sprintf_s(treeLabel, "All Privileges (%zu)", _tokenInfo.Privileges.size());
	if (TreeNode(treeLabel)) {
		for (auto& p : _tokenInfo.Privileges)
			BulletText("%s", p.c_str());
		TreePop();
	}
}

/* =============== Debug Object Detection =============== */

void ProcessSecurityView::ScanDebugObjects() {
	if (_debugScanning) return;
	_debugGeneration = _generation;
	_debugScanning = true;
	_debugFuture = std::async(std::launch::async, []() -> std::vector<DebugObjectEntry> {
		std::vector<DebugObjectEntry> results;
		auto NtQIP = GetNtQueryInformationProcess();
		if (!NtQIP) return results;

		DWORD pids[4096]{};
		DWORD bytesReturned = 0;
		if (!::EnumProcesses(pids, sizeof(pids), &bytesReturned)) return results;
		DWORD count = bytesReturned / sizeof(DWORD);

		for (DWORD i = 0; i < count; i++) {
			if (pids[i] == 0) continue;
			HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pids[i]);
			if (!hProc) continue;

			DebugObjectEntry entry;
			entry.ProcessId = pids[i];

			WCHAR imagePath[MAX_PATH]{};
			DWORD pathSize = MAX_PATH;
			if (::QueryFullProcessImageNameW(hProc, 0, imagePath, &pathSize)) {
				auto* name = wcsrchr(imagePath, L'\\');
				entry.ImageName = WideToUtf8(name ? name + 1 : imagePath);
			}

			HANDLE debugObj = nullptr;
			ULONG retLen = 0;
			auto status = NtQIP(hProc, (PROCESSINFOCLASS)30, &debugObj, sizeof(debugObj), &retLen);
			entry.HasDebugObject = (status == 0 && debugObj != nullptr);
			if (entry.HasDebugObject && debugObj) ::CloseHandle(debugObj);

			ULONG_PTR debugPort = 0;
			status = NtQIP(hProc, (PROCESSINFOCLASS)7, &debugPort, sizeof(debugPort), &retLen);
			entry.HasDebugPort = (status == 0 && debugPort != 0);

			if (entry.HasDebugObject || entry.HasDebugPort)
				results.push_back(std::move(entry));

			::CloseHandle(hProc);
		}

		return results;
	});
}

void ProcessSecurityView::BuildDebugObjectTable() {
	if (_debugScanning) {
		Text("Enumerating debug objects...");
		return;
	}
	if (!_debugObjects.empty())
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "%zu process(es) with debug objects attached", _debugObjects.size());
	else
		TextDisabled("No findings returned. Coverage may be unavailable or incomplete.");
	Separator();

	if (BeginTable("debugObjTable", 4, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX | ImGuiTableFlags_AdaptiveWidths | ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg)) {
		TableSetupScrollFreeze(1, 1);
		TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 60.0f);
		TableSetupColumn("Image Name");
		TableSetupColumn("Debug Object", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableSetupColumn("Debug Port", ImGuiTableColumnFlags_WidthFixed, 100.0f);
		TableHeadersRow();

		for (const auto& entry : _debugObjects) {
			TableNextRow();
			TableSetColumnIndex(0); Text("%u", entry.ProcessId);
			TableSetColumnIndex(1); Text("%s", entry.ImageName.c_str());
			TableSetColumnIndex(2); Text("%s", entry.HasDebugObject ? "Yes" : "No");
			TableSetColumnIndex(3); Text("%s", entry.HasDebugPort ? "Yes" : "No");
		}
		EndTable();
	}
}

/* =============== Hypervisor Presence Detection =============== */

void ProcessSecurityView::ScanHypervisor() {
	_hypervisorInfo = {};

	// CPUID leaf 1, ECX bit 31 = hypervisor present
	int cpuInfo[4]{};
	__cpuid(cpuInfo, 1);
	_hypervisorInfo.HypervisorPresent = (cpuInfo[2] & (1 << 31)) != 0;

	if (_hypervisorInfo.HypervisorPresent) {
		// CPUID leaf 0x40000000 = hypervisor vendor
		__cpuid(cpuInfo, 0x40000000);
		char vendor[13]{};
		memcpy(vendor, &cpuInfo[1], 4);
		memcpy(vendor + 4, &cpuInfo[2], 4);
		memcpy(vendor + 8, &cpuInfo[3], 4);
		_hypervisorInfo.VendorId = vendor;
	}

	_hypervisorInfo.AvgRdtscCycles = CpuTiming::MeasureAverage(100, [] {});
	_hypervisorInfo.AvgCpuidCycles = CpuTiming::MeasureAverage(100, [&] { __cpuid(cpuInfo, 0); });
	_hypervisorInfo.TimingAnomaly = _hypervisorInfo.AvgRdtscCycles != 0 && _hypervisorInfo.AvgCpuidCycles > 500;
	_hypervisorInfo.Scanned = true;
}

void ProcessSecurityView::BuildHypervisorPanel() {
	if (!_hypervisorInfo.Scanned) {
		TextDisabled("Hypervisor data is not available yet.");
		return;
	}

	Text("Hypervisor Present (CPUID): %s", _hypervisorInfo.HypervisorPresent ? "YES" : "No");
	if (_hypervisorInfo.HypervisorPresent)
		Text("Hypervisor Vendor: %s", _hypervisorInfo.VendorId.c_str());

	Separator();
	Text("Timing Analysis:");
	if (!_hypervisorInfo.AvgRdtscCycles || !_hypervisorInfo.AvgCpuidCycles) {
		TextDisabled("Timing unavailable: too few valid samples.");
		return;
	}
	Text("  Avg RDTSC-RDTSC: %llu cycles", _hypervisorInfo.AvgRdtscCycles);
	Text("  Avg CPUID cycles: %llu cycles", _hypervisorInfo.AvgCpuidCycles);

	if (_hypervisorInfo.TimingAnomaly)
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "Average CPUID timing exceeded 500 cycles.");
	else
		TextUnformatted("Average CPUID timing was within the threshold.");

	Separator();
	TextDisabled("Note: Timing thresholds are heuristic. Results may vary by CPU.");
}

/* =============== Job Object Inspector =============== */

void ProcessSecurityView::ScanJobObjects(DWORD pid) {
	if (_jobScanning) return;
	_jobGeneration = _generation;
	_jobScanning = true;
	_jobFuture = std::async(std::launch::async, [pid]() -> JobObjectInfo {
		JobObjectInfo info{};
		info.ProcessId = pid;

		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		if (!hProc) return info;

		BOOL inJob = FALSE;
		info.MembershipKnown = ::IsProcessInJob(hProc, nullptr, &inJob) != FALSE;
		info.InJob = inJob != FALSE;

		WCHAR imagePath[MAX_PATH]{};
		DWORD pathSize = MAX_PATH;
		if (::QueryFullProcessImageNameW(hProc, 0, imagePath, &pathSize)) {
			auto* name = wcsrchr(imagePath, L'\\');
			info.ImageName = WideToUtf8(name ? name + 1 : imagePath);
		}


		::CloseHandle(hProc);
		return info;
	});
}

void ProcessSecurityView::BuildJobObjectPanel() {
	if (_jobScanning) {
		Text("Inspecting job object state...");
		return;
	}
	if (_jobInfo.ProcessId == 0 || !_jobInfo.MembershipKnown) {
		TextDisabled("Job object data is not available yet for this process.");
		return;
	}

	Text("Process: %s (PID %u)", _jobInfo.ImageName.c_str(), _jobInfo.ProcessId);
	Text("In Job: %s", _jobInfo.InJob ? "YES" : "No");

	if (!_jobInfo.InJob) {
		TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), "Process is not running inside a job object.");
		return;
	}

	Separator();
	TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "Process is running inside a job object");
    TextDisabled("Detailed job limits/accounting unavailable: no handle to the target job.");
}

/* =============== CFG Status =============== */

void ProcessSecurityView::ScanCfgStatus(DWORD pid) {
	if (_cfgScanning) return;
	_cfgGeneration = _generation;
	_cfgScanning = true;
	_cfgFuture = std::async(std::launch::async, [pid]() -> CfgInfo {
		CfgInfo info{};
		info.ProcessId = pid;

		auto NtQIP = GetNtQueryInformationProcess();
		if (!NtQIP) return info;

		HANDLE hProc = ::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		if (!hProc) return info;

		struct {
			DWORD EnableControlFlowGuard : 1;
			DWORD EnableExportSuppression : 1;
			DWORD StrictMode : 1;
			DWORD EnableXfg : 1;
			DWORD EnableXfgAuditMode : 1;
			DWORD ReservedFlags : 27;
		} cfgPolicy{};

		if (::GetProcessMitigationPolicy(hProc, ProcessControlFlowGuardPolicy, &cfgPolicy, sizeof(cfgPolicy))) {
			info.Scanned = true;
            info.CfgEnabled = cfgPolicy.EnableControlFlowGuard != 0;
			info.CfgStrictMode = cfgPolicy.StrictMode != 0;
			info.CfgExportSuppression = cfgPolicy.EnableExportSuppression != 0;
			info.XfgEnabled = cfgPolicy.EnableXfg != 0;
			info.XfgAuditMode = cfgPolicy.EnableXfgAuditMode != 0;
		}

		::CloseHandle(hProc);
		return info;
	});
}

void ProcessSecurityView::BuildCfgPanel() {
	if (_cfgScanning) {
		Text("Checking process mitigation policy...");
		return;
	}
	if (!_cfgInfo.Scanned) {
		TextDisabled("CFG status is not available yet for this process.");
		return;
	}

	Text("Process PID: %u", _cfgInfo.ProcessId);
	Separator();
	Text("Control Flow Guard (CFG): %s", _cfgInfo.CfgEnabled ? "ENABLED" : "Disabled");
	if (_cfgInfo.CfgEnabled)
		TextColored(ImVec4(0.3f, 1.0f, 0.3f, 1.0f), "  CFG is active - indirect calls are validated");
	else
		TextColored(ImVec4(1.0f, 0.6f, 0.0f, 1.0f), "  CFG is not active");

	Text("CFG Strict Mode: %s", _cfgInfo.CfgStrictMode ? "Yes" : "No");
	Text("Export Suppression: %s", _cfgInfo.CfgExportSuppression ? "Yes" : "No");
	Text("XFG (eXtended Flow Guard): %s", _cfgInfo.XfgEnabled ? "ENABLED" : "Disabled");
	Text("XFG Audit Mode: %s", _cfgInfo.XfgAuditMode ? "Yes" : "No");
}
