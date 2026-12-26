#include "pch.h"
#include <mutex>
#include "ProcessManager.h"
#include "Keys.h"
#include "ProcessInfo.h"
#include "ThreadInfo.h"
#include "Processes.h"

#pragma comment(lib, "ntdll")

using namespace WinSys;

namespace {
	// Keep the existing trailing-storage contract, with matching allocation/deallocation.
	template<typename T> std::shared_ptr<T> MakeInfo(size_t extraBytes) {
		if (extraBytes == 0)
			return std::make_shared<T>();
		if (extraBytes > SIZE_MAX - sizeof(T))
			throw std::bad_array_new_length();
		auto storage = ::operator new(sizeof(T) + extraBytes);
		T* object;
		try {
			object = new (storage) T();
		}
		catch (...) {
			::operator delete(storage);
			throw;
		}
		return std::shared_ptr<T>(object, [](T* value) {
			value->~T();
			::operator delete(value);
		});
	}
}

struct ProcessManager::Impl {
	using ProcessMap = std::unordered_map<ProcessOrThreadKey, std::shared_ptr<ProcessInfo>>;
	using ThreadMap = std::unordered_map<ProcessOrThreadKey, std::shared_ptr<ThreadInfo>>;

	// processes

	std::unordered_map<uint32_t, std::shared_ptr<ProcessInfo>> _processesById;
	std::vector<std::shared_ptr<ProcessInfo>> _processes;
	std::vector<std::shared_ptr<ProcessInfo>> _terminatedProcesses;
	std::vector<std::shared_ptr<ProcessInfo>> _newProcesses;
	ProcessMap _processesByKey;

	// threads

	std::vector<std::shared_ptr<ThreadInfo>> _threads;
	std::vector<std::shared_ptr<ThreadInfo>> _newThreads;
	std::vector<std::shared_ptr<ThreadInfo>> _terminatedThreads;
	std::unordered_map<uint32_t, std::shared_ptr<ThreadInfo>> _threadsById;
	ThreadMap _threadsByKey;

	LARGE_INTEGER _prevTicks{};
	LARGE_INTEGER _perfFrequency{};
	bool _lastEnumerationSucceeded{ false };
	static uint32_t _totalProcessors;
	static bool _isElevated;

	Impl() {
		::QueryPerformanceFrequency(&_perfFrequency);
		// Independent view workers may construct their private managers together.
		static std::once_flag systemInitialized;
		std::call_once(systemInitialized,[] {
			_totalProcessors = ::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
			auto process=Process::OpenById(::GetCurrentProcessId());
			_isElevated = process && process->IsElevated();
		});
	}

	size_t EnumProcesses(bool includeThreads, uint32_t pid, size_t extraProcessBytes, size_t extraThreadBytes);
	std::shared_ptr<ProcessInfo> BuildProcessInfo(const SYSTEM_PROCESS_INFORMATION* info, bool includeThreads, ThreadMap
		& threadsByKey, int64_t delta, std::shared_ptr<ProcessInfo> pi,	size_t extraBytesProcess, size_t extraBytesThread, bool extended);
	float CalculateCpuUsage(int64_t currentKernelTime, int64_t currentUserTime, int64_t previousKernelTime, int64_t previousUserTime, int64_t elapsedTicks) const;
	std::vector<std::shared_ptr<ProcessInfo>>& GetProcesses() {
		return _processes;
	}

	const std::vector<std::shared_ptr<ProcessInfo>>& GetProcesses() const {
		return _processes;
	}

	std::shared_ptr<ProcessInfo> GetProcessInfo(int index) const;
	std::shared_ptr<ProcessInfo> GetProcessById(uint32_t pid) const {
		auto it = _processesById.find(pid);
		return it == _processesById.end() ? nullptr : it->second;
	}

	std::shared_ptr<ProcessInfo> GetProcessByKey(const ProcessOrThreadKey& key) const;
	const std::vector<std::shared_ptr<ProcessInfo>>& GetTerminatedProcesses() const;
	const std::vector<std::shared_ptr<ProcessInfo>>& GetNewProcesses() const;
	std::vector<std::shared_ptr<ThreadInfo>>& GetThreads() {
		return _threads;
	}
	const std::vector<std::shared_ptr<ThreadInfo>>& GetThreads() const {
		return _threads;
	}

	size_t GetProcessCount() const {
		return _processes.size();
	}

	std::shared_ptr<ThreadInfo> GetThreadInfo(int index) const {
		return _threads[index];
	}

	std::shared_ptr<ThreadInfo> GetThreadByKey(const ProcessOrThreadKey& key) const {
		auto it = _threadsByKey.find(key);
		return it == _threadsByKey.end() ? nullptr : it->second;
	}

	const std::vector<std::shared_ptr<ThreadInfo>>& GetTerminatedThreads() const {
		return _terminatedThreads;
	}

	const std::vector<std::shared_ptr<ThreadInfo>>& GetNewThreads() const {
		return _newThreads;
	}

	size_t GetThreadCount() const {
		return _threads.size();
	}

};

uint32_t ProcessManager::Impl::_totalProcessors;
bool ProcessManager::Impl::_isElevated;

ProcessManager::ProcessManager() : _impl(std::make_unique<Impl>()) {}
ProcessManager::~ProcessManager() = default;


std::shared_ptr<ProcessInfo> ProcessManager::GetProcessInfo(int index) const {
	return _impl->GetProcessInfo(index);
}

std::shared_ptr<ProcessInfo> ProcessManager::GetProcessById(uint32_t pid) const {
	return _impl->GetProcessById(pid);
}

std::shared_ptr<ProcessInfo> ProcessManager::GetProcessByKey(const ProcessOrThreadKey& key) const {
	return _impl->GetProcessByKey(key);
}

const std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::GetTerminatedProcesses() const {
	return _impl->GetTerminatedProcesses();
}
const std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::GetNewProcesses() const {
	return _impl->GetNewProcesses();
}

std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::GetProcesses() {
	return _impl->GetProcesses();
}

const std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::GetProcesses() const {
	return _impl->GetProcesses();
}

std::vector<std::shared_ptr<ThreadInfo>>& ProcessManager::GetThreads() {
	return _impl->GetThreads();
}
const std::vector<std::shared_ptr<ThreadInfo>>& ProcessManager::GetThreads() const {
	return _impl->GetThreads();
}

size_t ProcessManager::EnumProcesses() {
	return _impl->EnumProcesses(false, 0, 0, 0);
}

bool ProcessManager::LastEnumerationSucceeded() const noexcept {
	return _impl->_lastEnumerationSucceeded;
}

std::shared_ptr<ThreadInfo> ProcessManager::GetThreadInfo(int index) const {
	return _impl->GetThreadInfo(index);
}

std::shared_ptr<ThreadInfo> ProcessManager::GetThreadByKey(const ProcessOrThreadKey& key) const {
	return _impl->GetThreadByKey(key);
}

const std::vector<std::shared_ptr<ThreadInfo>>& ProcessManager::GetTerminatedThreads() const {
	return _impl->GetTerminatedThreads();
}

const std::vector<std::shared_ptr<ThreadInfo>>& ProcessManager::GetNewThreads() const {
	return _impl->GetNewThreads();
}

size_t ProcessManager::GetThreadCount() const {
	return _impl->GetThreadCount();
}

size_t WinSys::ProcessManager::GetProcessCount() const {
	return _impl->GetProcesses().size();
}

std::wstring ProcessManager::GetProcessNameById(uint32_t pid) const {
	auto pi = GetProcessById(pid);
	return pi ? pi->GetImageName() : L"";
}

size_t ProcessManager::EnumProcessesAndThreads(uint32_t pid, size_t extraBytesProcess, size_t extraBytesThread) {
	return _impl->EnumProcesses(true, pid, extraBytesProcess, extraBytesThread);
}

size_t ProcessManager::Impl::EnumProcesses(bool includeThreads, uint32_t pid, size_t extraBytesProcess, size_t extraBytesThread) {
	_newProcesses.clear();
	_terminatedProcesses.clear();
	_newThreads.clear();
	_terminatedThreads.clear();
	_lastEnumerationSucceeded = false;

	// Query completely before touching the published snapshot or its timing baseline.
	constexpr ULONG maxSize = 256 * 1024 * 1024;
	ULONG size = 1 << 22;
	std::unique_ptr<BYTE[]> buffer;
	LARGE_INTEGER ticks{};
	const bool extended = _isElevated;
	for (unsigned attempt = 0; attempt < 4; ++attempt) {
		buffer = std::make_unique<BYTE[]>(size);
		ULONG len = 0;
		::QueryPerformanceCounter(&ticks);
		auto status = NtQuerySystemInformation(extended ? SystemFullProcessInformation : SystemProcessInformation,
			buffer.get(), size, &len);
		if (NT_SUCCESS(status)) {
			_lastEnumerationSucceeded = true;
			break;
		}
		if (status != STATUS_INFO_LENGTH_MISMATCH && status != STATUS_BUFFER_TOO_SMALL)
			break;
		const auto nextSize = (std::max)(static_cast<uint64_t>(len), static_cast<uint64_t>(size) * 2);
		if (nextSize > maxSize)
			break;
		size = static_cast<ULONG>(nextSize);
	}
	if (!_lastEnumerationSucceeded)
		return _processes.size();
	auto delta = ticks.QuadPart - _prevTicks.QuadPart;

	std::vector<std::shared_ptr<ProcessInfo>> processes;
	processes.reserve(_processes.empty() ? 256 : _processes.size() + 10);
	ProcessMap processesByKey;
	processesByKey.reserve(_processes.size() == 0 ? 256 : _processes.size() + 10);
	_processesById.clear();
	_processesById.reserve(_processes.capacity());

	ThreadMap threadsByKey;
	if (includeThreads) {
		threadsByKey.reserve(1024);
		if (_threads.empty())
			_newThreads.reserve(1024);
		_threads.clear();
		_threadsById.clear();
	}

	{
		auto p = reinterpret_cast<SYSTEM_PROCESS_INFORMATION*>(buffer.get());

		for (;;) {
			if (pid == 0 || pid == HandleToULong(p->UniqueProcessId)) {
				ProcessOrThreadKey key = { p->CreateTime.QuadPart, HandleToULong(p->UniqueProcessId) };
				std::shared_ptr<ProcessInfo> pi;
				if (auto it = _processesByKey.find(key); it == _processesByKey.end()) {
					// new process
					pi = BuildProcessInfo(p, includeThreads, threadsByKey, delta, pi, extraBytesProcess, extraBytesThread, extended);
					_newProcesses.push_back(pi);
					pi->CPU = 0;
				}
				else {
					auto& pi2 = it->second;
					auto cpu = CalculateCpuUsage(p->KernelTime.QuadPart, p->UserTime.QuadPart, pi2->KernelTime, pi2->UserTime, delta);
					pi = BuildProcessInfo(p, includeThreads, threadsByKey, delta, pi2, extraBytesProcess, extraBytesThread, extended);
					pi->CPU = cpu;

					// remove from known processes
					_processesByKey.erase(key);
				}
				processes.push_back(pi);
				//
				// add process to maps
				//
				processesByKey.insert(std::make_pair(key, pi));
				_processesById.insert(std::make_pair(pi->Id, pi));
			}
			if (p->NextEntryOffset == 0)
				break;
			p = reinterpret_cast<SYSTEM_PROCESS_INFORMATION*>((BYTE*)p + p->NextEntryOffset);
		}
	}
	_processes = std::move(processes);

	//
	// remaining processes are terminated ones
	//
	_terminatedProcesses.clear();
	_terminatedProcesses.reserve(_processesByKey.size());
	for (const auto&[key, pi] : _processesByKey)
		_terminatedProcesses.push_back(pi);

	_processesByKey = std::move(processesByKey);

	if (includeThreads) {
		_terminatedThreads.clear();
		_terminatedThreads.reserve(_threadsByKey.size());
		for (const auto&[key, ti] : _threadsByKey)
			_terminatedThreads.push_back(ti);

		_threadsByKey = std::move(threadsByKey);
	}

	_prevTicks = ticks;

	return static_cast<uint32_t>(_processes.size());
}

float ProcessManager::Impl::CalculateCpuUsage(int64_t currentKernelTime, int64_t currentUserTime,
	int64_t previousKernelTime, int64_t previousUserTime, int64_t elapsedTicks) const {
	if (elapsedTicks <= 0 || _perfFrequency.QuadPart <= 0 || _totalProcessors == 0)
		return 0.0f;

	auto cpuTimeDelta = (currentKernelTime + currentUserTime) - (previousKernelTime + previousUserTime);
	if (cpuTimeDelta <= 0)
		return 0.0f;

	auto elapsed100ns = static_cast<double>(elapsedTicks) * 10000000.0 / static_cast<double>(_perfFrequency.QuadPart);
	if (elapsed100ns <= 0.0)
		return 0.0f;

	auto cpu = (static_cast<double>(cpuTimeDelta) * 100.0) / elapsed100ns / static_cast<double>(_totalProcessors);
	if (cpu < 0.0)
		return 0.0f;
	if (cpu > 100.0)
		return 100.0f;
	return static_cast<float>(cpu);
}

#ifdef __cplusplus
#if _MSC_VER >= 1300
#define TYPE_ALIGNMENT( t ) __alignof(t)
#endif
#else
#define TYPE_ALIGNMENT( t ) \
	FIELD_OFFSET( struct { char x; t test; }, test )
#endif

std::shared_ptr<ProcessInfo> ProcessManager::Impl::BuildProcessInfo(
	const SYSTEM_PROCESS_INFORMATION* info, bool includeThreads, ThreadMap& threadsByKey, int64_t delta, std::shared_ptr<ProcessInfo> pi,
	size_t extraBytesProcess, size_t extraBytesThread, bool extended) {
	if (pi == nullptr) {
		pi = MakeInfo<ProcessInfo>(extraBytesProcess);
		pi->Id = HandleToULong(info->UniqueProcessId);
		pi->SessionId = info->SessionId;
		pi->CreateTime = info->CreateTime.QuadPart;
		pi->Key.Created = pi->CreateTime;
		pi->Key.Id = pi->Id;
		pi->ParentId = HandleToULong(info->InheritedFromUniqueProcessId);
		auto name = info->UniqueProcessId == 0 ? L"(Idle)" : std::wstring(info->ImageName.Buffer, info->ImageName.Length / sizeof(WCHAR));
		if (extended && info->UniqueProcessId) {
			auto ext = (SYSTEM_PROCESS_INFORMATION_EXTENSION*)((BYTE*)info + 
				FIELD_OFFSET(SYSTEM_PROCESS_INFORMATION, Threads) + sizeof(SYSTEM_EXTENDED_THREAD_INFORMATION) * info->NumberOfThreads);
			pi->JobObjectId = ext->JobObjectId;
			auto index = name.rfind(L'\\');
			if (ext->UserSidOffset != 0) {
				auto sid = reinterpret_cast<PSID>((BYTE*)ext + ext->UserSidOffset);
				if (::IsValidSid(sid)) {
					auto sidSize = ::GetLengthSid(sid);
					if (sidSize <= sizeof(pi->UserSid))
						::memcpy(pi->UserSid, sid, sidSize);
				}
			}
			pi->_processName = index == std::wstring::npos ? name : name.substr(index + 1);
			pi->_nativeImagePath = name;
			if (ext->PackageFullNameOffset > 0) {
				pi->_packageFullName = (const wchar_t*)((BYTE*)ext + ext->PackageFullNameOffset);
			}
		}
		else {
			pi->_processName = name;
			pi->JobObjectId = 0;
		}
	}

	pi->ThreadCount = info->NumberOfThreads;
	pi->BasePriority = info->BasePriority;
	pi->UserTime = info->UserTime.QuadPart;
	pi->KernelTime = info->KernelTime.QuadPart;
	pi->HandleCount = info->HandleCount;
	pi->PageFaultCount = info->PageFaultCount;
	pi->PeakThreads = info->NumberOfThreadsHighWatermark;
	pi->PeakVirtualSize = info->PeakVirtualSize;
	pi->VirtualSize = info->VirtualSize;
	pi->WorkingSetSize = info->WorkingSetSize;
	pi->WorkingSetPrivateSize = info->WorkingSetPrivateSize.QuadPart;
	pi->PeakWorkingSetSize = info->PeakWorkingSetSize;
	pi->PagefileUsage = info->PagefileUsage;
	pi->OtherOperationCount = info->OtherOperationCount.QuadPart;
	pi->ReadOperationCount = info->ReadOperationCount.QuadPart;
	pi->WriteOperationCount = info->WriteOperationCount.QuadPart;
	pi->HardFaultCount = info->HardFaultCount;
	pi->OtherTransferCount = info->OtherTransferCount.QuadPart;
	pi->ReadTransferCount = info->ReadTransferCount.QuadPart;
	pi->WriteTransferCount = info->WriteTransferCount.QuadPart;
	pi->PeakPagefileUsage = info->PeakPagefileUsage;
	pi->CycleTime = info->CycleTime;
	pi->NonPagedPoolUsage = info->QuotaNonPagedPoolUsage;
	pi->PagedPoolUsage = info->QuotaPagedPoolUsage;
	pi->PeakNonPagedPoolUsage = info->QuotaPeakNonPagedPoolUsage;
	pi->PeakPagedPoolUsage = info->QuotaPeakPagedPoolUsage;
	pi->PrivatePageCount = info->PrivatePageCount;

	if (includeThreads && pi->Id > 0) {
		pi->ClearThreads();
		auto threadCount = info->NumberOfThreads;
		for (ULONG i = 0; i < threadCount; i++) {
			auto tinfo = extended ? reinterpret_cast<const SYSTEM_EXTENDED_THREAD_INFORMATION*>(info->Threads) + i : nullptr;
			auto& baseInfo = extended ? tinfo->ThreadInfo : info->Threads[i];
			ProcessOrThreadKey key = { baseInfo.CreateTime.QuadPart, HandleToULong(baseInfo.ClientId.UniqueThread) };
			std::shared_ptr<ThreadInfo> thread;
			bool newobject = true;
			int64_t cpuTime;
			if (auto it = _threadsByKey.find(key); it != _threadsByKey.end()) {
				thread = it->second;
				cpuTime = thread->UserTime + thread->KernelTime;
				newobject = false;
			}
			if (newobject) {
				thread = MakeInfo<ThreadInfo>(extraBytesThread);
				thread->_processName = pi->GetImageName();
				thread->Id = HandleToULong(baseInfo.ClientId.UniqueThread);
				thread->ProcessId = HandleToULong(baseInfo.ClientId.UniqueProcess);
				thread->CreateTime = baseInfo.CreateTime.QuadPart;
				thread->StartAddress = baseInfo.StartAddress;
				if (extended) {
					thread->StackBase = tinfo->StackBase;
					thread->StackLimit = tinfo->StackLimit;
					thread->Win32StartAddress = tinfo->Win32StartAddress;
					thread->TebBase = tinfo->TebBase;
				}
				thread->Key = key;
			}
			thread->KernelTime = baseInfo.KernelTime.QuadPart;
			thread->UserTime = baseInfo.UserTime.QuadPart;
			thread->Priority = baseInfo.Priority;
			thread->BasePriority = baseInfo.BasePriority;
			thread->ThreadState = (ThreadState)baseInfo.ThreadState;
			thread->WaitReason = (WaitReason)baseInfo.WaitReason;
			thread->WaitTime = baseInfo.WaitTime;
			thread->ContextSwitches = baseInfo.ContextSwitches;

			pi->AddThread(thread);

			_threads.push_back(thread);
			if (newobject) {
				// new thread
				thread->CPU = 0;
				_newThreads.push_back(thread);
			}
			else {
				thread->CPU = CalculateCpuUsage(thread->KernelTime, thread->UserTime, 0, cpuTime, delta);
				_threadsByKey.erase(thread->Key);
			}
			threadsByKey.insert(std::make_pair(thread->Key, thread));
			_threadsById.insert(std::make_pair(thread->Id, thread));
		}
	}
	return pi;
}

std::shared_ptr<ProcessInfo> ProcessManager::Impl::GetProcessInfo(int index) const {
	return _processes[index];
}

std::shared_ptr<ProcessInfo> ProcessManager::Impl::GetProcessByKey(const ProcessOrThreadKey& key) const {
	auto it = _processesByKey.find(key);
	return it == _processesByKey.end() ? nullptr : it->second;
}

const std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::Impl::GetTerminatedProcesses() const {
	return _terminatedProcesses;
}

const std::vector<std::shared_ptr<ProcessInfo>>& ProcessManager::Impl::GetNewProcesses() const {
	return _newProcesses;
}

