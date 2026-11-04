#include "pch.h"
#include "ProcessVMTracker.h"
#include <unordered_map>
#include <limits>
#include <cstdint>

using namespace WinSys;

bool MemoryRegionItem::operator==(const MemoryRegionItem& other) const {
	return BaseAddress == other.BaseAddress && AllocationBase == other.AllocationBase
		&& AllocationProtect == other.AllocationProtect && RegionSize == other.RegionSize
		&& Protect == other.Protect && State == other.State && Type == other.Type;
}

struct ProcessVMTracker::Impl {
	Impl(HANDLE hProcess) : _hProcess(hProcess) {
	}

	Impl(DWORD pid) : Impl(::OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid)) {
	}

	bool IsValid() const {
		return _hProcess != nullptr;
	}

	~Impl() {
		if (_hProcess)
			::CloseHandle(_hProcess);
	}

	const std::vector<std::shared_ptr<MemoryRegionItem>>& GetRegions() const {
		return _items;
	}
	const std::vector<std::shared_ptr<MemoryRegionItem>>& GetNewRegions() const {
		return _newItems;
	}
	const std::vector<std::shared_ptr<MemoryRegionItem>>& GetOldRegions() const {
		return _deletedItems;
	}

	size_t EnumRegions();
	bool LastEnumerationSucceeded() const { return _lastEnumerationSucceeded; }

private:
	HANDLE _hProcess;
	bool _hasSnapshot{ false };
	bool _lastEnumerationSucceeded{false};
	std::vector<std::shared_ptr<MemoryRegionItem>> _items, _newItems, _deletedItems;
	std::unordered_map<MemoryRegionItem, std::shared_ptr<MemoryRegionItem>> _set;
};

ProcessVMTracker::ProcessVMTracker(HANDLE hProcess) : _impl(new Impl(hProcess)) {
}

ProcessVMTracker::ProcessVMTracker(DWORD pid) : _impl(new Impl(pid)) {
}

ProcessVMTracker::~ProcessVMTracker() = default;

bool ProcessVMTracker::IsValid() const {
	return _impl->IsValid();
}

bool ProcessVMTracker::LastEnumerationSucceeded() const { return _impl->LastEnumerationSucceeded(); }

const std::vector<std::shared_ptr<MemoryRegionItem>>& ProcessVMTracker::GetRegions() const {
	return _impl->GetRegions();
}

const std::vector<std::shared_ptr<MemoryRegionItem>>& ProcessVMTracker::GetNewRegions() const {
	return _impl->GetNewRegions();
}

const std::vector<std::shared_ptr<MemoryRegionItem>>& ProcessVMTracker::GetOldRegions() const {
	return _impl->GetOldRegions();
}

size_t ProcessVMTracker::EnumRegions() {
	return _impl->EnumRegions();
}

size_t ProcessVMTracker::Impl::EnumRegions() {
	_lastEnumerationSucceeded=false;
	_newItems.clear(); _deletedItems.clear();
	if (!IsValid()) return _items.size();

	// Stage the whole walk; neither displayed records nor the identity map change
	// on a failed/truncated query. VQEx's documented end is INVALID_PARAMETER
	// above this target's address space, not the inspecting process's bounds.
	std::vector<std::shared_ptr<MemoryRegionItem>> items;
	std::unordered_map<MemoryRegionItem,std::shared_ptr<MemoryRegionItem>> next;
	items.reserve(_items.empty() ? 1024 : _items.size()+32);
	next.reserve(_set.size());
	uintptr_t address=0;
	for (;;) {
		auto mi=std::make_shared<MemoryRegionItem>();
		auto bytes=::VirtualQueryEx(_hProcess,reinterpret_cast<void*>(address),mi.get(),sizeof(MEMORY_BASIC_INFORMATION));
		if (!bytes) {
			auto error=::GetLastError();
			DWORD exitCode=0;
			if(error!=ERROR_INVALID_PARAMETER || !::GetExitCodeProcess(_hProcess,&exitCode) || exitCode!=STILL_ACTIVE)
				return _items.size();
			break;
		}
		auto base=reinterpret_cast<uintptr_t>(mi->BaseAddress);
		if(bytes!=sizeof(MEMORY_BASIC_INFORMATION) || base!=address || !mi->RegionSize ||
			mi->RegionSize>(std::numeric_limits<uintptr_t>::max)()-base)
			return _items.size();
		auto end=base+mi->RegionSize;
		if(end<=address) return _items.size();
		next.emplace(*mi,mi); items.push_back(std::move(mi)); address=end;
	}
	for(const auto& mi:items) if(_hasSnapshot && !_set.count(*mi)) _newItems.push_back(mi);
	for(const auto& [key,mi]:_set) if(!next.count(key)) _deletedItems.push_back(mi);
	_set=std::move(next); _items=std::move(items);
	_hasSnapshot=true; _lastEnumerationSucceeded=true;
	return _items.size();
}
