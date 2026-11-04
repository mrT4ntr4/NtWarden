#pragma once

#include "imgui.h"
#include <vector>
#include <string>
#include "TargetToken.h"
#include <future>

struct MiniFilterEntry {
	std::wstring FilterName;
	std::wstring Altitude;
	ULONG FrameID;
	ULONG NumberOfInstances;
};

struct MiniFilterInstanceEntry {
	std::wstring InstanceName;
	std::wstring VolumeName;
	std::wstring Altitude;
};

class MiniFilterView {
public:
	void BuildWindow();
	void ResetForTargetChange();
	void Refresh();
	void PollAsyncResults();

private:
	struct Snapshot { bool Filters=true; std::wstring Name; std::vector<MiniFilterEntry> FilterRows; std::vector<MiniFilterInstanceEntry> Instances; };
	static TargetResult<Snapshot> CollectFilters(TargetToken target);
	void RequestInstances(const std::wstring& name);
	bool _requestFilters=false;
	std::wstring _requestInstances;
	std::future<TargetResult<Snapshot>> _refreshFuture;
	std::vector<MiniFilterEntry> _filters;
	std::vector<MiniFilterInstanceEntry> _instances;
	bool _needsRefresh = true;
	bool _loadFailed = false;
	int _selectedFilter = -1;
	std::wstring _selectedFilterName;

	static ImGuiTableFlags table_flags;
};
