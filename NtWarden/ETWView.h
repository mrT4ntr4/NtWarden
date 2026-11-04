#pragma once
#include "ViewBase.h"
#include "TargetToken.h"
#include <future>

struct ImGuiTableSortSpecsColumn;
class TabManager;

class ETWView : public ViewBase {
public:
	ETWView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void BuildToolBar();
	void RefreshNow();

private:
	struct SessionInfo {
		std::wstring Name;
		ULONG BufferSizeMb{ 0 };
		ULONG BuffersWritten{ 0 };
		ULONG EventsLost{ 0 };
		ULONG LogFileMode{ 0 };
	};

	struct ProviderInfo {
		std::wstring Name;
		std::wstring Guid;
	};

	void Refresh();
	struct Snapshot { std::vector<SessionInfo> _sessions; std::vector<ProviderInfo> _providers; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	bool _started{false};
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	void BuildSessionsTable();
	void BuildProvidersTable();

	const ImGuiTableColumnSortSpecs* _specs = nullptr;
	bool _modalOpen : 1 = false, _killFailed : 1 = false;
	std::vector<SessionInfo> _sessions;
	std::vector<ProviderInfo> _providers;

};
