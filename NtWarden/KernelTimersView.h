#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>

class KernelTimersView : public ViewBase {
public:
	KernelTimersView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void Refresh();

private:
	struct TimerCpuRow {
		ULONG Cpu;
		ULONG ContextSwitches;
		ULONG DpcCount;
		ULONG DpcRate;
		ULONG TimeIncrement;
		ULONG DpcBypassCount;
		ULONG ApcBypassCount;
	};

	void BuildToolBar();
	void BuildTable();

	struct Snapshot { std::vector<TimerCpuRow> _rows; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	std::vector<TimerCpuRow> _rows;
};
