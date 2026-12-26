#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <vector>
#include <string>

class HypervisorHookView : public ViewBase {
public:
	HypervisorHookView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

	void ScanHypervisorHooks();
	void BuildHypervisorHookTable();

private:
	struct HypervisorHookEntry {
		std::string FunctionName;
		unsigned long long Address{ 0 };
		unsigned long long AvgCycles{ 0 };
		unsigned long long BaselineCycles{ 0 };
		bool TimingAnomaly{ false };
	};
	static TargetResult<std::vector<HypervisorHookEntry>> Collect(TargetToken target);
	std::future<TargetResult<std::vector<HypervisorHookEntry>>> _refreshFuture;
	bool _started=false,_refreshRequested=false,_refreshFailed=false;
	std::vector<HypervisorHookEntry> _hypervisorHooks;
};
