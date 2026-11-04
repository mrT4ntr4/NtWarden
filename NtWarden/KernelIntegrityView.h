#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <vector>
#include <string>

class KernelIntegrityView : public ViewBase {
public:
	KernelIntegrityView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

	void ScanKernelIntegrity();
	void BuildKernelIntegrityTable();

private:
	struct KernelIntegrityEntry {
		std::string FunctionName;
		unsigned long long Address{ 0 };
		unsigned char ExpectedBytes[8]{};
		unsigned char ActualBytes[8]{};
		bool IsPatched{ false };
	};
	static TargetResult<std::vector<KernelIntegrityEntry>> Collect(TargetToken target);
	std::future<TargetResult<std::vector<KernelIntegrityEntry>>> _refreshFuture;
	bool _started=false,_refreshRequested=false,_refreshFailed=false;
	std::vector<KernelIntegrityEntry> _kernelIntegrity;
	bool _scanned{ false };
};
