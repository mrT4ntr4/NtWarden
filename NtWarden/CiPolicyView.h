#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <string>

class CiPolicyView : public ViewBase {
public:
	CiPolicyView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

	void ScanCiPolicy();
	void BuildCiPolicyPanel();

private:
	struct CiPolicyInfo {
		bool CodeIntegrityEnabled{ false };
		bool TestSignEnabled{ false };
		bool UmciEnabled{ false };
		bool HvciRunning{ false };
		bool DebugModeEnabled{ false };
		bool FlightSignedEnabled{ false };
		unsigned long CiOptions{ 0 };
		bool Scanned{ false };
	};
	static TargetResult<CiPolicyInfo> Collect(TargetToken target);
	std::future<TargetResult<CiPolicyInfo>> _refreshFuture;
	bool _started=false,_refreshRequested=false,_refreshFailed=false;
	CiPolicyInfo _ciPolicy;
};
