#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <string>

class DseStatusView : public ViewBase {
public:
	DseStatusView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

	void ScanDseStatus();
	void BuildDsePanel();
	void DecodeDseInfo(unsigned long ciOptions, unsigned long secureBootReg, unsigned long vbsReg);

private:
	struct DseInfo {
		bool DseEnabled{ true };
		bool TestSigningEnabled{ false };
		bool SecureBootEnabled{ false };
		bool HvciEnabled{ false };
		bool VbsEnabled{ false };
		unsigned long CodeIntegrityOptions{ 0 };
		bool Scanned{ false };
	};
	static DseInfo Decode(unsigned long ciOptions,unsigned long secureBootReg,unsigned long vbsReg);
	static TargetResult<DseInfo> Collect(TargetToken target);
	std::future<TargetResult<DseInfo>> _refreshFuture;
	bool _started=false,_refreshRequested=false,_refreshFailed=false;
	DseInfo _dseInfo;
};
