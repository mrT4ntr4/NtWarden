#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <vector>

class RootCertificatesView : public ViewBase {
public:
	struct CertificateInfo {
		std::wstring Subject;
		std::wstring Issuer;
		std::wstring Thumbprint;
		std::wstring Store;
		std::wstring Expires;
	};

	RootCertificatesView();

	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

private:
	void Refresh();
	struct Snapshot { std::vector<CertificateInfo> _certificates; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	bool _started{false};
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	void BuildToolBar();
	void BuildTable();

private:
	std::vector<CertificateInfo> _certificates;
};
