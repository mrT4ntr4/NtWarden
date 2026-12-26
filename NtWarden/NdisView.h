#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>
#include <vector>

class NdisView : public ViewBase {
public:
	NdisView();

	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

private:
	struct AdapterInfo {
		std::wstring FriendlyName;
		std::wstring Description;
		std::wstring DnsSuffix;
		std::wstring MacAddress;
		std::wstring OperStatus;
		std::wstring Type;
		std::wstring IpAddress;
		std::wstring Gateway;
	};

	void Refresh();
	struct Snapshot { std::vector<AdapterInfo> _adapters; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	bool _started{false};
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	void BuildToolBar();
	void BuildTable();

	static std::wstring FormatMacAddress(const BYTE* address, ULONG length);
	static PCWSTR IfTypeToString(ULONG type);

private:
	std::vector<AdapterInfo> _adapters;
};
