#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>

class IPCView : public ViewBase {
public:
	IPCView();

	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void RefreshNow();

private:
	struct RpcEndpointInfo {
		std::wstring InterfaceId;
		unsigned short MajorVersion{ 0 };
		unsigned short MinorVersion{ 0 };
		std::wstring Binding;
		std::wstring Annotation;
	};

	struct NamedPipeInfo {
		std::wstring Name;
	};

	void Refresh();
	struct Snapshot { std::vector<RpcEndpointInfo> _rpcEndpoints; std::vector<NamedPipeInfo> _namedPipes; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	bool _started{false};
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	void BuildToolBar();
	void BuildRpcTable();
	void BuildNamedPipesTable();

	std::vector<RpcEndpointInfo> _rpcEndpoints;
	std::vector<NamedPipeInfo> _namedPipes;
};
