#pragma once

#include "ViewBase.h"
#include "TargetToken.h"
#include <future>

class KernelMemoryView : public ViewBase {
public:
	KernelMemoryView();
	void BuildWindow();
	void ResetForTargetChange();
	void PollAsyncResults();
	void Refresh();

	struct BigPoolRow {
		ULONG64 VirtualAddress;
		ULONG64 SizeInBytes;
		std::string Tag;
		bool NonPaged;
		bool Executable;
	};

	struct PoolTagRow {
		std::string Tag;
		ULONG PagedAllocs;
		ULONG PagedFrees;
		ULONG64 PagedUsed;
		ULONG NonPagedAllocs;
		ULONG NonPagedFrees;
		ULONG64 NonPagedUsed;
	};

private:
	void BuildToolBar();
	void BuildSummary();
	void BuildBigPoolTable();
	void BuildPoolTagTable();

	struct Snapshot { std::vector<BigPoolRow> _bigPool; std::vector<PoolTagRow> _poolTags; };
	static TargetResult<Snapshot> Collect(TargetToken target);
	std::future<TargetResult<Snapshot>> _refreshFuture;
	bool _refreshFailed=false;
	bool _refreshRequested=false;
	std::vector<BigPoolRow> _bigPool;
	std::vector<PoolTagRow> _poolTags;
};
