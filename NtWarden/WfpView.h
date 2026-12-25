#pragma once
#include "../KWinSys/KWinSysPublic.h"
#include <vector>
#include <future>
#include "TargetToken.h"

class WfpView {
public:
    void BuildWindow();
    void RefreshNow();
	void ResetForTargetChange();
	void PollAsyncResults();
private:
    void RefreshFilters();
    void RefreshCallouts();
    void BuildFiltersTab();
    void BuildCalloutsTab();

    std::vector<WFP_FILTER_ENTRY> _filters;
    std::vector<WFP_CALLOUT_ENTRY> _callouts;
    bool _filtersLoaded{ false };
    bool _calloutsLoaded{ false };
    bool _filtersLoading{ false };
    bool _calloutsLoading{ false };
    std::future<TargetResult<std::vector<WFP_FILTER_ENTRY>>> _filtersFuture;
    std::future<TargetResult<std::vector<WFP_CALLOUT_ENTRY>>> _calloutsFuture;
};
