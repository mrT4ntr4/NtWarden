#pragma once
#include "../KWinSys/KWinSysPublic.h"
#include <string>
#include <vector>
#include <future>
#include "TargetToken.h"

class IrpDispatchView {
public:
    void BuildWindow();
    void RefreshNow();
	void ResetForTargetChange();
	void PollAsyncResults();
private:
    void QueryDriver(const wchar_t* driverName);

    struct IrpEntry {
        int Index;
        std::string FunctionName;
        unsigned long long Address;
        std::string Owner;
    };

    std::vector<IrpEntry> _entries;
    char _driverNameBuf[256]{ "\\Driver\\Tcpip" };
    std::string _selectedDriverDisplay;
    bool _queried{ false };
    bool _loading{ false };
    std::future<TargetResult<std::vector<IrpEntry>>> _queryFuture;
};
