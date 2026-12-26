#pragma once

#include "ActiveConnectionTracker.h"
#include "ProcessManager.h"
#include "ProcessInfo.h"
#include "ViewBase.h"
#include <future>
#include "TargetToken.h"
#include "WinSysProtocol.h"

class NetworkView : public ViewBase {
public:
	NetworkView();

	void BuildWindow();
	void RefreshNow();
	void ResetForTargetChange();
	void PollAsyncResults();

private:
	void BuildToolBar();
	void BuildConnectionsTable();
	void RefreshConnections();

	static PCWSTR ProtocolToString(WinSys::ConnectionType type);
	static PCWSTR StateToString(MIB_TCP_STATE state);
	static std::wstring FormatAddress(const WinSys::Connection& conn, bool local);
	static std::wstring FormatEndpoint(const WinSys::Connection& conn, bool local);
	static uint16_t FormatPort(DWORD port);

private:
	struct QueryState { WinSys::ActiveConnectionTracker Tracker; std::unique_ptr<WinSys::ProcessManager> Processes; };
	std::shared_ptr<QueryState> _worker = std::make_shared<QueryState>();
	struct LocalSnapshot {
		std::vector<std::shared_ptr<WinSys::Connection>> Connections;
		std::unordered_map<DWORD,std::wstring> Names;
	};
	std::vector<std::shared_ptr<WinSys::Connection>> _localConnections;
	std::future<TargetResult<LocalSnapshot>> _localFuture;
	std::unordered_map<DWORD, std::wstring> _processNames;
	const ImGuiTableColumnSortSpecs* _specs{ nullptr };
	WinSys::ConnectionType _trackingFlags{ WinSys::ConnectionType::All };
	bool _resolveProcesses{ true };

	// Remote mode: store connections locally
	std::vector<std::shared_ptr<WinSys::Connection>> _remoteConnections;

	// Async remote fetch
	std::future<TargetResult<std::vector<ConnectionNet>>> _remoteFuture;
	bool _remoteFetchPending = false;
};
