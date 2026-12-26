#include "pch.h"
#include "ActiveConnectionTracker.h"

#pragma comment(lib,"Iphlpapi")

using namespace WinSys;

namespace {
	inline thread_local BYTE g_moduleInfoBuffer[1 << 10];

	void InitTcp4Connection(Connection* conn, const MIB_TCPROW_OWNER_MODULE& item) {
		DWORD size = sizeof(g_moduleInfoBuffer);
		auto moduleInfo = reinterpret_cast<PTCPIP_OWNER_MODULE_BASIC_INFO>(g_moduleInfoBuffer);
		if (ERROR_SUCCESS == ::GetOwnerModuleFromTcpEntry(const_cast<PMIB_TCPROW_OWNER_MODULE>(&item), TCPIP_OWNER_MODULE_INFO_BASIC, moduleInfo, &size)) {
			conn->ModuleName = moduleInfo->pModuleName;
			conn->ModulePath = moduleInfo->pModulePath;
		}
		conn->Pid = item.dwOwningPid;
		conn->TimeStamp = item.liCreateTimestamp.QuadPart;
		conn->LocalPort = item.dwLocalPort;
		conn->LocalAddress = item.dwLocalAddr;
		conn->RemoteAddress = item.dwRemoteAddr;
		conn->RemotePort = item.dwRemotePort;
		conn->Type = ConnectionType::Tcp;
		conn->State = static_cast<MIB_TCP_STATE>(item.dwState);
	}

	void InitTcp6Connection(Connection* conn, const MIB_TCP6ROW_OWNER_MODULE& item) {
		DWORD size = sizeof(g_moduleInfoBuffer);
		auto moduleInfo = reinterpret_cast<PTCPIP_OWNER_MODULE_BASIC_INFO>(g_moduleInfoBuffer);
		if (ERROR_SUCCESS == ::GetOwnerModuleFromTcp6Entry(const_cast<PMIB_TCP6ROW_OWNER_MODULE>(&item), TCPIP_OWNER_MODULE_INFO_BASIC, moduleInfo, &size)) {
			conn->ModuleName = moduleInfo->pModuleName;
			conn->ModulePath = moduleInfo->pModulePath;
		}
		conn->Pid = item.dwOwningPid;
		conn->LocalPort = item.dwLocalPort;
		conn->RemotePort = item.dwRemotePort;
		::memcpy(conn->ucLocalAddress, item.ucLocalAddr, sizeof(conn->ucLocalAddress));
		::memcpy(conn->ucRemoteAddress, item.ucRemoteAddr, sizeof(conn->ucRemoteAddress));
		conn->TimeStamp = item.liCreateTimestamp.QuadPart;
		conn->Type = ConnectionType::TcpV6;
		conn->State = static_cast<MIB_TCP_STATE>(item.dwState);
	}

	void InitUdp4Connection(Connection* conn, const MIB_UDPROW_OWNER_MODULE& item) {
		DWORD size = sizeof(g_moduleInfoBuffer);
		auto moduleInfo = reinterpret_cast<PTCPIP_OWNER_MODULE_BASIC_INFO>(g_moduleInfoBuffer);
		if (ERROR_SUCCESS == ::GetOwnerModuleFromUdpEntry(const_cast<PMIB_UDPROW_OWNER_MODULE>(&item), TCPIP_OWNER_MODULE_INFO_BASIC, moduleInfo, &size)) {
			conn->ModuleName = moduleInfo->pModuleName;
			conn->ModulePath = moduleInfo->pModulePath;
		}
		conn->Pid = item.dwOwningPid;
		conn->LocalPort = item.dwLocalPort;
		conn->LocalAddress = item.dwLocalAddr;
		conn->Type = ConnectionType::Udp;
		conn->State = static_cast<MIB_TCP_STATE>(0);
		conn->TimeStamp = item.liCreateTimestamp.QuadPart;
	}

	void InitUdp6Connection(Connection* conn, const MIB_UDP6ROW_OWNER_MODULE& item) {
		DWORD size = sizeof(g_moduleInfoBuffer);
		auto moduleInfo = reinterpret_cast<PTCPIP_OWNER_MODULE_BASIC_INFO>(g_moduleInfoBuffer);
		if (ERROR_SUCCESS == ::GetOwnerModuleFromUdp6Entry(const_cast<PMIB_UDP6ROW_OWNER_MODULE>(&item), TCPIP_OWNER_MODULE_INFO_BASIC, moduleInfo, &size)) {
			conn->ModuleName = moduleInfo->pModuleName;
			conn->ModulePath = moduleInfo->pModulePath;
		}
		conn->Pid = item.dwOwningPid;
		conn->LocalPort = item.dwLocalPort;
		::memcpy(conn->ucLocalAddress, item.ucLocalAddr, sizeof(item.ucLocalAddr));
		conn->Type = ConnectionType::UdpV6;
		conn->State = static_cast<MIB_TCP_STATE>(0);
		conn->TimeStamp = item.liCreateTimestamp.QuadPart;
	}

	template<typename Table, typename Query, typename Init>
	bool ReadTable(Query query, Init init, ActiveConnectionTracker::ConnectionVec& rows) {
		DWORD size = 1 << 16;
		for (int attempt = 0; attempt < 4 && size <= (16 << 20); ++attempt) {
			std::vector<BYTE> buffer(size);
			auto error = query(buffer.data(), &size);
			if (error == ERROR_INSUFFICIENT_BUFFER) continue;
			if (error != NO_ERROR) return false;
			auto table = reinterpret_cast<Table*>(buffer.data());
			if (table->dwNumEntries > (buffer.size() - offsetof(Table, table)) / sizeof(table->table[0])) return false;
			for (DWORD i = 0; i < table->dwNumEntries; ++i) {
				auto record = std::make_shared<Connection>();
				init(record.get(), table->table[i]);
				rows.push_back(std::move(record));
			}
			return true;
		}
		return false;
	}
}

int WinSys::ActiveConnectionTracker::EnumConnections() {
	// No published record/map is touched until every requested native table succeeds.
	ConnectionVec rows;
	auto wanted = [&](ConnectionType type) { return (_trackedConnections & type) == type; };
	bool ok = true;
	if (wanted(ConnectionType::Tcp)) ok = ReadTable<MIB_TCPTABLE_OWNER_MODULE>([](auto p, auto n) { return ::GetExtendedTcpTable(p,n,FALSE,AF_INET,TCP_TABLE_OWNER_MODULE_ALL,0); }, InitTcp4Connection, rows);
	if (ok && wanted(ConnectionType::TcpV6)) ok = ReadTable<MIB_TCP6TABLE_OWNER_MODULE>([](auto p, auto n) { return ::GetExtendedTcpTable(p,n,FALSE,AF_INET6,TCP_TABLE_OWNER_MODULE_ALL,0); }, InitTcp6Connection, rows);
	if (ok && wanted(ConnectionType::Udp)) ok = ReadTable<MIB_UDPTABLE_OWNER_MODULE>([](auto p, auto n) { return ::GetExtendedUdpTable(p,n,FALSE,AF_INET,UDP_TABLE_OWNER_MODULE,0); }, InitUdp4Connection, rows);
	if (ok && wanted(ConnectionType::UdpV6)) ok = ReadTable<MIB_UDP6TABLE_OWNER_MODULE>([](auto p, auto n) { return ::GetExtendedUdpTable(p,n,FALSE,AF_INET6,UDP_TABLE_OWNER_MODULE,0); }, InitUdp6Connection, rows);
	_newConnections.clear(); _closedConnections.clear();
	if (!ok) return -1;
	ConnectionMap next;
	for (const auto& row : rows) {
		next.emplace(*row, row);
		if (_hasSnapshot && !_connectionMap.count(*row)) _newConnections.push_back(row);
	}
	for (const auto& [key, row] : _connectionMap)
		if (!next.count(key)) _closedConnections.push_back(row);
	_hasSnapshot=true;
	_connectionMap = std::move(next);
	_connections = std::move(rows);
	return static_cast<int>(_connections.size());
}

void WinSys::ActiveConnectionTracker::SetTrackingFlags(ConnectionType type) {
	_trackedConnections = type;
}

ConnectionType ActiveConnectionTracker::GetTrackingFlags() const {
	return _trackedConnections;
}

void ActiveConnectionTracker::Reset() {
	_hasSnapshot=false;
	_connections.clear();
	_newConnections.clear();
	_closedConnections.clear();
	_connectionMap.clear();
}

const std::vector<std::shared_ptr<Connection>>& ActiveConnectionTracker::GetConnections() const {
	return _connections;
}

const std::vector<std::shared_ptr<Connection>>& ActiveConnectionTracker::GetCloseConnections() const {
	return _closedConnections;
}

const std::vector<std::shared_ptr<Connection>>& ActiveConnectionTracker::GetNewConnections() const {
	return _newConnections;
}


