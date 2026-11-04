#pragma once

#include <stdint.h>
#include <algorithm>
#include <cstring>

#include <windows.h>
#include <iphlpapi.h>
#include <tcpmib.h>
#include <udpmib.h>

namespace WinSys {
	struct ProcessOrThreadKey {
		int64_t Created;
		uint32_t Id;

		bool operator==(const ProcessOrThreadKey& other) const {
			return other.Created == Created && other.Id == Id;
		}
	};

	struct HandleKey {
		uint32_t ProcessId;
		uint32_t Handle;
		size_t Object;

		HandleKey(uint32_t pid, uint32_t handle, size_t obj) : ProcessId(pid), Handle(handle), Object(obj) {}
		HandleKey() {}

		bool operator==(const HandleKey& other) const {
			return other.Handle == Handle && other.ProcessId == ProcessId && Object == other.Object;
		}
	};

	enum class ConnectionType :DWORD {
		Invalid = 0,
		Tcp = 1, TcpV6 = 2, Udp = 4, UdpV6 = 8,
		All = 15
	};
	DEFINE_ENUM_FLAG_OPERATORS(ConnectionType);

	struct Connection {
		MIB_TCP_STATE State{};
		DWORD Pid;
		ConnectionType Type;
		union {
			DWORD LocalAddress;
			UCHAR ucLocalAddress[16]{ 0 };
		};
		union {
			DWORD RemoteAddress;
			UCHAR ucRemoteAddress[16]{ 0 };
		};
		DWORD LocalPort;
		DWORD RemotePort{ 0 };
		LONGLONG TimeStamp{ 0 };
		std::wstring ModuleName;
		std::wstring ModulePath;

		bool operator==(const Connection& other) const {
			return
				Type == other.Type &&
				std::memcmp(ucLocalAddress, other.ucLocalAddress, (Type == ConnectionType::TcpV6 || Type == ConnectionType::UdpV6) ? 16 : 4) == 0 &&
				std::memcmp(ucRemoteAddress, other.ucRemoteAddress, (Type == ConnectionType::TcpV6 || Type == ConnectionType::UdpV6) ? 16 : 4) == 0 &&
				LocalPort == other.LocalPort && RemotePort == other.RemotePort &&
				TimeStamp == other.TimeStamp && Pid == other.Pid;
		}
	};

}

template<>
struct std::hash<WinSys::ProcessOrThreadKey> {
	size_t operator()(const WinSys::ProcessOrThreadKey& key) const {
		return key.Created ^ key.Id;
	}
};

template<>
struct std::hash<WinSys::HandleKey> {
	size_t operator()(const WinSys::HandleKey& key) const {
		return key.Handle ^ key.ProcessId ^ key.Object;
	}
};

template<>
struct std::hash<WinSys::Connection> {
	const size_t operator()(const WinSys::Connection& conn) const {
		size_t result = conn.Pid;
		auto mix = [&](size_t value) { result ^= value + 0x9e3779b9 + (result << 6) + (result >> 2); };
		mix(static_cast<size_t>(conn.Type)); mix(conn.LocalPort); mix(conn.RemotePort); mix(static_cast<size_t>(conn.TimeStamp));
		const int bytes = (conn.Type == WinSys::ConnectionType::TcpV6 || conn.Type == WinSys::ConnectionType::UdpV6) ? 16 : 4;
		for (int i = 0; i < bytes; ++i) { mix(conn.ucLocalAddress[i]); mix(conn.ucRemoteAddress[i]); }
		return result;
	}
};
