#include "../../NtWarden/pch.h"
#ifdef CLIENT_BASELINE
#include "out/client-baseline/RemoteClient.h"
#else
#include "../../NtWarden/RemoteClient.h"
#endif
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <thread>
using Clock = std::chrono::steady_clock;
static int failures;
static void Check(bool ok, const char *name) {
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok)
		++failures;
}
static bool Read(SOCKET s, void *p, int n) {
	auto b = (char *)p;
	while (n) {
		int r = recv(s, b, n, 0);
		if (r <= 0)
			return false;
		b += r;
		n -= r;
	}
	return true;
}
static bool ReadRequest(SOCKET s, WinSysMessageHeader &h) {
	if (!Read(s, &h, sizeof(h)) || h.DataSize > 8192)
		return false;
	std::vector<char> body(h.DataSize);
	return body.empty() || Read(s, body.data(), (int)body.size());
}
static void Reply(SOCKET s, uint32_t type, const void *p = nullptr, uint32_t n = 0) {
	WinSysMessageHeader h{type, n, 0};
	send(s, (char *)&h, sizeof(h), 0);
	if (n)
		send(s, (const char *)p, n, 0);
}
static bool PingPeer(SOCKET s, uint32_t version = WINSYS_PROTOCOL_VERSION_NET) {
	WinSysMessageHeader h{};
	if (!ReadRequest(s, h))
		return false;
	Reply(s, MSG_RESP_PING, &version, sizeof(version));
	return true;
}
struct Peer {
	SOCKET listener;
	uint16_t port;
	std::thread worker;
	Peer(std::function<void(SOCKET)> action) {
		listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(listener, (sockaddr *)&a, sizeof(a));
		listen(listener, 1);
		int n = sizeof(a);
		getsockname(listener, (sockaddr *)&a, &n);
		port = ntohs(a.sin_port);
		worker = std::thread([=] {
			SOCKET s = accept(listener, nullptr, nullptr);
			if (s != INVALID_SOCKET) {
				action(s);
				shutdown(s, SD_BOTH);
				closesocket(s);
			}
		});
	}
	~Peer() {
		RemoteClient::Disconnect();
		closesocket(listener);
		worker.join();
	}
};

#ifndef CLIENT_BASELINE
static void TestTargetEpochs() {
	const auto initialLocal = RemoteClient::GetSessionGeneration();
	Check(!RemoteClient::IsRemoteMode() && initialLocal != 0, "initial local target has a nonzero epoch");
	std::atomic<unsigned> sideEffects{0};
	auto peer = [&](SOCKET socket) {
		if (!PingPeer(socket))
			return;
		WinSysMessageHeader header{};
		while (ReadRequest(socket, header)) {
			if (header.MessageType == MSG_REQ_EPROCESS_OFFSETS) {
				++sideEffects;
				Reply(socket, MSG_RESP_EPROCESS_OFFSETS);
			} else if (header.MessageType == MSG_REQ_MEMORY_WRITE) {
				++sideEffects;
				MemoryWriteResponseNet result{};
				Reply(socket, MSG_RESP_MEMORY_WRITE, &result, sizeof(result));
			} else {
				Reply(socket, MSG_RESP_PROCESSES);
			}
		}
	};
	auto rejectLocalWork = [&](uint64_t capturedLocal) {
		EPROCESS_OFFSETS offsets{};
		MEMORY_WRITE_REQUEST input{};
		MEMORY_WRITE_RESULT result{};
		Check(!RemoteClient::SendEprocessOffsets(offsets, capturedLocal) && !RemoteClient::LastRequestSucceeded(),
		      "captured local epoch rejects delayed offsets");
		Check(!RemoteClient::MemoryWrite(input, result, capturedLocal) && !RemoteClient::LastRequestSucceeded(),
		      "captured local epoch rejects delayed memory write");
		RemoteClient::GetProcesses(); // Flush the peer's serialized request observations.
		Check(RemoteClient::LastRequestSucceeded() && sideEffects == 0,
		      "captured local side effects send no network requests");
	};
	{
		Peer first(peer);
		Check(RemoteClient::Connect("127.0.0.1", first.port), "first epoch test remote connects");
		const auto firstRemote = RemoteClient::GetSessionGeneration();
		Check(firstRemote > initialLocal, "first remote advances the local epoch");
		rejectLocalWork(initialLocal);
		RemoteClient::Disconnect();
		const auto secondLocal = RemoteClient::GetSessionGeneration();
		Check(!RemoteClient::IsRemoteMode() && secondLocal > firstRemote && secondLocal != initialLocal,
		      "returning local invalidates old local work without epoch reuse");
		Peer second(peer);
		Check(RemoteClient::Connect("127.0.0.1", second.port), "second epoch test remote connects");
		Check(RemoteClient::GetSessionGeneration() > secondLocal, "second remote advances the new local epoch");
		rejectLocalWork(secondLocal);
	}
	{
		std::atomic<bool> firstPing{false}, releaseFirst{false};
		Peer first([&](SOCKET socket) {
			WinSysMessageHeader header{};
			ReadRequest(socket, header);
			firstPing = true;
			while (!releaseFirst)
				std::this_thread::yield();
			uint32_t version = WINSYS_PROTOCOL_VERSION_NET;
			Reply(socket, MSG_RESP_PING, &version, sizeof(version));
		});
		bool oldConnected = true;
		std::thread oldConnect([&] { oldConnected = RemoteClient::Connect("127.0.0.1", first.port); });
		while (!firstPing)
			std::this_thread::yield();
		const auto firstPublished = RemoteClient::GetSessionGeneration();
		Peer second(peer);
		const bool newConnected = RemoteClient::Connect("127.0.0.1", second.port);
		const auto secondPublished = RemoteClient::GetSessionGeneration();
		releaseFirst = true;
		oldConnect.join();
		Check(newConnected && secondPublished > firstPublished, "overlapping connects publish increasing epochs");
		Check(!oldConnected && RemoteClient::GetSessionGeneration() == secondPublished && RemoteClient::IsConnected(),
		      "old connect completion cannot restore an older epoch");
	}
}
#endif
int main(int argc, char **argv) {
	WSADATA w{};
	WSAStartup(MAKEWORD(2, 2), &w);
#ifndef CLIENT_BASELINE
	TestTargetEpochs();
	if (argc > 1 && strcmp(argv[1], "--target-epochs") == 0) {
		printf("%d failures\n", failures);
		return failures ? 1 : 0;
	}
#endif
	{
		Peer p([](SOCKET s) { PingPeer(s, 999); });
		Check(!RemoteClient::Connect("127.0.0.1", p.port), "reject protocol version mismatch");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			ProcessInfoNet item{};
			item.Id = 123;
			Reply(s, MSG_RESP_SERVICES, &item, sizeof(item));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::GetProcesses().empty(), "reject response type mismatch");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			char data[sizeof(ProcessInfoNet) + 1]{};
			Reply(s, MSG_RESP_PROCESSES, data, sizeof(data));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::GetProcesses().empty(), "reject indivisible array");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			ProcessInfoNet item{};
			memset(item.ImageName, 'x', sizeof(item.ImageName));
			Reply(s, MSG_RESP_PROCESSES, &item, sizeof(item));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::GetProcesses().empty(), "reject unterminated string");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			uint32_t version = 99;
			Reply(s, MSG_RESP_SYSINFO, &version, sizeof(version));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::GetSystemInfo().MajorVersion == 0, "reject truncated fixed response");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			std::this_thread::sleep_for(std::chrono::milliseconds(6200));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		auto t = Clock::now();
		RemoteClient::GetProcesses();
		auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count();
		Check(ms >= 4500 && ms < 5700, "silent peer bounded by total five-second deadline");
	}
#ifndef CLIENT_BASELINE

	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			Reply(s, MSG_RESP_PROCESSES);
			ReadRequest(s, h);
			WinSysMessageHeader error{MSG_RESP_PROCESSES, 0, WINSYS_STATUS_ERROR};
			send(s, (char *)&error, sizeof(error), 0);
		});
		Check(RemoteClient::Connect("127.0.0.1", p.port), "connect valid ping");
		Check(RemoteClient::GetSessionGeneration() != 0, "actual generation nonzero");
		Check(RemoteClient::GetProcesses().empty() && RemoteClient::LastRequestSucceeded(),
		      "empty array is successful");
		bool other = true;
		std::thread t([&] { other = RemoteClient::LastRequestSucceeded(); });
		t.join();
		Check(!other && RemoteClient::LastRequestSucceeded(), "request outcome is thread local");
		RemoteClient::GetProcesses();
		Check(!RemoteClient::LastRequestSucceeded(), "server error distinct from empty success");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			WinSysMessageHeader reply{MSG_RESP_PROCESSES, sizeof(ProcessInfoNet), 0};
			auto b = (char *)&reply;
			for (size_t i = 0; i < sizeof(reply); ++i) {
				if (send(s, b + i, 1, 0) <= 0)
					break;
				std::this_thread::sleep_for(std::chrono::milliseconds(600));
			}
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		auto t = Clock::now();
		RemoteClient::GetProcesses();
		auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count();
		Check(ms < 5700, "partial header does not renew deadline");
		Check(!RemoteClient::IsConnected() && RemoteClient::IsRemoteMode(), "I/O failure retains remote intent");
		Check(strlen(RemoteClient::GetConnectedAddress()) > 0, "failed target address retained");
		RemoteClient::Disconnect();
		Check(!RemoteClient::IsRemoteMode(), "explicit disconnect clears remote intent");
	}
	{
		std::atomic<bool> received{false};
		Peer old([&](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			received = true;
			char b;
			recv(s, &b, 1, 0);
		});
		RemoteClient::Connect("127.0.0.1", old.port);
		auto oldGeneration = RemoteClient::GetSessionGeneration();
		std::thread query([] { RemoteClient::GetProcesses(); });
		while (!received)
			std::this_thread::yield();
		auto t = Clock::now();
		RemoteClient::Disconnect();
		Check(Clock::now() - t < std::chrono::milliseconds(250), "disconnect does not wait for request lock");
		Peer fresh([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			if (ReadRequest(s, h))
				Reply(s, MSG_RESP_PROCESSES);
		});
		Check(RemoteClient::Connect("127.0.0.1", fresh.port), "reconnect while old request exits");
		query.join();
		Check(RemoteClient::IsConnected() && RemoteClient::GetSessionGeneration() != oldGeneration,
		      "old request cannot invalidate replacement");
		EPROCESS_OFFSETS offsets{};
		Check(!RemoteClient::SendEprocessOffsets(offsets, oldGeneration) && !RemoteClient::LastRequestSucceeded(),
		      "stale offsets blocked inside serialization");
		MEMORY_WRITE_REQUEST input{};
		MEMORY_WRITE_RESULT output{};
		Check(!RemoteClient::MemoryWrite(input, output, oldGeneration), "stale memory write blocked");
		Check(RemoteClient::GetProcesses().empty() && RemoteClient::LastRequestSucceeded(),
		      "stale operations sent no bytes to new target");
	}
	{
		std::atomic<bool> received{false};
		Peer p([&](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			received = true;
			std::this_thread::sleep_for(std::chrono::milliseconds(4500));
			Reply(s, MSG_RESP_PROCESSES);
			ReadRequest(s, h);
			std::this_thread::sleep_for(std::chrono::milliseconds(1600));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		std::thread first([] { RemoteClient::GetProcesses(); });
		while (!received)
			std::this_thread::yield();
		auto t = Clock::now();
		RemoteClient::GetProcesses();
		auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count();
		first.join();
		Check(ms >= 4500 && ms < 5700, "queued request shares queue and I/O deadline");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			RegistryValueNet v{};
			v.Type = 1;
			v.DataSize = 2;
			v.Data[0] = 'x';
			Reply(s, MSG_RESP_REGISTRY_ENUM, &v, sizeof(v));
			ReadRequest(s, h);
			v.DataSize = 2049;
			Reply(s, MSG_RESP_REGISTRY_ENUM, &v, sizeof(v));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::EnumRegistryValues(L"HKCU").size() == 1 && RemoteClient::LastRequestSucceeded(),
		      "registry raw string does not require terminator");
		Check(RemoteClient::EnumRegistryValues(L"HKCU").empty() && !RemoteClient::LastRequestSucceeded(),
		      "registry byte count bounded");
	}

	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			ULONG_PTR item = 123;
			Reply(s, MSG_RESP_SSDT, &item, sizeof(item));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		auto values = RemoteClient::GetSSDT();
		Check(values[0] == 0 && !RemoteClient::LastRequestSucceeded(), "fixed SSDT array requires exact wire size");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			unsigned long count = ULONG_MAX;
			Reply(s, MSG_RESP_MODULE_SNAPSHOT, &count, sizeof(count));
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		unsigned long count = 0;
		Check(!RemoteClient::CreateModuleSnapshot(count) && count == 0, "legacy snapshot count bounded");
	}

	{
		std::atomic<bool> snapshotStarted{false};
		std::atomic<bool> sequenceOk{true};
		Peer p([&](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			sequenceOk = h.MessageType == MSG_REQ_MODULE_SNAPSHOT;
			unsigned long count = 300;
			Reply(s, MSG_RESP_MODULE_SNAPSHOT, &count, sizeof(count));
			snapshotStarted = true;
			for (unsigned long start = 0; start < count;) {
				Read(s, &h, sizeof(h));
				MODULE_PAGE_REQUEST req{};
				Read(s, &req, sizeof(req));
				sequenceOk = sequenceOk && h.MessageType == MSG_REQ_MODULE_PAGES && req.StartIndex == start;
				std::vector<KERNEL_MODULE_ENTRY> values(req.Count);
				for (size_t i = 0; i < values.size(); ++i)
					values[i].ImageBase = start + i + 1;
				Reply(s, MSG_RESP_MODULE_PAGES, values.data(), (uint32_t)(values.size() * sizeof(KERNEL_MODULE_ENTRY)));
				start += req.Count;
			}
			ReadRequest(s, h);
			sequenceOk = sequenceOk && h.MessageType == MSG_REQ_RELEASE_SNAPSHOT;
			Reply(s, MSG_RESP_RELEASE_SNAPSHOT);
			ReadRequest(s, h);
			sequenceOk = sequenceOk && h.MessageType == MSG_REQ_PROCESSES;
			Reply(s, MSG_RESP_PROCESSES);
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		std::vector<KERNEL_MODULE_ENTRY> modules;
		bool outcome = false;
		std::thread t([&] {
			modules = RemoteClient::GetModuleSnapshot();
			outcome = RemoteClient::LastRequestSucceeded();
		});
		while (!snapshotStarted)
			std::this_thread::yield();
		RemoteClient::GetProcesses();
		t.join();
		Check(sequenceOk && outcome && modules.size() == 300 && modules.back().ImageBase == 300,
		      "complete module transaction serializes all pages and release");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			unsigned long count = 0;
			Reply(s, MSG_RESP_MODULE_SNAPSHOT, &count, sizeof(count));
			ReadRequest(s, h);
			Reply(s, MSG_RESP_RELEASE_SNAPSHOT);
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		Check(RemoteClient::GetModuleSnapshot().empty() && RemoteClient::LastRequestSucceeded(),
		      "complete empty module snapshot succeeds and releases");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			WinSysMessageHeader reply{MSG_RESP_PROCESSES, sizeof(ProcessInfoNet), 0};
			send(s, (char *)&reply, sizeof(reply), 0);
			char b = 0;
			for (int i = 0; i < 12; i++) {
				if (send(s, &b, 1, 0) <= 0)
					break;
				std::this_thread::sleep_for(std::chrono::milliseconds(600));
			}
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		auto t = Clock::now();
		RemoteClient::GetProcesses();
		Check(Clock::now() - t < std::chrono::milliseconds(5700), "partial body does not renew deadline");
	}

	{
		Peer p([](SOCKET s) {
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			std::this_thread::sleep_for(std::chrono::milliseconds(6200));
		});
		auto t = Clock::now();
		Check(!RemoteClient::Connect("127.0.0.1", p.port) && Clock::now() - t < std::chrono::milliseconds(5700),
		      "connect includes ping in total deadline");
	}
	{
		Peer p([](SOCKET s) {
			PingPeer(s);
			WinSysMessageHeader h{};
			ReadRequest(s, h);
			unsigned long count = 300;
			Reply(s, MSG_RESP_MODULE_SNAPSHOT, &count, sizeof(count));
			for (int page = 0; page < 2; page++) {
				if (!ReadRequest(s, h))
					break;
				std::this_thread::sleep_for(std::chrono::milliseconds(3000));
				std::vector<KERNEL_MODULE_ENTRY> values(page ? 44 : 256);
				Reply(s, MSG_RESP_MODULE_PAGES, values.data(), (uint32_t)(values.size() * sizeof(KERNEL_MODULE_ENTRY)));
			}
		});
		RemoteClient::Connect("127.0.0.1", p.port);
		auto t = Clock::now();
		Check(RemoteClient::GetModuleSnapshot().empty() && !RemoteClient::LastRequestSucceeded() &&
		          Clock::now() - t < std::chrono::milliseconds(5700),
		      "complete module deadline is shared across pages");
	}
#endif
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
