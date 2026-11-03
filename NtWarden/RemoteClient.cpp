#include "pch.h"
#include "RemoteClient.h"
#include <WS2tcpip.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <limits>
#include <memory>
#pragma comment(lib, "ws2_32.lib")

namespace {
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
constexpr auto OperationTimeout = std::chrono::seconds(5);
thread_local bool lastSucceeded = false;
struct Session {
	explicit Session(SOCKET value) : socket(value) {}
	~Session() {
		if (socket != INVALID_SOCKET)
			closesocket(socket);
	}
	void Cancel() {
		if (!cancelled.exchange(true) && socket != INVALID_SOCKET)
			shutdown(socket, SD_BOTH);
	}
	const SOCKET socket;
	std::timed_mutex requests;
	std::atomic<bool> cancelled{false};
	std::atomic<bool> ready{false};
	uint64_t generation = 0;
	std::string address;
};
std::mutex stateMutex;
std::shared_ptr<Session> currentSession;
// Local mode is a target epoch too; zero is only an explicit request wildcard.
uint64_t targetGeneration = 1;
std::shared_ptr<Session> Current() {
	std::lock_guard<std::mutex> lock(stateMutex);
	return currentSession;
}
bool EnsureWSA() {
	static const bool ok = [] {
		WSADATA data{};
		return WSAStartup(MAKEWORD(2, 2), &data) == 0;
	}();
	return ok;
}
bool Wait(SOCKET socket, bool writing, Deadline deadline) {
	auto left = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now()).count();
	if (left <= 0)
		return false;
	timeval timeout{static_cast<long>(left / 1000000), static_cast<long>(left % 1000000)};
	fd_set set, errors;
	FD_ZERO(&set);
	FD_SET(socket, &set);
	FD_ZERO(&errors);
	FD_SET(socket, &errors);
	return select(0, writing ? nullptr : &set, writing ? &set : nullptr, &errors, &timeout) > 0 &&
	       !FD_ISSET(socket, &errors);
}
template <class T, size_t N> bool Terminated(const T (&text)[N]) {
	return std::find(text, text + N, T{}) != text + N;
}
template <class T> bool Valid(const T &) {
	return true;
}
bool Valid(const ProcessInfoNet &v) {
	return Terminated(v.ImageName) && Terminated(v.ImagePath);
}
bool Valid(const ServiceInfoNet &v) {
	return Terminated(v.Name) && Terminated(v.DisplayName) && Terminated(v.BinaryPath);
}
bool Valid(const ConnectionNet &v) {
	return Terminated(v.ModuleName);
}
bool Valid(const SysInfoNet &v) {
	return Terminated(v.DisplayVersion) && Terminated(v.ProductName);
}
bool Valid(const KernelBaseInfoNet &v) {
	return Terminated(v.PdbFileName);
}
bool Valid(const PerformanceSnapshotNet &v) {
	return Terminated(v.CpuName) && Terminated(v.GpuName);
}
bool Valid(const RegistryEnumRequestNet &v) {
	return Terminated(v.Path);
}
bool Valid(const RegistryKeyNet &v) {
	return Terminated(v.Name);
}
bool Valid(const RegistryValueNet &v) {
	return Terminated(v.Name) && v.DataSize <= sizeof(v.Data);
}
bool Valid(const IrpDispatchRequestNet &v) {
	return Terminated(v.DriverName);
}
bool Valid(const BigPoolEntryNet &v) {
	return Terminated(v.Tag);
}
bool Valid(const PoolTagEntryNet &v) {
	return Terminated(v.Tag);
}
bool Valid(const EtwSessionNet &v) {
	return Terminated(v.Name);
}
bool Valid(const EtwProviderNet &v) {
	return Terminated(v.Name) && Terminated(v.Guid);
}
bool Valid(const CertificateNet &v) {
	return Terminated(v.Subject) && Terminated(v.Issuer) && Terminated(v.Store) && Terminated(v.Expires) &&
	       Terminated(v.Thumbprint);
}
bool Valid(const AdapterInfoNet &v) {
	return Terminated(v.Name) && Terminated(v.Description) && Terminated(v.Type) && Terminated(v.Status) &&
	       Terminated(v.Mac) && Terminated(v.IpAddress) && Terminated(v.Gateway);
}
bool Valid(const RpcEndpointNet &v) {
	return Terminated(v.InterfaceId) && Terminated(v.Binding) && Terminated(v.Annotation);
}
bool Valid(const NamedPipeNet &v) {
	return Terminated(v.Name);
}
bool Valid(const MiniFilterNet &v) {
	return Terminated(v.Name) && Terminated(v.Altitude);
}
bool Valid(const FilterInstanceRequestNet &v) {
	return Terminated(v.FilterName);
}
bool Valid(const FilterInstanceNet &v) {
	return Terminated(v.InstanceName) && Terminated(v.VolumeName);
}
bool Valid(const ObjDirectoryRequestNet &v) {
	return Terminated(v.Path);
}
bool Valid(const ObjectEntryNet &v) {
	return Terminated(v.Name) && Terminated(v.TypeName) && Terminated(v.SymLinkTarget) && Terminated(v.FullPath);
}
bool Valid(const NtdllFunctionNet &v) {
	return Terminated(v.Name);
}
bool Valid(const InstrumentationCbNet &v) {
	return Terminated(v.ImageName);
}
bool Valid(const KernelIntegrityNet &v) {
	return Terminated(v.FunctionName);
}
bool Valid(const ByovdEntryNet &v) {
	return Terminated(v.DriverName) && Terminated(v.DriverPath);
}
bool Valid(const HypervisorHookEntryNet &v) {
	return Terminated(v.FunctionName);
}
bool Valid(const MODULE_INFO &v) {
	return Terminated(v.name);
}
bool Valid(const KERNEL_MODULE_ENTRY &v) {
	return Terminated(v.Name) && Terminated(v.FullPath);
}
bool Valid(const KERNEL_PROCESS_ENTRY &v) {
	return Terminated(v.ImageName);
}
bool Valid(const CROSS_CHECK_PROCESS_ENTRY &v) {
	return Terminated(v.ImageName);
}
bool Valid(const WFP_FILTER_ENTRY &v) {
	return Terminated(v.DisplayName) && Terminated(v.LayerName) && Terminated(v.ProviderName);
}
bool Valid(const WFP_CALLOUT_ENTRY &v) {
	return Terminated(v.DisplayName) && Terminated(v.LayerName) && Terminated(v.ProviderName);
}
bool Valid(const GDT_INFO &v) {
	return v.EntryCount <= _countof(v.Entries);
}
bool Valid(const IDT_INFO &v) {
	return v.EntryCount <= _countof(v.Entries);
}
bool Valid(const IRP_DISPATCH_RESULT &v) {
	return v.Count <= _countof(v.Entries);
}

// One operation owns its session and serialization lock. Cancellation only shuts
// down that session; the socket cannot be reused until the last owner releases it.
struct Request {
	Deadline deadline;
	std::shared_ptr<Session> session;
	std::unique_lock<std::timed_mutex> lock;
	bool usable = false;
	explicit Request(uint64_t expected = 0) : deadline(Clock::now() + OperationTimeout), session(Current()) {
		Acquire(true, expected);
	}
	Request(std::shared_ptr<Session> value, Deadline end, bool requireReady, uint64_t expected = 0)
	    : deadline(end), session(std::move(value)) {
		Acquire(requireReady, expected);
	}
	void Acquire(bool requireReady, uint64_t expected) {
		lastSucceeded = false;
		if (!session)
			return;
		lock = std::unique_lock<std::timed_mutex>(session->requests, std::defer_lock);
		if (!lock.try_lock_until(deadline))
			return;
		usable =
		    !session->cancelled && (!requireReady || session->ready) && (!expected || expected == session->generation);
	}
	bool Fail() {
		usable = false;
		if (session)
			session->Cancel();
		return false;
	}
	bool Transfer(void *data, size_t size, bool writing) {
		auto ptr = static_cast<char *>(data);
		while (size) {
			if (!usable || session->cancelled || !Wait(session->socket, writing, deadline))
				return Fail();
			int n = writing ? send(session->socket, ptr, static_cast<int>(size), 0)
			                : recv(session->socket, ptr, static_cast<int>(size), 0);
			if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
				continue;
			if (n <= 0)
				return Fail();
			ptr += n;
			size -= n;
		}
		return true;
	}
	bool Exchange(uint32_t type, std::vector<uint8_t> &payload, const void *input = nullptr, uint32_t size = 0) {
		if (!usable || session->cancelled || Clock::now() >= deadline)
			return false;
		WinSysMessageHeader header{type, size, 0};
		if (!Transfer(&header, sizeof(header), true) || (size && !Transfer(const_cast<void *>(input), size, true)) ||
		    !Transfer(&header, sizeof(header), false))
			return false;
		if (header.MessageType != type + 0x100 || header.DataSize > WINSYS_MAX_RESPONSE_BYTES ||
		    header.Status > WINSYS_STATUS_NO_DRIVER)
			return Fail();
		payload.resize(header.DataSize);
		if (!Transfer(payload.data(), payload.size(), false))
			return false;
		if (header.Status != WINSYS_STATUS_OK) {
			if (!payload.empty())
				return Fail();
			return false;
		}
		return !session->cancelled && Clock::now() < deadline;
	}
	bool Done(bool ok) {
		lastSucceeded = ok && usable && !session->cancelled && Clock::now() < deadline;
		return lastSucceeded;
	}
	template <class T> bool Fixed(uint32_t type, T &value, const void *input = nullptr, uint32_t size = 0) {
		value = {};
		std::vector<uint8_t> payload;
		if (!Exchange(type, payload, input, size))
			return false;
		if (payload.size() != sizeof(T))
			return Fail();
		T parsed{};
		memcpy(&parsed, payload.data(), sizeof(parsed));
		if (!Valid(parsed))
			return Fail();
		value = parsed;
		return true;
	}
	bool Empty(uint32_t type, const void *input = nullptr, uint32_t size = 0) {
		std::vector<uint8_t> payload;
		return Exchange(type, payload, input, size) && (payload.empty() || Fail());
	}
	template <class T>
	bool Array(uint32_t type, std::vector<T> &values, const void *input = nullptr, uint32_t size = 0) {
		values.clear();
		std::vector<uint8_t> payload;
		if (!Exchange(type, payload, input, size))
			return false;
		if (payload.size() % sizeof(T))
			return Fail();
		values.resize(payload.size() / sizeof(T));
		if (!payload.empty())
			memcpy(values.data(), payload.data(), payload.size());
		for (const auto &value : values)
			if (!Valid(value)) {
				values.clear();
				return Fail();
			}
		return true;
	}
};
std::string WideToUtf8(std::wstring_view text) {
	if (text.empty())
		return {};
	int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0,
	                            nullptr, nullptr);
	if (n <= 0)
		return {};
	std::string result(n, 0);
	WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), n,
	                    nullptr, nullptr);
	return result;
}
template <size_t N> bool CopyText(char (&target)[N], const std::string &text) {
	if (text.size() >= N || text.find('\0') != std::string::npos)
		return false;
	memcpy(target, text.c_str(), text.size() + 1);
	return true;
}
bool Page(Request &operation, unsigned long start, unsigned long count, std::vector<KERNEL_MODULE_ENTRY> &values) {
	MODULE_PAGE_REQUEST request{start, count};
	if (count > 4096 || start > ULONG_MAX - count)
		return false;
	if (!operation.Array(MSG_REQ_MODULE_PAGES, values, &request, sizeof(request)))
		return false;
	return values.size() <= count || operation.Fail();
}
} // namespace

bool RemoteClient::Connect(const char *ip, uint16_t port) {
	lastSucceeded = false;
	const auto deadline = Clock::now() + OperationTimeout;
	sockaddr_in address{};
	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	if (!ip || !port || !EnsureWSA() || inet_pton(AF_INET, ip, &address.sin_addr) != 1)
		return false;
	auto session = std::make_shared<Session>(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
	if (session->socket == INVALID_SOCKET)
		return false;
	session->address = std::string(ip) + ":" + std::to_string(port);
	u_long nonblocking = 1;
	if (ioctlsocket(session->socket, FIONBIO, &nonblocking) != 0)
		return false;
	{
		std::lock_guard<std::mutex> guard(stateMutex);
		if (currentSession)
			currentSession->Cancel();
		if (++targetGeneration == 0)
			++targetGeneration;
		session->generation = targetGeneration;
		currentSession = session;
	}
	Request operation(session, deadline, false);
	int result = connect(session->socket, reinterpret_cast<sockaddr *>(&address), sizeof(address));
	if (result == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK)
		return operation.Fail();
	if (!Wait(session->socket, true, deadline))
		return operation.Fail();
	int error = 0;
	int size = sizeof(error);
	if (getsockopt(session->socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&error), &size) != 0 || error)
		return operation.Fail();
	int nodelay = 1;
	setsockopt(session->socket, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<char *>(&nodelay), sizeof(nodelay));
	uint32_t version = 0;
	if (!operation.Fixed(MSG_REQ_PING, version) || version != WINSYS_PROTOCOL_VERSION_NET)
		return operation.Fail();
	session->ready = true;
	return operation.Done(true);
}
void RemoteClient::Disconnect() {
	std::lock_guard<std::mutex> guard(stateMutex);
	if (currentSession)
		currentSession->Cancel();
	currentSession.reset();
	if (++targetGeneration == 0)
		++targetGeneration;
}
bool RemoteClient::IsConnected() {
	auto session = Current();
	return session && session->ready && !session->cancelled;
}
bool RemoteClient::IsRemoteMode() {
	return Current() != nullptr;
}
uint64_t RemoteClient::GetSessionGeneration() {
	std::lock_guard<std::mutex> guard(stateMutex);
	return targetGeneration;
}
bool RemoteClient::LastRequestSucceeded() {
	return lastSucceeded;
}
const char *RemoteClient::GetConnectedAddress() {
	thread_local std::string address;
	auto session = Current();
	address = session ? session->address : std::string();
	return address.c_str();
}
bool RemoteClient::Ping() {
	Request op;
	uint32_t version{};
	bool ok = op.Fixed(MSG_REQ_PING, version);
	if (ok && version != WINSYS_PROTOCOL_VERSION_NET)
		ok = op.Fail();
	return op.Done(ok);
}

std::vector<ProcessInfoNet> RemoteClient::GetProcesses() {
	Request op;
	std::vector<ProcessInfoNet> values;
	if (!op.Done(op.Array(MSG_REQ_PROCESSES, values)))
		values.clear();
	return values;
}

std::vector<ServiceInfoNet> RemoteClient::GetServices() {
	Request op;
	std::vector<ServiceInfoNet> values;
	if (!op.Done(op.Array(MSG_REQ_SERVICES, values)))
		values.clear();
	return values;
}

std::vector<ConnectionNet> RemoteClient::GetConnections() {
	Request op;
	std::vector<ConnectionNet> values;
	if (!op.Done(op.Array(MSG_REQ_CONNECTIONS, values)))
		values.clear();
	return values;
}

std::vector<KERNEL_PROCESS_ENTRY> RemoteClient::GetProcessObjects() {
	Request op;
	std::vector<KERNEL_PROCESS_ENTRY> values;
	if (!op.Done(op.Array(MSG_REQ_PROCESS_OBJECTS, values)))
		values.clear();
	return values;
}

std::vector<WFP_FILTER_ENTRY> RemoteClient::GetWfpFilters() {
	Request op;
	std::vector<WFP_FILTER_ENTRY> values;
	if (!op.Done(op.Array(MSG_REQ_WFP_FILTERS, values)))
		values.clear();
	return values;
}

std::vector<WFP_CALLOUT_ENTRY> RemoteClient::GetWfpCallouts() {
	Request op;
	std::vector<WFP_CALLOUT_ENTRY> values;
	if (!op.Done(op.Array(MSG_REQ_WFP_CALLOUTS, values)))
		values.clear();
	return values;
}

std::vector<HandleEntryNet> RemoteClient::GetHandles() {
	Request op;
	std::vector<HandleEntryNet> values;
	if (!op.Done(op.Array(MSG_REQ_HANDLES, values)))
		values.clear();
	return values;
}

std::vector<BigPoolEntryNet> RemoteClient::GetBigPool() {
	Request op;
	std::vector<BigPoolEntryNet> values;
	if (!op.Done(op.Array(MSG_REQ_BIG_POOL, values)))
		values.clear();
	return values;
}

std::vector<PoolTagEntryNet> RemoteClient::GetPoolTags() {
	Request op;
	std::vector<PoolTagEntryNet> values;
	if (!op.Done(op.Array(MSG_REQ_POOL_TAGS, values)))
		values.clear();
	return values;
}

std::vector<InterruptInfoNet> RemoteClient::GetInterruptInfo() {
	Request op;
	std::vector<InterruptInfoNet> values;
	if (!op.Done(op.Array(MSG_REQ_INTERRUPT_INFO, values)))
		values.clear();
	return values;
}

std::vector<EtwSessionNet> RemoteClient::GetEtwSessions() {
	Request op;
	std::vector<EtwSessionNet> values;
	if (!op.Done(op.Array(MSG_REQ_ETW_SESSIONS, values)))
		values.clear();
	return values;
}

std::vector<EtwProviderNet> RemoteClient::GetEtwProviders() {
	Request op;
	std::vector<EtwProviderNet> values;
	if (!op.Done(op.Array(MSG_REQ_ETW_PROVIDERS, values)))
		values.clear();
	return values;
}

std::vector<CertificateNet> RemoteClient::GetCertificates() {
	Request op;
	std::vector<CertificateNet> values;
	if (!op.Done(op.Array(MSG_REQ_CERTIFICATES, values)))
		values.clear();
	return values;
}

std::vector<AdapterInfoNet> RemoteClient::GetAdapters() {
	Request op;
	std::vector<AdapterInfoNet> values;
	if (!op.Done(op.Array(MSG_REQ_ADAPTERS, values)))
		values.clear();
	return values;
}

std::vector<RpcEndpointNet> RemoteClient::GetRpcEndpoints() {
	Request op;
	std::vector<RpcEndpointNet> values;
	if (!op.Done(op.Array(MSG_REQ_RPC_ENDPOINTS, values)))
		values.clear();
	return values;
}

std::vector<NamedPipeNet> RemoteClient::GetNamedPipes() {
	Request op;
	std::vector<NamedPipeNet> values;
	if (!op.Done(op.Array(MSG_REQ_NAMED_PIPES, values)))
		values.clear();
	return values;
}

std::vector<MiniFilterNet> RemoteClient::GetMiniFilters() {
	Request op;
	std::vector<MiniFilterNet> values;
	if (!op.Done(op.Array(MSG_REQ_MINIFILTERS, values)))
		values.clear();
	return values;
}

std::vector<NtdllFunctionNet> RemoteClient::GetNtdllFunctions() {
	Request op;
	std::vector<NtdllFunctionNet> values;
	if (!op.Done(op.Array(MSG_REQ_NTDLL_FUNCTIONS, values)))
		values.clear();
	return values;
}

std::vector<InstrumentationCbNet> RemoteClient::GetInstrumentationCallbacks() {
	Request op;
	std::vector<InstrumentationCbNet> values;
	if (!op.Done(op.Array(MSG_REQ_INSTRUMENTATION_CB, values)))
		values.clear();
	return values;
}

std::vector<KernelIntegrityNet> RemoteClient::GetKernelIntegrity() {
	Request op;
	std::vector<KernelIntegrityNet> values;
	if (!op.Done(op.Array(MSG_REQ_KERNEL_INTEGRITY, values)))
		values.clear();
	return values;
}

std::vector<ByovdEntryNet> RemoteClient::GetByovdScan() {
	Request op;
	std::vector<ByovdEntryNet> values;
	if (!op.Done(op.Array(MSG_REQ_BYOVD_SCAN, values)))
		values.clear();
	return values;
}

std::vector<HypervisorHookEntryNet> RemoteClient::GetHypervisorHooks() {
	Request op;
	std::vector<HypervisorHookEntryNet> values;
	if (!op.Done(op.Array(MSG_REQ_HYPERVISOR_HOOKS, values)))
		values.clear();
	return values;
}

SysInfoNet RemoteClient::GetSystemInfo() {
	Request op;
	SysInfoNet value{};
	return op.Done(op.Fixed(MSG_REQ_SYSINFO, value)) ? value : SysInfoNet{};
}

uint16_t RemoteClient::GetDriverVersion() {
	Request op;
	uint16_t value{};
	return op.Done(op.Fixed(MSG_REQ_DRIVER_VERSION, value)) ? value : uint16_t{};
}

bool RemoteClient::GetPerformanceSnapshot(PerformanceSnapshotNet &value) {
	Request op;
	return op.Done(op.Fixed(MSG_REQ_PERFORMANCE, value));
}

bool RemoteClient::GetKernelBase(KernelBaseInfoNet &value) {
	Request op;
	return op.Done(op.Fixed(MSG_REQ_KERNEL_BASE, value));
}

bool RemoteClient::GetGdt(GDT_INFO &value) {
	Request op;
	return op.Done(op.Fixed(MSG_REQ_GDT, value));
}

bool RemoteClient::GetIdt(IDT_INFO &value) {
	Request op;
	return op.Done(op.Fixed(MSG_REQ_IDT, value));
}

bool RemoteClient::GetDseStatus(DseStatusNet &value) {
	Request op;
	return op.Done(op.Fixed(MSG_REQ_DSE_STATUS, value));
}

MODULE_INFO *RemoteClient::GetCallbacks(const CALLBACK_QUERY &query) {
	thread_local MODULE_INFO output[200];
	memset(output, 0, sizeof(output));
	Request op;
	std::vector<MODULE_INFO> values;
	bool ok = op.Array(MSG_REQ_CALLBACKS, values, &query, sizeof(query));
	if (ok && values.size() != _countof(output))
		ok = op.Fail();
	if (op.Done(ok) && !values.empty())
		memcpy(output, values.data(), values.size() * sizeof(MODULE_INFO));
	return output;
}

MODULE_INFO *RemoteClient::GetModules() {
	thread_local MODULE_INFO output[200];
	memset(output, 0, sizeof(output));
	Request op;
	std::vector<MODULE_INFO> values;
	bool ok = op.Array(MSG_REQ_KERNEL_MODULES, values);
	if (ok && values.size() != _countof(output))
		ok = op.Fail();
	if (op.Done(ok) && !values.empty())
		memcpy(output, values.data(), values.size() * sizeof(MODULE_INFO));
	return output;
}

ULONG_PTR *RemoteClient::GetSSDT() {
	thread_local ULONG_PTR output[500];
	memset(output, 0, sizeof(output));
	Request op;
	std::vector<ULONG_PTR> values;
	bool ok = op.Array(MSG_REQ_SSDT, values);
	if (ok && values.size() != _countof(output))
		ok = op.Fail();
	if (op.Done(ok) && !values.empty())
		memcpy(output, values.data(), values.size() * sizeof(ULONG_PTR));
	return output;
}

std::vector<FilterInstanceNet> RemoteClient::GetFilterInstances(const std::string &filterName) {
	Request op;
	FilterInstanceRequestNet request{};
	std::vector<FilterInstanceNet> values;
	if (!CopyText(request.FilterName, filterName) ||
	    !op.Done(op.Array(MSG_REQ_FILTER_INSTANCES, values, &request, sizeof(request))))
		values.clear();
	return values;
}

std::vector<ObjectEntryNet> RemoteClient::GetObjDirectory(const std::string &path) {
	Request op;
	ObjDirectoryRequestNet request{};
	std::vector<ObjectEntryNet> values;
	if (!CopyText(request.Path, path) || !op.Done(op.Array(MSG_REQ_OBJ_DIRECTORY, values, &request, sizeof(request))))
		values.clear();
	return values;
}

std::vector<RegistryKeyNet> RemoteClient::EnumRegistrySubKeys(const std::wstring &path) {
	Request op;
	RegistryEnumRequestNet request{};
	request.QueryType = 1;
	std::vector<RegistryKeyNet> values;
	auto utf8 = WideToUtf8(path);
	if ((!path.empty() && utf8.empty()) || !CopyText(request.Path, utf8) ||
	    !op.Done(op.Array(MSG_REQ_REGISTRY_ENUM, values, &request, sizeof(request))))
		values.clear();
	return values;
}

std::vector<RegistryValueNet> RemoteClient::EnumRegistryValues(const std::wstring &path) {
	Request op;
	RegistryEnumRequestNet request{};
	request.QueryType = 2;
	std::vector<RegistryValueNet> values;
	auto utf8 = WideToUtf8(path);
	if ((!path.empty() && utf8.empty()) || !CopyText(request.Path, utf8) ||
	    !op.Done(op.Array(MSG_REQ_REGISTRY_ENUM, values, &request, sizeof(request))))
		values.clear();
	return values;
}

bool RemoteClient::GetIrpDispatch(const std::string &name, IRP_DISPATCH_RESULT &result) {
	Request op;
	result = {};
	IrpDispatchRequestNet request{};
	return CopyText(request.DriverName, name) &&
	       op.Done(op.Fixed(MSG_REQ_IRP_DISPATCH, result, &request, sizeof(request)));
}
DriverHelper::CrossCheckResult RemoteClient::CrossCheckProcesses() {
	Request op;
	DriverHelper::CrossCheckResult result{};
	std::vector<uint8_t> payload;
	if (!op.Exchange(MSG_REQ_CROSS_CHECK, payload))
		return {};
	if (payload.size() < sizeof(result.header)) {
		op.Fail();
		return {};
	}
	memcpy(&result.header, payload.data(), sizeof(result.header));
	if (result.header.TotalEntries > MAX_CROSS_CHECK_PROCESSES ||
	    payload.size() != sizeof(result.header) + result.header.TotalEntries * sizeof(CROSS_CHECK_PROCESS_ENTRY)) {
		op.Fail();
		return {};
	}
	result.entries.resize(result.header.TotalEntries);
	if (!result.entries.empty())
		memcpy(result.entries.data(), payload.data() + sizeof(result.header),
		       result.entries.size() * sizeof(CROSS_CHECK_PROCESS_ENTRY));
	for (const auto &entry : result.entries)
		if (!Valid(entry)) {
			op.Fail();
			return {};
		}
	return op.Done(true) ? result : DriverHelper::CrossCheckResult{};
}
bool RemoteClient::SendEprocessOffsets(const EPROCESS_OFFSETS &offsets, uint64_t expectedGeneration) {
	Request op(expectedGeneration);
	return op.Done(op.Empty(MSG_REQ_EPROCESS_OFFSETS, &offsets, sizeof(offsets)));
}
bool RemoteClient::MemoryRead(const MEMORY_READ_REQUEST &request, MEMORY_READ_RESULT &result) {
	Request op;
	result = {};
	if (request.Size > sizeof(result.Data))
		return false;
	MemoryReadRequestNet input{request.Pid, request.Address, request.Size};
	MemoryReadResponseNet response{};
	if (!op.Fixed(MSG_REQ_MEMORY_READ, response, &input, sizeof(input)))
		return false;
	if (response.BytesRead > request.Size || response.BytesRead > sizeof(result.Data))
		return op.Fail();
	if (!op.Done(true))
		return false;
	result.BytesRead = response.BytesRead;
	memcpy(result.Data, response.Data, response.BytesRead);
	return true;
}
bool RemoteClient::MemoryWrite(const MEMORY_WRITE_REQUEST &request, MEMORY_WRITE_RESULT &result,
                               uint64_t expectedGeneration) {
	Request op(expectedGeneration);
	result = {};
	MemoryWriteRequestNet input{};
	MemoryWriteResponseNet response{};
	if (request.Size > sizeof(input.Data))
		return false;
	input.Pid = request.Pid;
	input.Address = request.Address;
	input.Size = request.Size;
	memcpy(input.Data, request.Data, request.Size);
	if (!op.Fixed(MSG_REQ_MEMORY_WRITE, response, &input, sizeof(input)))
		return false;
	if (response.BytesWritten > request.Size)
		return op.Fail();
	if (!op.Done(true))
		return false;
	result.BytesWritten = response.BytesWritten;
	return true;
}
bool RemoteClient::GetCiPolicy(uint32_t &options) {
	Request op;
	options = 0;
	CiPolicyNet value{};
	if (!op.Done(op.Fixed(MSG_REQ_CI_POLICY, value)))
		return false;
	options = value.CiOptions;
	return true;
}
bool RemoteClient::CreateModuleSnapshot(unsigned long &count) {
	Request op;
	count = 0;
	unsigned long received = 0;
	if (!op.Fixed(MSG_REQ_MODULE_SNAPSHOT, received))
		return false;
	if (received > WINSYS_MAX_RESPONSE_BYTES / sizeof(KERNEL_MODULE_ENTRY))
		return op.Fail();
	if (!op.Done(true))
		return false;
	count = received;
	return true;
}
bool RemoteClient::QueryModulePage(unsigned long start, unsigned long count, KERNEL_MODULE_ENTRY *entries,
                                   unsigned long &returnedCount) {
	Request op;
	returnedCount = 0;
	if (count && !entries)
		return false;
	std::vector<KERNEL_MODULE_ENTRY> values;
	if (!op.Done(Page(op, start, count, values)))
		return false;
	returnedCount = static_cast<unsigned long>(values.size());
	if (returnedCount)
		memcpy(entries, values.data(), values.size() * sizeof(KERNEL_MODULE_ENTRY));
	return true;
}
bool RemoteClient::ReleaseModuleSnapshot() {
	Request op;
	return op.Done(op.Empty(MSG_REQ_RELEASE_SNAPSHOT));
}
std::vector<KERNEL_MODULE_ENTRY> RemoteClient::GetModuleSnapshot() {
	Request op;
	unsigned long count = 0;
	std::vector<KERNEL_MODULE_ENTRY> result;
	if (!op.Fixed(MSG_REQ_MODULE_SNAPSHOT, count))
		return {};
	if (count > WINSYS_MAX_RESPONSE_BYTES / sizeof(KERNEL_MODULE_ENTRY)) {
		op.Fail();
		return {};
	}
	result.reserve(count);
	while (result.size() < count) {
		auto requested = static_cast<unsigned long>((std::min)(size_t(256), count - result.size()));
		std::vector<KERNEL_MODULE_ENTRY> page;
		if (!Page(op, static_cast<unsigned long>(result.size()), requested, page) || page.size() != requested) {
			op.Fail();
			return {};
		}
		result.insert(result.end(), page.begin(), page.end());
	}
	if (!op.Done(op.Empty(MSG_REQ_RELEASE_SNAPSHOT)))
		return {};
	return result;
}
