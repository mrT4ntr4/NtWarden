#include "../../WinSysServer/pch.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
static int failures;
static void Check(bool ok, const char *name) {
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok)
		++failures;
}
static unsigned directoryCalls;
static NTSTATUS NTAPI FixtureOpenDirectory(PHANDLE h, ACCESS_MASK, POBJECT_ATTRIBUTES) {
	*h = (HANDLE)123;
	return 0;
}
static NTSTATUS NTAPI FixtureClose(HANDLE) {
	return 0;
}
static NTSTATUS NTAPI FixtureQueryDirectory(HANDLE, PVOID buffer, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG returned) {
	if (directoryCalls++ > 0)
		return STATUS_NO_MORE_ENTRIES;
	struct Entry {
		UNICODE_STRING Name, TypeName;
	};
	auto entries = (Entry *)buffer;
	memset(buffer, 0, 16384);
	static wchar_t name[] = L"fixture", type[] = L"Directory";
	entries[0].Name = {14, 16, name};
	entries[0].TypeName = {18, 20, type};
	*returned = sizeof(Entry) * 2;
	return STATUS_MORE_ENTRIES;
}

static bool registryOversize = false;
static bool registryMany = false;
static LSTATUS WINAPI FixtureRegOpen(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY key) {
	*key = (HKEY)321;
	return ERROR_SUCCESS;
}
static LSTATUS WINAPI FixtureRegClose(HKEY) {
	return ERROR_SUCCESS;
}
static LSTATUS WINAPI FixtureRegInfo(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD count,
                                     LPDWORD name, LPDWORD data, LPDWORD, PFILETIME) {
	if (count)
		*count = registryMany ? 6000 : 1;
	if (name)
		*name = 0;
	if (data)
		*data = registryOversize ? 64 * 1024 * 1024 + 1 : 4096;
	return ERROR_SUCCESS;
}
static LSTATUS WINAPI FixtureRegEnum(HKEY, DWORD, LPWSTR name, LPDWORD chars, LPDWORD, LPDWORD type, LPBYTE data,
                                     LPDWORD size) {
	if (registryOversize)
		return ERROR_MORE_DATA;
	name[0] = 0;
	*chars = 0;
	*type = REG_SZ;
	if (*size < 4096)
		return ERROR_MORE_DATA;
	memset(data, 'Q', 4096);
	*size = 4096;
	return ERROR_SUCCESS;
}
#define RegOpenKeyExW FixtureRegOpen
#define RegQueryInfoKeyW FixtureRegInfo
#define RegEnumValueW FixtureRegEnum
#define RegCloseKey FixtureRegClose
#define NtOpenDirectoryObject FixtureOpenDirectory
#define NtQueryDirectoryObject FixtureQueryDirectory
#define NtClose FixtureClose
// Native collectors are replaced at their API boundary; the production handler,
// transport, serialization and status decisions below remain unchanged.
#include "../../WinSys/ProcessManager.h"
#include "../../WinSys/ProcessInfo.h"
#include "../../WinSys/ActiveConnectionTracker.h"
#include "../../WinSys/ServiceManager.h"
static bool collectionSucceeded = true;
namespace WinSys {
class FixtureProcessManager {
 std::vector<std::shared_ptr<ProcessInfo>> rows;
public:
 size_t EnumProcesses() { return 0; }
 bool LastEnumerationSucceeded() const { return collectionSucceeded; }
 auto& GetProcesses() { return rows; }
};
class FixtureConnectionTracker {
 std::vector<std::shared_ptr<Connection>> rows;
public:
 void SetTrackingFlags(ConnectionType) {}
 int EnumConnections() { return collectionSucceeded ? 0 : -1; }
 const auto& GetConnections() const { return rows; }
};
class FixtureServiceManager {
public:
 static std::vector<std::shared_ptr<ServiceInfo>> EnumServices(ServiceEnumType = ServiceEnumType::All) { return {}; }
 static std::vector<std::shared_ptr<ServiceInfo>> EnumServices(ServiceEnumType, bool* ok) { *ok=collectionSucceeded; return {}; }
 static std::unique_ptr<ServiceConfiguration> GetServiceConfiguration(const std::wstring&) { return {}; }
};
}
#define ProcessManager FixtureProcessManager
#define ActiveConnectionTracker FixtureConnectionTracker
#define ServiceManager FixtureServiceManager
#ifdef SERVER_BASELINE
#include "out/ServerHandler-baseline.cpp"
#else
#include "../../WinSysServer/ServerHandler.cpp"
#endif
#undef ProcessManager
#undef ActiveConnectionTracker
#undef ServiceManager
#undef NtOpenDirectoryObject
#undef NtQueryDirectoryObject
#undef NtClose
static bool snapshotSucceeded = true;
static bool snapshotEmpty = false;
static unsigned snapshotCalls, pageCalls, releaseCalls;
bool DriverHelper::IsDriverLoaded() {
	return true;
}
std::vector<KERNEL_MODULE_ENTRY> DriverHelper::GetModuleSnapshot(bool *succeeded) {
	++snapshotCalls;
	*succeeded = snapshotSucceeded;
	std::vector<KERNEL_MODULE_ENTRY> v(2);
	v[0].ImageBase = 123;
	v[1].ImageBase = 456;
	return snapshotSucceeded && !snapshotEmpty ? v : std::vector<KERNEL_MODULE_ENTRY>{};
}
bool DriverHelper::CreateModuleSnapshot(unsigned long &count) {
	count = 2;
	return true;
}
bool DriverHelper::QueryModulePage(unsigned long, unsigned long, KERNEL_MODULE_ENTRY *, unsigned long &count) {
	++pageCalls;
	count = 0;
	return true;
}
bool DriverHelper::ReleaseModuleSnapshot() {
	++releaseCalls;
	return true;
}
unsigned short DriverHelper::GetVersion() {
	return 0;
}
MODULE_INFO *DriverHelper::GetCallbacks(const CALLBACK_QUERY &) {
	static MODULE_INFO v[200]{};
	return v;
}
static bool callbackEmpty;
std::vector<MODULE_INFO> DriverHelper::GetCallbackSnapshot(const CALLBACK_QUERY&, bool* ok) {
 *ok=collectionSucceeded;
 if(!collectionSucceeded || callbackEmpty) return {};
 std::vector<MODULE_INFO> rows(1); rows[0].addr=0x1234; return rows;
}
ULONG_PTR *DriverHelper::GetSSDT(bool* ok) {
	if(ok) *ok=collectionSucceeded;
	static ULONG_PTR v[500]{};
	return v;
}
MODULE_INFO *DriverHelper::GetModules() {
	static MODULE_INFO v[200]{};
	return v;
}
std::vector<KERNEL_PROCESS_ENTRY> DriverHelper::GetProcessObjects(bool* ok) {
	if(ok) *ok=collectionSucceeded;
	return {};
}
bool DriverHelper::SendEprocessOffsets(const EPROCESS_OFFSETS &) {
	return false;
}
bool DriverHelper::CrossCheckProcesses(std::vector<BYTE> &, DWORD &) {
	return false;
}
bool DriverHelper::GetGdt(GDT_INFO &) {
	return false;
}
bool DriverHelper::GetIdt(IDT_INFO &) {
	return false;
}
bool DriverHelper::EnumWfpFilters(std::vector<WFP_FILTER_ENTRY> &) {
	return false;
}
bool DriverHelper::EnumWfpCallouts(std::vector<WFP_CALLOUT_ENTRY> &) {
	return false;
}
bool DriverHelper::GetIrpDispatch(const wchar_t *, IRP_DISPATCH_RESULT &) {
	return false;
}
bool DriverHelper::QueryInstrumentationCallbacks(std::vector<INSTRUMENTATION_CB_ENTRY> &) {
	return false;
}
bool DriverHelper::QueryDseStatus(DSE_STATUS_INFO &) {
	return false;
}
bool DriverHelper::QueryKernelIntegrity(std::vector<KERNEL_INTEGRITY_ENTRY> &) {
	return false;
}
bool DriverHelper::MemoryRead(const MEMORY_READ_REQUEST &, MEMORY_READ_RESULT &) {
	return false;
}
bool DriverHelper::MemoryWrite(const MEMORY_WRITE_REQUEST &, MEMORY_WRITE_RESULT &) {
	return false;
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
struct HandlerPeer {
	SOCKET client;
	std::thread worker;
	std::atomic<bool> finished{false};
	explicit HandlerPeer(ServerHandler &handler) {
		SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		bind(listener, (sockaddr *)&a, sizeof(a));
		listen(listener, 1);
		int n = sizeof(a);
		getsockname(listener, (sockaddr *)&a, &n);
		client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		connect(client, (sockaddr *)&a, sizeof(a));
		SOCKET accepted = accept(listener, nullptr, nullptr);
		closesocket(listener);
		DWORD timeout = 6500;
		setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (char *)&timeout, sizeof(timeout));
		worker = std::thread([this, &handler, accepted] {
			handler.HandleClient(accepted);
			shutdown(accepted, SD_BOTH);
			closesocket(accepted);
			finished = true;
		});
	}
	bool WaitEnd() {
		auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(5700);
		while (!finished && std::chrono::steady_clock::now() < end)
			std::this_thread::sleep_for(std::chrono::milliseconds(10));
		return finished;
	}
	~HandlerPeer() {
		shutdown(client, SD_BOTH);
		closesocket(client);
		worker.join();
	}
	bool Query(uint32_t type, const void *p, uint32_t size, WinSysMessageHeader &response,
	           std::vector<uint8_t> &bytes) {
		WinSysMessageHeader h{type, size, 0};
		send(client, (char *)&h, sizeof(h), 0);
		if (size)
			send(client, (const char *)p, size, 0);
		if (!Read(client, &response, sizeof(response)))
			return false;
		bytes.resize(response.DataSize);
		return bytes.empty() || Read(client, bytes.data(), (int)bytes.size());
	}
};
int main() {
	WSADATA w{};
	WSAStartup(MAKEWORD(2, 2), &w);
	ServerHandler handler;
	WinSysMessageHeader response{};
	std::vector<uint8_t> bytes;
	for (bool success : {false, true}) {
		collectionSucceeded=success;
		for(auto type : {MSG_REQ_PROCESSES,MSG_REQ_SERVICES,MSG_REQ_CONNECTIONS}) {
			HandlerPeer peer(handler); const bool received=peer.Query(type,nullptr,0,response,bytes);
			Check(received && response.Status==(success ? WINSYS_STATUS_OK : WINSYS_STATUS_ERROR) && bytes.empty(),
			      "collector failure differs from valid empty at server boundary");
		}
		for(bool empty : {false,true}) {
			callbackEmpty=empty; CALLBACK_QUERY query{};
			HandlerPeer peer(handler); const bool received=peer.Query(MSG_REQ_CALLBACKS,&query,sizeof(query),response,bytes);
			if(!success) Check(received && response.Status==WINSYS_STATUS_ERROR && bytes.empty(),"callback failure returns error");
			else {
				MODULE_INFO expected[200]{}; if(!empty) expected[0].addr=0x1234;
				Check(received && response.Status==WINSYS_STATUS_OK && bytes.size()==sizeof(expected) &&
				      memcmp(bytes.data(),expected,sizeof(expected))==0,"callback success preserves zero-filled fixed200 wire layout");
			}
		}
	}
	{
		HandlerPeer peer(handler);
		char extra = 1;
		bool received = peer.Query(MSG_REQ_PING, &extra, 1, response, bytes);
		Check(!received || response.Status == WINSYS_STATUS_ERROR, "server rejects extra request bytes");
	}
	{
		HandlerPeer peer(handler);
		WinSysMessageHeader h{MSG_REQ_PING, 9000, 0};
		send(peer.client, (char *)&h, sizeof(h), 0);
		auto t = std::chrono::steady_clock::now();
		char b;
		int n = recv(peer.client, &b, 1, 0);
		Check(n == 0 && std::chrono::steady_clock::now() - t < std::chrono::seconds(1),
		      "oversized request rejected before body allocation/read");
	}
	{
		HandlerPeer peer(handler);
		ObjDirectoryRequestNet req{};
		strcpy_s(req.Path, "\\");
		peer.Query(MSG_REQ_OBJ_DIRECTORY, &req, sizeof(req), response, bytes);
		Check(response.Status == 0 && bytes.size() == sizeof(ObjectEntryNet),
		      "object directory accepts informational continuation");
	}
	{
		HandlerPeer peer(handler);
		peer.Query(MSG_REQ_MODULE_SNAPSHOT, nullptr, 0, response, bytes);
		Check(response.Status == 0 && snapshotCalls == 1, "server materializes complete helper snapshot");
		MODULE_PAGE_REQUEST req{1, 1};
		peer.Query(MSG_REQ_MODULE_PAGES, &req, sizeof(req), response, bytes);
		KERNEL_MODULE_ENTRY entry{};
		if (bytes.size() == sizeof(entry))
			memcpy(&entry, bytes.data(), sizeof(entry));
		Check(response.Status == 0 && entry.ImageBase == 456 && pageCalls == 0,
		      "page reads session snapshot without driver calls");
		req = {ULONG_MAX, 2};
		peer.Query(MSG_REQ_MODULE_PAGES, &req, sizeof(req), response, bytes);
		Check(response.Status == WINSYS_STATUS_ERROR, "module page checked range");
		peer.Query(MSG_REQ_RELEASE_SNAPSHOT, nullptr, 0, response, bytes);
		Check(response.Status == 0 && releaseCalls == 0, "release clears server storage without driver transaction");
		req = {0, 1};
		peer.Query(MSG_REQ_MODULE_PAGES, &req, sizeof(req), response, bytes);
		Check(response.Status == WINSYS_STATUS_ERROR, "page after release rejected");
	}
	{
		snapshotSucceeded = false;
		HandlerPeer peer(handler);
		peer.Query(MSG_REQ_MODULE_SNAPSHOT, nullptr, 0, response, bytes);
		Check(response.Status == WINSYS_STATUS_ERROR && bytes.empty(),
		      "snapshot failure distinct from successful empty");
		snapshotSucceeded = true;
	}

	{
		HKEY root{};
		std::wstring subkey;
		Check(!ResolveRegistryRootAndSubKey(L"HKEY_CURRENT_USER_INVALID", root, subkey),
		      "registry root requires component boundary");
		Check(Utf8ToWide("hello") == L"hello", "UTF-8 conversion retains complete text");
	}
	{
		HandlerPeer peer(handler);
		RegistryEnumRequestNet req{};
		req.QueryType = 2;
		strcpy_s(req.Path, "HKEY_CURRENT_USER\\Fixture");
		peer.Query(MSG_REQ_REGISTRY_ENUM, &req, sizeof(req), response, bytes);
		RegistryValueNet value{};
		if (bytes.size() == sizeof(value))
			memcpy(&value, bytes.data(), sizeof(value));
		Check(response.Status == 0 && value.DataSize == 2048 && value.Data[2047] == 'Q',
		      "registry oversized value preserves bounded raw preview");
		registryOversize = true;
		peer.Query(MSG_REQ_REGISTRY_ENUM, &req, sizeof(req), response, bytes);
		Check(response.Status == WINSYS_STATUS_ERROR, "registry collection bounds oversized allocation");
		registryOversize = false;
	}

	{
		HandlerPeer peer(handler);
		Check(peer.WaitEnd(), "server idle deadline");
	}
	{
		HandlerPeer peer(handler);
		char partial = 0;
		send(peer.client, &partial, 1, 0);
		Check(peer.WaitEnd(), "server partial header deadline");
	}
	{
		HandlerPeer peer(handler);
		WinSysMessageHeader h{MSG_REQ_REGISTRY_ENUM, sizeof(RegistryEnumRequestNet), 0};
		send(peer.client, (char *)&h, sizeof(h), 0);
		char partial = 0;
		send(peer.client, &partial, 1, 0);
		Check(peer.WaitEnd(), "server partial body deadline");
	}
	{
		registryMany = true;
		HandlerPeer peer(handler);
		int receiveBuffer = 1024;
		setsockopt(peer.client, SOL_SOCKET, SO_RCVBUF, (char *)&receiveBuffer, sizeof(receiveBuffer));
		RegistryEnumRequestNet req{};
		req.QueryType = 2;
		strcpy_s(req.Path, "HKEY_CURRENT_USER\\Fixture");
		WinSysMessageHeader h{MSG_REQ_REGISTRY_ENUM, sizeof(req), 0};
		send(peer.client, (char *)&h, sizeof(h), 0);
		send(peer.client, (char *)&req, sizeof(req), 0);
		Check(peer.WaitEnd(), "server non-reading client send deadline");
		registryMany = false;
	}
	{
		HandlerPeer peer(handler);
		MODULE_PAGE_REQUEST req{0, 1};
		peer.Query(MSG_REQ_MODULE_PAGES, &req, sizeof(req), response, bytes);
		Check(response.Status == WINSYS_STATUS_ERROR, "new client cannot read prior snapshot");
	}

 {snapshotEmpty=true;HandlerPeer peer(handler);peer.Query(MSG_REQ_MODULE_SNAPSHOT,nullptr,0,response,bytes);unsigned long count=99;if(bytes.size()==sizeof(count))memcpy(&count,bytes.data(),sizeof(count));Check(response.Status==0&&count==0,"successful empty server snapshot remains success");snapshotEmpty=false;}
 {HandlerPeer peer(handler);peer.Query(MSG_REQ_MODULE_SNAPSHOT,nullptr,0,response,bytes);}
 {HandlerPeer peer(handler);MODULE_PAGE_REQUEST req{0,1};peer.Query(MSG_REQ_MODULE_PAGES,&req,sizeof(req),response,bytes);Check(response.Status==WINSYS_STATUS_ERROR,"disconnect clears an unreleased snapshot");}
    for(bool ok : {true,false}) {
        collectionSucceeded=ok;
        HandlerPeer peer(handler);
        peer.Query(MSG_REQ_SSDT,nullptr,0,response,bytes);
        Check(response.Status==(ok ? WINSYS_STATUS_OK : WINSYS_STATUS_ERROR) && bytes.size()==(ok ? sizeof(ULONG_PTR)*500 : 0),"SSDT failure status and successful fixed wire layout");
        peer.Query(MSG_REQ_PROCESS_OBJECTS,nullptr,0,response,bytes);
        Check(response.Status==(ok ? WINSYS_STATUS_OK : WINSYS_STATUS_ERROR) && bytes.empty(),"process-object error distinct from valid empty success");
    }
	printf("%d failures\n", failures);
	return failures ? 1 : 0;
}
