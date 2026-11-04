#include <phnt_windows.h>
static BOOL WINAPI FixtureCloseService(SC_HANDLE) { return TRUE; }
#define CloseServiceHandle FixtureCloseService
#include <wil/resource.h>
#undef CloseServiceHandle
#include "pch.h"
#include <stdexcept>
static bool serviceFailure=false,serviceEmpty=false;
static bool serviceOpenDenied=false;
static DWORD serviceAccess=0;
static SC_HANDLE WINAPI FixtureOpenSCManager(LPCWSTR,LPCWSTR,DWORD access) {
 if(access!=SC_MANAGER_CONNECT && access!=SC_MANAGER_ENUMERATE_SERVICE) {
  SetLastError(ERROR_ACCESS_DENIED); return nullptr;
 }
 return reinterpret_cast<SC_HANDLE>(1);
}
static SC_HANDLE WINAPI FixtureOpenService(SC_HANDLE,LPCWSTR,DWORD access) {
 serviceAccess=access;
 if(serviceOpenDenied) {SetLastError(ERROR_ACCESS_DENIED);return nullptr;}
 return reinterpret_cast<SC_HANDLE>(2);
}
static BOOL WINAPI FixtureQueryServiceConfig(SC_HANDLE,LPQUERY_SERVICE_CONFIGW config,DWORD size,LPDWORD needed) {
 *needed=sizeof(QUERY_SERVICE_CONFIGW);
 if(size<*needed) {SetLastError(ERROR_INSUFFICIENT_BUFFER);return FALSE;}
 *config={};
 config->dwServiceType=SERVICE_WIN32_OWN_PROCESS;
 config->dwStartType=SERVICE_DEMAND_START;
 config->dwErrorControl=SERVICE_ERROR_NORMAL;
 config->lpBinaryPathName=const_cast<LPWSTR>(L"C:\\fixture\\service.exe");
 config->lpLoadOrderGroup=const_cast<LPWSTR>(L"");
 config->lpDependencies=const_cast<LPWSTR>(L"\0");
 config->lpServiceStartName=const_cast<LPWSTR>(L"LocalSystem");
 config->lpDisplayName=const_cast<LPWSTR>(L"Fixture service");
 return TRUE;
}
static BOOL WINAPI FixtureQueryServiceConfig2(SC_HANDLE,DWORD,LPBYTE,DWORD,LPDWORD needed) {
 *needed=0; SetLastError(ERROR_INVALID_LEVEL); return FALSE;
}
static BOOL WINAPI FixtureEnumServices(SC_HANDLE,SC_ENUM_TYPE,DWORD,DWORD,LPBYTE buffer,DWORD,LPDWORD needed,LPDWORD count,LPDWORD,LPCWSTR) {
 *needed=0; *count=serviceEmpty?0:1;
 if(serviceFailure) {SetLastError(ERROR_ACCESS_DENIED);return FALSE;}
 if(!serviceEmpty) { auto row=reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer); *row={}; row->lpServiceName=const_cast<LPWSTR>(L"fixture"); row->lpDisplayName=const_cast<LPWSTR>(L"Fixture service"); }
 return TRUE;
}
#define OpenSCManagerW FixtureOpenSCManager
#define OpenServiceW FixtureOpenService
#define QueryServiceConfigW FixtureQueryServiceConfig
#define QueryServiceConfig2W FixtureQueryServiceConfig2
#define EnumServicesStatusExW FixtureEnumServices
#include "../../WinSys/ServiceManager.cpp"
#undef OpenSCManagerW
#undef OpenServiceW
#undef QueryServiceConfigW
#undef QueryServiceConfig2W
#undef EnumServicesStatusExW
#include "../../WinSys/Service.cpp"
void ServiceProducerChecks() {
 bool ok=false;
 auto prior=WinSys::ServiceManager::EnumServices(WinSys::ServiceEnumType::All,&ok);
 if(!ok || prior.size()!=1) throw std::runtime_error("service success setup");
 serviceFailure=true;
 auto failed=WinSys::ServiceManager::EnumServices(WinSys::ServiceEnumType::All,&ok);
 if(ok || !failed.empty()) throw std::runtime_error("native service failure must report false");
 serviceFailure=false; serviceEmpty=true;
 auto empty=WinSys::ServiceManager::EnumServices(WinSys::ServiceEnumType::All,&ok);
 if(!ok || !empty.empty()) throw std::runtime_error("successful empty native service table must report true");

 // SCM all-access would deny every query before the service's own ACL is checked.
 auto config=WinSys::ServiceManager::GetServiceConfiguration(L"fixture");
 if(!config || config->BinaryPathName!=L"C:\\fixture\\service.exe")
  throw std::runtime_error("read-only service configuration must succeed with SCM CONNECT");
 if(serviceAccess!=SERVICE_QUERY_CONFIG)
  throw std::runtime_error("configuration query must retain service QueryConfig access");
 auto access=WinSys::ServiceAccessMask::QueryStatus | WinSys::ServiceAccessMask::Start;
 auto service=WinSys::Service::Open(L"fixture",access);
 if(!service || serviceAccess!=(SERVICE_QUERY_STATUS | SERVICE_START))
  throw std::runtime_error("shared helper must preserve caller-requested service access");
 serviceOpenDenied=true;
 auto denied=WinSys::ServiceManager::GetServiceConfiguration(L"fixture");
 if(denied || GetLastError()!=ERROR_ACCESS_DENIED)
  throw std::runtime_error("per-service configuration denial must propagate");
 serviceOpenDenied=false;
}
