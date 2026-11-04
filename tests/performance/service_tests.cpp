#include <phnt_windows.h>
static BOOL WINAPI FixtureCloseService(SC_HANDLE) { return TRUE; }
#define CloseServiceHandle FixtureCloseService
#include <wil/resource.h>
#undef CloseServiceHandle
#include "pch.h"
#include <stdexcept>
static bool serviceFailure=false,serviceEmpty=false;
static SC_HANDLE WINAPI FixtureOpenSCManager(LPCWSTR,LPCWSTR,DWORD) { return reinterpret_cast<SC_HANDLE>(1); }
static BOOL WINAPI FixtureEnumServices(SC_HANDLE,SC_ENUM_TYPE,DWORD,DWORD,LPBYTE buffer,DWORD,LPDWORD needed,LPDWORD count,LPDWORD,LPCWSTR) {
 *needed=0; *count=serviceEmpty?0:1;
 if(serviceFailure) {SetLastError(ERROR_ACCESS_DENIED);return FALSE;}
 if(!serviceEmpty) { auto row=reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer); *row={}; row->lpServiceName=const_cast<LPWSTR>(L"fixture"); row->lpDisplayName=const_cast<LPWSTR>(L"Fixture service"); }
 return TRUE;
}
#define OpenSCManagerW FixtureOpenSCManager
#define EnumServicesStatusExW FixtureEnumServices
#include "../../WinSys/ServiceManager.cpp"
#undef OpenSCManagerW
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
}
