#include "pch.h"
#include <future>
#include <mutex>
#include <stdexcept>
#define private public
#include "DriverHelper.h"
#undef private
static int callbackFixtureMode=0;
static HANDLE WINAPI FixtureCallbackCreateFile(LPCWSTR path,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE) {
 if(wcscmp(path,KWINSYS_DEVNAME) || callbackFixtureMode==5) { SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
 return ::CreateEventW(nullptr,FALSE,FALSE,nullptr);
}
static BOOL WINAPI FixtureCallbackIo(HANDLE,DWORD code,LPVOID,DWORD,LPVOID output,DWORD capacity,LPDWORD bytes,LPOVERLAPPED) {
 *bytes=0;
 if(code!=IOCTL_WINSYS_LIST_CALLBACKS || callbackFixtureMode==1) { SetLastError(ERROR_GEN_FAILURE); return FALSE; }
 auto rows=static_cast<MODULE_INFO*>(output); memset(output,0,capacity);
 if(callbackFixtureMode!=2) { rows[0].addr=0x42; strcpy_s(rows[0].name,"fixture-local"); }
 *bytes=callbackFixtureMode==3 ? sizeof(MODULE_INFO)-1 : callbackFixtureMode==4 ? capacity+1 : sizeof(MODULE_INFO);
 return TRUE;
}
#undef CreateFile
#define CreateFile FixtureCallbackCreateFile
#define DeviceIoControl FixtureCallbackIo
#include "../../NtWarden/DriverHelper.cpp"
#undef CreateFile
#define CreateFile CreateFileW
#undef DeviceIoControl
void SetCallbackProducerFixture(int mode) { DriverHelper::CloseDevice(); callbackFixtureMode=mode; }

void ErrorChecks() {
 DriverHelper::SetLastErrorText(L"original");
 auto text = DriverHelper::GetLastErrorText();
 std::async(std::launch::async, [] { DriverHelper::SetLastErrorText(L"replacement"); }).get();
 if (std::wstring(text) != L"original") throw std::runtime_error("error text consumption must not observe another thread's update");
}

bool SecurityHelper::IsRunningElevated() { return false; }

