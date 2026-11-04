#include "pch.h"
#include <future>
#include <mutex>
#include <stdexcept>
#define private public
#include "DriverHelper.h"
#undef private
static int callbackFixtureMode=0;
static int inspectionMode=0;
std::promise<void>* inspectionEntered;
std::shared_future<void> inspectionGate;
static HANDLE WINAPI FixtureCallbackCreateFile(LPCWSTR path,DWORD,DWORD,LPSECURITY_ATTRIBUTES,DWORD,DWORD,HANDLE) {
 if(wcscmp(path,KWINSYS_DEVNAME) || callbackFixtureMode==5) { SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
 return ::CreateEventW(nullptr,FALSE,FALSE,nullptr);
}
static BOOL WINAPI FixtureCallbackIo(HANDLE,DWORD code,LPVOID,DWORD,LPVOID output,DWORD capacity,LPDWORD bytes,LPOVERLAPPED) {
 *bytes=0;
 if(code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS || code==IOCTL_WINSYS_CROSS_CHECK_PROCESSES || code==IOCTL_WINSYS_LIST_SSDT) {
  if(inspectionEntered) { inspectionEntered->set_value(); inspectionGate.wait(); }
  if(inspectionMode==1) return FALSE;
  memset(output,0,capacity);
  if(code==IOCTL_WINSYS_LIST_SSDT) { static_cast<ULONG_PTR*>(output)[0]=0x1234; *bytes=capacity; }
  else if(code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS) {
   auto count=static_cast<ULONG*>(output); *count=inspectionMode==2 ? 0 : 1;
   auto entry=reinterpret_cast<KERNEL_PROCESS_ENTRY*>(count+1); entry->ProcessId=123; entry->CreateTime=456; strcpy_s(entry->ImageName,"fixture");
   *bytes=static_cast<DWORD>(sizeof(ULONG)+*count*sizeof(KERNEL_PROCESS_ENTRY));
  } else {
   auto header=static_cast<CROSS_CHECK_RESULT*>(output); header->TotalEntries=inspectionMode==2 ? 0 : 1; header->SuspiciousCount=header->TotalEntries;
   auto entry=reinterpret_cast<CROSS_CHECK_PROCESS_ENTRY*>(header+1); entry->ProcessId=123; strcpy_s(entry->ImageName,"fixture");
   *bytes=static_cast<DWORD>(sizeof(*header)+header->TotalEntries*sizeof(*entry));
  }
  return TRUE;
 }
 if(code==IOCTL_WINSYS_CREATE_MODULE_SNAPSHOT) { static_cast<MODULE_SNAPSHOT_INFO*>(output)->Count=1; *bytes=sizeof(MODULE_SNAPSHOT_INFO); return TRUE; }
 if(code==IOCTL_WINSYS_QUERY_MODULE_PAGE) { auto entry=static_cast<KERNEL_MODULE_ENTRY*>(output); *entry={}; entry->ImageBase=0x1000; entry->ImageSize=0x1000; strcpy_s(entry->Name,"ntoskrnl.exe"); *bytes=sizeof(*entry); return TRUE; }
 if(code==IOCTL_WINSYS_RELEASE_MODULE_SNAPSHOT) return TRUE;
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
void SetInspectionProducerFixture(int mode) { DriverHelper::CloseDevice(); inspectionMode=mode; }
void SetCallbackProducerFixture(int mode) { DriverHelper::CloseDevice(); callbackFixtureMode=mode; }

void ErrorChecks() {
 DriverHelper::SetLastErrorText(L"original");
 auto text = DriverHelper::GetLastErrorText();
 std::async(std::launch::async, [] { DriverHelper::SetLastErrorText(L"replacement"); }).get();
 if (std::wstring(text) != L"original") throw std::runtime_error("error text consumption must not observe another thread's update");
}

bool SecurityHelper::IsRunningElevated() { return false; }

