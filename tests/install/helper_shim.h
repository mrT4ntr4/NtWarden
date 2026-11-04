#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "KWinSys/KWinSysPublic.h"
#include <Windows.h>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <future>
#include <chrono>
#include <stdio.h>
#include <string>
#include <thread>
#include <vector>
#include <wil/resource.h>
#include <winioctl.h>
static std::wstring sandbox;
static bool failRead = false, shortWrite = false;
static int callbackIoMode=0;
static int collectionMode=0;
static std::shared_future<void> ioctlGate;
static std::promise<void>* ioctlEntered=nullptr;
static bool callbackOpenFail=false;
UINT TestSystemDirectory(LPWSTR path, UINT n)
{
    auto p = sandbox + L"\\destination";
    wcscpy_s(path, n, p.c_str());
    return (UINT)p.size();
}
DWORD TestModuleFileName(HMODULE, LPWSTR path, DWORD n)
{
    auto p = sandbox + L"\\source\\app.exe";
    wcscpy_s(path, n, p.c_str());
    return (DWORD)p.size();
}
HANDLE TestCreateFile(LPCWSTR p, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD d, DWORD f, HANDLE t)
{
    if (!wcscmp(p, KWINSYS_DEVNAME)) {
        if(callbackOpenFail) { SetLastError(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
        return CreateEventW(nullptr, FALSE, FALSE, nullptr);
    }
    return CreateFileW(p, a, s, sa, d, f, t);
}
BOOL TestReadFile(HANDLE h, LPVOID p, DWORD n, LPDWORD read, LPOVERLAPPED ov)
{
    if (failRead)
    {
        SetLastError(ERROR_READ_FAULT);
        return FALSE;
    }
    return ReadFile(h, p, n, read, ov);
}
BOOL TestWriteFile(HANDLE h, LPCVOID p, DWORD n, LPDWORD written, LPOVERLAPPED ov)
{
    return WriteFile(h, p, shortWrite ? n / 2 : n, written, ov);
}
struct SecurityHelper
{
    static bool IsRunningElevated()
    {
        return true;
    }
};
#undef GetSystemDirectory
#define GetSystemDirectory TestSystemDirectory
#define GetModuleFileNameW TestModuleFileName
#undef CreateFile
#define CreateFile TestCreateFile
#define ReadFile TestReadFile
#define WriteFile TestWriteFile
static int ioMode = 0;
static ULONG snapshotCount = 130;
static std::atomic<int> activeSnapshots{0}, interleavings{0};
BOOL TestDeviceIoControl(HANDLE, DWORD code, LPVOID in, DWORD, LPVOID out, DWORD outSize, LPDWORD bytes, LPOVERLAPPED)
{
    *bytes = 0;
    if(code==IOCTL_WINSYS_LIST_SSDT || code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS || code==IOCTL_WINSYS_CROSS_CHECK_PROCESSES) {
        if(ioctlEntered) { ioctlEntered->set_value(); ioctlGate.wait(); }
        if(collectionMode==1) return FALSE;
        memset(out,0,outSize);
        if(code==IOCTL_WINSYS_LIST_SSDT) {
            static_cast<ULONG_PTR*>(out)[0]=0x1234;
            *bytes=collectionMode==3 ? sizeof(ULONG_PTR)-1 : collectionMode==4 ? outSize+1 : outSize;
        } else if(code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS) {
            *static_cast<ULONG*>(out)=collectionMode==2 ? 0 : collectionMode==5 ? MAX_KERNEL_PROCESSES+1 : 1;
            *bytes=collectionMode==3 ? sizeof(ULONG) : collectionMode==4 ? outSize+1 : sizeof(ULONG)+(*static_cast<ULONG*>(out))*sizeof(KERNEL_PROCESS_ENTRY);
        } else {
            auto header=static_cast<CROSS_CHECK_RESULT*>(out); header->TotalEntries=collectionMode==2 ? 0 : collectionMode==5 ? MAX_CROSS_CHECK_PROCESSES+1 : 1;
            *bytes=collectionMode==3 ? sizeof(CROSS_CHECK_RESULT)-1 : collectionMode==4 ? outSize+1 : sizeof(CROSS_CHECK_RESULT)+header->TotalEntries*sizeof(CROSS_CHECK_PROCESS_ENTRY);
        }
        return TRUE;
    }
    if(code==IOCTL_WINSYS_LIST_CALLBACKS) {
        if(callbackIoMode==1) { SetLastError(ERROR_GEN_FAILURE); return FALSE; }
        memset(out,0,outSize);
        if(callbackIoMode!=2) { static_cast<MODULE_INFO*>(out)[0].addr=0x42; }
        *bytes=callbackIoMode==3 ? sizeof(MODULE_INFO)-1 : callbackIoMode==4 ? outSize+1 : sizeof(MODULE_INFO);
        return TRUE;
    }
    if (code == IOCTL_WINSYS_CREATE_MODULE_SNAPSHOT)
    {
        if (++activeSnapshots != 1)
            interleavings++;
        ((MODULE_SNAPSHOT_INFO *)out)->Count = snapshotCount;
        *bytes = ioMode == 1 ? 0 : sizeof(MODULE_SNAPSHOT_INFO);
        Sleep(1);
        return TRUE;
    }
    if (code == IOCTL_WINSYS_QUERY_MODULE_PAGE)
    {
        auto q = (MODULE_PAGE_REQUEST *)in;
        if (ioMode == 3)
            return FALSE;
        ULONG n = (std::min)(q->Count, snapshotCount - q->StartIndex);
        if (n * sizeof(KERNEL_MODULE_ENTRY) > outSize)
            return FALSE;
        auto e = (KERNEL_MODULE_ENTRY *)out;
        for (ULONG i = 0; i < n; i++)
        {
            e[i] = {};
            e[i].ImageBase = 0x1000 + q->StartIndex + i;
        }
        *bytes = n * sizeof(*e);
        if (ioMode == 2)
            *bytes -= 1;
        if (ioMode == 4)
            *bytes = 0;
    if(code==IOCTL_WINSYS_LIST_SSDT || code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS || code==IOCTL_WINSYS_CROSS_CHECK_PROCESSES) {
        if(ioctlEntered) { ioctlEntered->set_value(); ioctlGate.wait(); }
        if(collectionMode==1) return FALSE;
        memset(out,0,outSize);
        if(code==IOCTL_WINSYS_LIST_SSDT) {
            static_cast<ULONG_PTR*>(out)[0]=0x1234;
            *bytes=collectionMode==3 ? sizeof(ULONG_PTR)-1 : collectionMode==4 ? outSize+1 : outSize;
        } else if(code==IOCTL_WINSYS_ENUM_PROCESS_OBJECTS) {
            *static_cast<ULONG*>(out)=collectionMode==2 ? 0 : collectionMode==5 ? MAX_KERNEL_PROCESSES+1 : 1;
            *bytes=collectionMode==3 ? sizeof(ULONG) : collectionMode==4 ? outSize+1 : sizeof(ULONG)+(*static_cast<ULONG*>(out))*sizeof(KERNEL_PROCESS_ENTRY);
        } else {
            auto header=static_cast<CROSS_CHECK_RESULT*>(out); header->TotalEntries=collectionMode==2 ? 0 : collectionMode==5 ? MAX_CROSS_CHECK_PROCESSES+1 : 1;
            *bytes=collectionMode==3 ? sizeof(CROSS_CHECK_RESULT)-1 : collectionMode==4 ? outSize+1 : sizeof(CROSS_CHECK_RESULT)+header->TotalEntries*sizeof(CROSS_CHECK_PROCESS_ENTRY);
        }
        return TRUE;
    }
        Sleep(1);
        return TRUE;
    }
    if (code == IOCTL_WINSYS_RELEASE_MODULE_SNAPSHOT)
    {
        --activeSnapshots;
        return ioMode == 5 ? FALSE : TRUE;
    }
    return FALSE;
}
#define DeviceIoControl TestDeviceIoControl
