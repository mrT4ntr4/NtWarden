#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "KWinSys/KWinSysPublic.h"
#include <Windows.h>
#include <atomic>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strsafe.h>
#include <thread>
#include <winternl.h>

#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_INVALID_BUFFER_SIZE ((NTSTATUS)0xC0000206)

#define STATUS_INVALID_ADDRESS ((NTSTATUS)0xC0000141)
#define STATUS_INVALID_DEVICE_STATE ((NTSTATUS)0xC0000184)
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define STATUS_DEVICE_NOT_READY ((NTSTATUS)0xC00000A3)
#define STATUS_NOT_FOUND ((NTSTATUS)0xC0000225)
#define DRIVER_TAG 0
#define DRIVER_PREFIX "test: "
#define KdPrint(x) ((void)0)
#define PagedPool 0
#define NonPagedPoolNx 0

#define RtlStringCbLengthA StringCbLengthA
#define RtlStringCbVPrintfA StringCbVPrintfA
#define RtlStringCbCopyA StringCbCopyA
#define RtlStringCbPrintfA StringCbPrintfA
#define DPFLTR_IHVDRIVER_ID 0
#define DPFLTR_INFO_LEVEL 0
#define DbgPrintEx(...) ((void)0)
#define IRP_MJ_CREATE 0
#define IRP_MJ_CLOSE 2
#define IRP_MJ_CLEANUP 18
struct DRIVER_OBJECT
{
    UNICODE_STRING DriverName;
};
using PDRIVER_OBJECT = DRIVER_OBJECT *;
struct DEVICE_OBJECT
{
    PDRIVER_OBJECT DriverObject;
};
using PDEVICE_OBJECT = DEVICE_OBJECT *;
struct FILE_OBJECT
{
    void *FsContext;
};
using PFILE_OBJECT = FILE_OBJECT *;
struct IO_STACK_LOCATION
{
    struct
    {
        struct
        {
            ULONG InputBufferLength, OutputBufferLength, IoControlCode;
        } DeviceIoControl;
    } Parameters;
    PFILE_OBJECT FileObject;
    UCHAR MajorFunction;
};
using PIO_STACK_LOCATION = IO_STACK_LOCATION *;
struct IRP
{
    struct
    {
        void *SystemBuffer;
    } AssociatedIrp;
    struct
    {
        NTSTATUS Status;
        ULONG_PTR Information;
    } IoStatus;
    PIO_STACK_LOCATION Stack;
};
using PIRP = IRP *;
PIO_STACK_LOCATION IoGetCurrentIrpStackLocation(PIRP p)
{
    return p->Stack;
}
NTSTATUS CompleteRequest(PIRP i, NTSTATUS s, ULONG_PTR n)
{
    i->IoStatus.Status = s;
    i->IoStatus.Information = n;
    return s;
}
using FAST_MUTEX = SRWLOCK;
using TEST_SPIN_LOCK = SRWLOCK;
using KIRQL = ULONG;
#define KSPIN_LOCK TEST_SPIN_LOCK
void ExInitializeFastMutex(FAST_MUTEX *p)
{
    InitializeSRWLock(p);
}
void ExAcquireFastMutex(FAST_MUTEX *p)
{
    AcquireSRWLockExclusive(p);
}
void ExReleaseFastMutex(FAST_MUTEX *p)
{
    ReleaseSRWLockExclusive(p);
}
void KeInitializeSpinLock(KSPIN_LOCK *p)
{
    InitializeSRWLock(p);
}
void KeAcquireSpinLock(KSPIN_LOCK *p, KIRQL *o)
{
    *o = 0;
    AcquireSRWLockExclusive(p);
}
void KeReleaseSpinLock(KSPIN_LOCK *p, KIRQL)
{
    ReleaseSRWLockExclusive(p);
}
static LONG allocations = 0;
static bool failAllocation = false;
void *ExAllocatePoolWithTag(int, SIZE_T n, ULONG)
{
    if (failAllocation)
        return nullptr;
    void *p = malloc(n);
    if (p)
        InterlockedIncrement(&allocations);
    return p;
}
void ExFreePoolWithTag(void *p, ULONG)
{
    if (p)
    {
        InterlockedDecrement(&allocations);
        free(p);
    }
}
BOOLEAN MmIsAddressValid(PVOID p)
{
    return p != nullptr;
}
void RtlInitUnicodeString(UNICODE_STRING *p, PCWSTR s)
{
    p->Buffer = (PWSTR)s;
    p->Length = (USHORT)(wcslen(s) * 2);
    p->MaximumLength = p->Length + 2;
}
NTSTATUS RtlUnicodeStringToAnsiString(ANSI_STRING *a, UNICODE_STRING *w, BOOLEAN)
{
    a->Length = (USHORT)(w->Length / 2);
    if (a->Length >= a->MaximumLength)
        return STATUS_BUFFER_TOO_SMALL;
    for (int i = 0; i < a->Length; i++)
        a->Buffer[i] = (char)w->Buffer[i];
    return 0;
}
void *MmGetSystemRoutineAddress(UNICODE_STRING *)
{
    static char bytes[1024] = {};
    return bytes;
}
struct KERNEL_LAYOUT
{
    ULONG MajorVersion, MinorVersion, BuildNumber;
    BOOLEAN SupportsImageNotifyEx;
    ULONG ObjectTypeCallbackListOffset, ObCallbackEntryOperationsOffset, ObCallbackEntryObjectTypeOffset,
        ObCallbackEntryPreOperationOffset, ObCallbackEntryPostOperationOffset;
};
using PKERNEL_LAYOUT = KERNEL_LAYOUT *;
KERNEL_LAYOUT layout = {};
PKERNEL_LAYOUT WinSysGetKernelLayout()
{
    return &layout;
}
void *objectType = nullptr;
void **PsProcessType = &objectType;
void **PsThreadType = &objectType;
struct AUX_MODULE_EXTENDED_INFO
{
    struct
    {
        PVOID ImageBase;
    } BasicInfo;
    ULONG ImageSize;
    USHORT FileNameOffset;
    UCHAR FullPathName[256];
};
using PAUX_MODULE_EXTENDED_INFO = AUX_MODULE_EXTENDED_INFO *;
static ULONG fixtureModuleCount = 1;
static ULONG64 fixtureModuleBase = 0x1000;
static int moduleQueries = 0;
static bool failModuleQuery = false;
NTSTATUS AuxKlibInitialize()
{
    return 0;
}
NTSTATUS AuxKlibQueryModuleInformation(PULONG size, ULONG unit, void *out)
{
    moduleQueries++;
    if (failModuleQuery)
        return STATUS_DEVICE_NOT_READY;
    ULONG needed = fixtureModuleCount * unit;
    if (out && *size < needed)
        return STATUS_BUFFER_TOO_SMALL;
    *size = needed;
    if (out)
    {
        auto p = (PAUX_MODULE_EXTENDED_INFO)out;
        for (ULONG i = 0; i < fixtureModuleCount; i++)
        {
            p[i] = {};
            p[i].BasicInfo.ImageBase = (void *)(fixtureModuleBase + i * 0x1000);
            p[i].ImageSize = 0x1000;
            strcpy_s((char *)p[i].FullPathName, 256, "test.sys");
        }
    }
    return 0;
}
static unsigned char kernelImage[2048];
void *GetKernelBase(PULONG size)
{
    *size = sizeof(kernelImage);
    return kernelImage;
}
PIMAGE_NT_HEADERS RtlImageNtHeader(PVOID base)
{
    return (PIMAGE_NT_HEADERS)base;
}
#define RtlCompareMemory TestCompareMemory
SIZE_T TestCompareMemory(const void *a, const void *b, SIZE_T n)
{
    return memcmp(a, b, n) ? 0 : n;
}
struct FWPM_DISPLAY_DATA0
{
    PWSTR name;
};
struct FWPM_FILTER0
{
    UINT64 filterId;
    struct
    {
        UINT32 type;
    } action;
    UINT32 flags;
    FWPM_DISPLAY_DATA0 displayData;
    GUID layerKey;
    GUID *providerKey;
};
struct FWPM_CALLOUT0
{
    UINT32 calloutId, flags;
    FWPM_DISPLAY_DATA0 displayData;
    GUID applicableLayer;
    GUID *providerKey;
};
static int enumRound = 0;
static FWPM_FILTER0 filter = {};
static FWPM_CALLOUT0 callout = {};
NTSTATUS FwpmEngineOpen0(void *, ULONG, void *, void *, HANDLE *h)
{
    *h = (HANDLE)1;
    return 0;
}
NTSTATUS FwpmEngineClose0(HANDLE)
{
    return 0;
}
NTSTATUS FwpmFilterCreateEnumHandle0(HANDLE, void *, HANDLE *h)
{
    enumRound = 0;
    *h = (HANDLE)2;
    return 0;
}
NTSTATUS FwpmCalloutCreateEnumHandle0(HANDLE a, void *b, HANDLE *h)
{
    return FwpmFilterCreateEnumHandle0(a, b, h);
}
NTSTATUS FwpmFilterEnum0(HANDLE, HANDLE, UINT32, FWPM_FILTER0 ***a, UINT32 *n)
{
    static FWPM_FILTER0 *p = &filter;
    *a = &p;
    *n = enumRound++ ? 0 : 1;
    return 0;
}
NTSTATUS FwpmCalloutEnum0(HANDLE, HANDLE, UINT32, FWPM_CALLOUT0 ***a, UINT32 *n)
{
    static FWPM_CALLOUT0 *p = &callout;
    *a = &p;
    *n = enumRound++ ? 0 : 1;
    return 0;
}
void FwpmFreeMemory0(void **p)
{
    *p = nullptr;
}
NTSTATUS FwpmFilterDestroyEnumHandle0(HANDLE, HANDLE)
{
    return 0;
}
NTSTATUS FwpmCalloutDestroyEnumHandle0(HANDLE, HANDLE)
{
    return 0;
}

#define RPC_C_AUTHN_DEFAULT 0

void InitializeListHead(LIST_ENTRY *h)
{
    h->Flink = h->Blink = h;
}
bool IsListEmpty(LIST_ENTRY *h)
{
    return h->Flink == h;
}
void RemoveEntryList(LIST_ENTRY *e)
{
    e->Blink->Flink = e->Flink;
    e->Flink->Blink = e->Blink;
}
LIST_ENTRY *RemoveHeadList(LIST_ENTRY *h)
{
    auto e = h->Flink;
    RemoveEntryList(e);
    return e;
}
void InsertTailList(LIST_ENTRY *h, LIST_ENTRY *e)
{
    e->Flink = h;
    e->Blink = h->Blink;
    h->Blink->Flink = e;
    h->Blink = e;
}
