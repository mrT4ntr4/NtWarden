#include "pch.h"
#include <aux_klib.h>
#include "Modules.h"

typedef struct _MODULE_CONTEXT {
	LIST_ENTRY Link;
	FAST_MUTEX Lock;
	KERNEL_MODULE_ENTRY* Entries;
	ULONG Count;
	BOOLEAN Valid;
} MODULE_CONTEXT;

static FAST_MUTEX g_ContextLock;
static LIST_ENTRY g_Contexts;

void WinSysInitializeModuleSnapshots() {
	ExInitializeFastMutex(&g_ContextLock);
	InitializeListHead(&g_Contexts);
}

static void ReleaseSnapshot(MODULE_CONTEXT* context) {
	if (context->Entries)
		ExFreePoolWithTag(context->Entries, DRIVER_TAG);
	context->Entries = NULL;
	context->Count = 0;
	context->Valid = FALSE;
}

/* Normal unload has no open file objects; drain defensively before deleting the device. */
void WinSysShutdownModuleSnapshots() {
	ExAcquireFastMutex(&g_ContextLock);
	while (!IsListEmpty(&g_Contexts)) {
		MODULE_CONTEXT* context = CONTAINING_RECORD(RemoveHeadList(&g_Contexts), MODULE_CONTEXT, Link);
		ReleaseSnapshot(context);
		ExFreePoolWithTag(context, DRIVER_TAG);
	}
	ExReleaseFastMutex(&g_ContextLock);
}

NTSTATUS WinSysModuleFileOperation(PIRP Irp, PIO_STACK_LOCATION stack) {
	MODULE_CONTEXT* context = (MODULE_CONTEXT*)stack->FileObject->FsContext;
	if (stack->MajorFunction == IRP_MJ_CREATE) {
		context = (MODULE_CONTEXT*)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*context), DRIVER_TAG);
		if (!context)
			return CompleteRequest(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);
		RtlZeroMemory(context, sizeof(*context));
		ExInitializeFastMutex(&context->Lock);
		ExAcquireFastMutex(&g_ContextLock);
		InsertTailList(&g_Contexts, &context->Link);
		ExReleaseFastMutex(&g_ContextLock);
		stack->FileObject->FsContext = context;
	}
	else if (context) {
		/* Cleanup may race an in-flight IOCTL: retain the context until CLOSE. */
		ExAcquireFastMutex(&context->Lock);
		ReleaseSnapshot(context);
		ExReleaseFastMutex(&context->Lock);
		if (stack->MajorFunction == IRP_MJ_CLOSE) {
			ExAcquireFastMutex(&g_ContextLock);
			RemoveEntryList(&context->Link);
			ExReleaseFastMutex(&g_ContextLock);
			stack->FileObject->FsContext = NULL;
			ExFreePoolWithTag(context, DRIVER_TAG);
		}
	}
	return CompleteRequest(Irp, STATUS_SUCCESS, 0);
}

/* Build privately at PASSIVE_LEVEL, then publish atomically under the file lock. */
static NTSTATUS BuildSnapshot(KERNEL_MODULE_ENTRY** entries, ULONG* count) {
	NTSTATUS status;
	ULONG modulesSize = 0;
	ULONG capacity;
	PAUX_MODULE_EXTENDED_INFO modules;
	KERNEL_MODULE_ENTRY* snapshot;
	*entries = NULL;
	*count = 0;
	status = AuxKlibInitialize();
	if (!NT_SUCCESS(status))
		return status;
	status = AuxKlibQueryModuleInformation(&modulesSize, sizeof(*modules), NULL);
	if (!NT_SUCCESS(status) || modulesSize == 0)
		return status;
	capacity = modulesSize / sizeof(*modules);
	modules = (PAUX_MODULE_EXTENDED_INFO)ExAllocatePoolWithTag(PagedPool, modulesSize, DRIVER_TAG);
	if (!modules)
		return STATUS_INSUFFICIENT_RESOURCES;
	snapshot = (KERNEL_MODULE_ENTRY*)ExAllocatePoolWithTag(PagedPool, sizeof(*snapshot) * capacity, DRIVER_TAG);
	if (!snapshot) {
		ExFreePoolWithTag(modules, DRIVER_TAG);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	RtlZeroMemory(snapshot, sizeof(*snapshot) * capacity);
	status = AuxKlibQueryModuleInformation(&modulesSize, sizeof(*modules), modules);
	if (NT_SUCCESS(status)) {
		ULONG numberOfModules = modulesSize / sizeof(*modules);
		if (numberOfModules > capacity) {
			status = STATUS_BUFFER_TOO_SMALL;
		}
		else {
			for (ULONG i = 0; i < numberOfModules; i++) {
				snapshot[i].ImageBase = (ULONG64)modules[i].BasicInfo.ImageBase;
				snapshot[i].ImageSize = modules[i].ImageSize;
				/* AuxKlib paths are bounded even when a malformed offset is returned. */
				modules[i].FullPathName[sizeof(modules[i].FullPathName) - 1] = 0;
				strncpy_s(snapshot[i].FullPath, sizeof(snapshot[i].FullPath), (CHAR*)modules[i].FullPathName, _TRUNCATE);
				if (modules[i].FileNameOffset < sizeof(modules[i].FullPathName))
					strncpy_s(snapshot[i].Name, sizeof(snapshot[i].Name), (CHAR*)modules[i].FullPathName + modules[i].FileNameOffset, _TRUNCATE);
			}
			*entries = snapshot;
			*count = numberOfModules;
		}
	}
	if (!NT_SUCCESS(status))
		ExFreePoolWithTag(snapshot, DRIVER_TAG);
	ExFreePoolWithTag(modules, DRIVER_TAG);
	return status;
}

NTSTATUS WinSysHandleCreateModuleSnapshot(PIRP Irp, PIO_STACK_LOCATION stack) {
	MODULE_CONTEXT* context = (MODULE_CONTEXT*)stack->FileObject->FsContext;
	KERNEL_MODULE_ENTRY* entries;
	ULONG count;
	NTSTATUS status;
	if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(MODULE_SNAPSHOT_INFO))
		return CompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
	if (!context)
		return CompleteRequest(Irp, STATUS_INVALID_DEVICE_STATE, 0);
	status = BuildSnapshot(&entries, &count);
	if (!NT_SUCCESS(status))
		return CompleteRequest(Irp, status, 0);
	ExAcquireFastMutex(&context->Lock);
	ReleaseSnapshot(context);
	context->Entries = entries;
	context->Count = count;
	context->Valid = TRUE;
	((MODULE_SNAPSHOT_INFO*)Irp->AssociatedIrp.SystemBuffer)->Count = count;
	ExReleaseFastMutex(&context->Lock);
	return CompleteRequest(Irp, STATUS_SUCCESS, sizeof(MODULE_SNAPSHOT_INFO));
}

NTSTATUS WinSysHandleQueryModulePage(PIRP Irp, PIO_STACK_LOCATION stack) {
	MODULE_CONTEXT* context = (MODULE_CONTEXT*)stack->FileObject->FsContext;
	MODULE_PAGE_REQUEST request;
	ULONG copyCount = 0;
	NTSTATUS status = STATUS_SUCCESS;
	if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(request))
		return CompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
	if (!context)
		return CompleteRequest(Irp, STATUS_INVALID_DEVICE_STATE, 0);
	request = *(MODULE_PAGE_REQUEST*)Irp->AssociatedIrp.SystemBuffer;
	ExAcquireFastMutex(&context->Lock);
	if (!context->Valid)
		status = STATUS_INVALID_DEVICE_STATE;
	else if (request.StartIndex > context->Count)
		status = STATUS_INVALID_PARAMETER;
	else {
		ULONG available = context->Count - request.StartIndex;
		copyCount = request.Count < available ? request.Count : available;
		if (copyCount > stack->Parameters.DeviceIoControl.OutputBufferLength / sizeof(KERNEL_MODULE_ENTRY)) {
			status = STATUS_BUFFER_TOO_SMALL;
			copyCount = 0;
		}
		else if (copyCount)
			RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, context->Entries + request.StartIndex, sizeof(KERNEL_MODULE_ENTRY) * copyCount);
	}
	ExReleaseFastMutex(&context->Lock);
	return CompleteRequest(Irp, status, sizeof(KERNEL_MODULE_ENTRY) * copyCount);
}

NTSTATUS WinSysHandleReleaseModuleSnapshot(PIRP Irp, PIO_STACK_LOCATION stack) {
	MODULE_CONTEXT* context = (MODULE_CONTEXT*)stack->FileObject->FsContext;
	if (!context)
		return CompleteRequest(Irp, STATUS_INVALID_DEVICE_STATE, 0);
	ExAcquireFastMutex(&context->Lock);
	ReleaseSnapshot(context);
	ExReleaseFastMutex(&context->Lock);
	return CompleteRequest(Irp, STATUS_SUCCESS, 0);
}

NTSTATUS WinSysHandleListModules(PIRP Irp, PIO_STACK_LOCATION stack) {
	KERNEL_MODULE_ENTRY* entries;
	ULONG count;
	ULONG capacity = stack->Parameters.DeviceIoControl.OutputBufferLength / sizeof(MODULE_INFO);
	MODULE_INFO* out = (MODULE_INFO*)Irp->AssociatedIrp.SystemBuffer;
	NTSTATUS status;
	if (!capacity)
		return CompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
	status = BuildSnapshot(&entries, &count);
	if (!NT_SUCCESS(status))
		return CompleteRequest(Irp, status, 0);
	if (capacity > 200) capacity = 200;
	RtlZeroMemory(out, capacity * sizeof(*out));
	if (count > capacity) count = capacity;
	for (ULONG i = 0; i < count; i++) {
		out[i].addr = entries[i].ImageBase;
		strncpy_s(out[i].name, sizeof(out[i].name), entries[i].FullPath, _TRUNCATE);
	}
	if (entries) ExFreePoolWithTag(entries, DRIVER_TAG);
	return CompleteRequest(Irp, STATUS_SUCCESS, count * sizeof(*out));
}
