#include "pch.h"
#include "KWinSysPublic.h"
#include "KernelRuntime.h"

#pragma pack(push, 1)
typedef struct _KIDTR {
	USHORT Limit;
	ULONG64 Base;
} KIDTR, *PKIDTR;

/* x64 IDT gate descriptor (16 bytes) */
typedef struct _NTWARDEN_RAW_IDT_GATE64 {
	USHORT OffsetLow;
	USHORT Selector;
	UCHAR IstIndex : 3;
	UCHAR Reserved0 : 5;
	UCHAR Type : 4;
	UCHAR Zero : 1;
	UCHAR Dpl : 2;
	UCHAR Present : 1;
	USHORT OffsetMiddle;
	ULONG OffsetHigh;
	ULONG Reserved1;
} NTWARDEN_RAW_IDT_GATE64, *PNTWARDEN_RAW_IDT_GATE64;
#pragma pack(pop)

C_ASSERT(sizeof(NTWARDEN_RAW_IDT_GATE64) == 16);
C_ASSERT(FIELD_OFFSET(NTWARDEN_RAW_IDT_GATE64, OffsetLow) == 0);
C_ASSERT(FIELD_OFFSET(NTWARDEN_RAW_IDT_GATE64, Selector) == 2);
C_ASSERT(FIELD_OFFSET(NTWARDEN_RAW_IDT_GATE64, OffsetMiddle) == 6);
C_ASSERT(FIELD_OFFSET(NTWARDEN_RAW_IDT_GATE64, OffsetHigh) == 8);
C_ASSERT(FIELD_OFFSET(NTWARDEN_RAW_IDT_GATE64, Reserved1) == 12);

NTSTATUS WinSysHandleQueryIdt(PIRP Irp, PIO_STACK_LOCATION stack) {
	IDT_INFO* info;
	KIDTR idtr;
	ULONG count;

	if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(IDT_INFO))
		return CompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);

	info = (IDT_INFO*)Irp->AssociatedIrp.SystemBuffer;
	RtlZeroMemory(info, sizeof(IDT_INFO));

	RtlZeroMemory(&idtr, sizeof(idtr));
	__sidt(&idtr);

	if (idtr.Base == 0 || idtr.Limit < sizeof(NTWARDEN_RAW_IDT_GATE64) - 1)
		return CompleteRequest(Irp, STATUS_UNSUCCESSFUL, 0);

	info->Limit = idtr.Limit;
	info->Base = idtr.Base;
	count = (ULONG)((idtr.Limit + 1) / sizeof(NTWARDEN_RAW_IDT_GATE64));
	if (count > 256) count = 256;
	info->EntryCount = count;

	__try {
		PNTWARDEN_RAW_IDT_GATE64 entries = (PNTWARDEN_RAW_IDT_GATE64)idtr.Base;
		ULONG i;
		for (i = 0; i < count; i++) {
			info->Entries[i].IsrAddress =
				((ULONG64)entries[i].OffsetHigh << 32) |
				((ULONG64)entries[i].OffsetMiddle << 16) |
				(ULONG64)entries[i].OffsetLow;
			info->Entries[i].Segment = entries[i].Selector;
			info->Entries[i].IST = entries[i].IstIndex;
			info->Entries[i].Type = entries[i].Type;
			info->Entries[i].DPL = entries[i].Dpl;
			info->Entries[i].Present = entries[i].Present;
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return CompleteRequest(Irp, GetExceptionCode(), 0);
	}

	return CompleteRequest(Irp, STATUS_SUCCESS, sizeof(IDT_INFO));
}
