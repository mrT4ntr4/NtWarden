"""Compile the actual IDT handler as MSVC C, with the WDK forward tag present."""
from pathlib import Path
import argparse, subprocess, sys, os, re
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from build_tools import vcvars
vc = vcvars()
out = ROOT / 'artifacts/local-descriptor-task1'
out.mkdir(parents=True, exist_ok=True)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source-ref', help='Compile the IDT handler from a git revision (expected red before fix)')
args = parser.parse_args()
source = subprocess.check_output(['git', 'show', f'{args.source_ref}:KWinSys/Idt.c'], cwd=ROOT, text=True) if args.source_ref else (ROOT / 'KWinSys/Idt.c').read_text()
source = '\n'.join(s for s in source.splitlines() if not s.startswith('#include'))
shim = r'''
#include <Windows.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "KWinSys/KWinSysPublic.h"
union _KIDTENTRY64;
#define STATUS_BUFFER_TOO_SMALL ((LONG)0xC0000023)
#define STATUS_UNSUCCESSFUL ((LONG)0xC0000001)
#define STATUS_SUCCESS 0
typedef LONG NTSTATUS;
typedef struct { struct {void* SystemBuffer;} AssociatedIrp; } IRP, *PIRP;
typedef struct { struct { struct {ULONG OutputBufferLength;} DeviceIoControl;} Parameters;} IO_STACK_LOCATION, *PIO_STACK_LOCATION;
static unsigned long long gates[] = {0xD6BC8E000010B100ULL,0x00000000FFFFF807ULL,0x1234EF0300205678ULL,0x00000000ABCD9876ULL};
static void test_sidt(void* p) { USHORT limit=31; ULONG64 base=(ULONG64)gates; memcpy(p,&limit,2); memcpy((char*)p+2,&base,8); }
#define __sidt test_sidt
static NTSTATUS CompleteRequest(PIRP irp, NTSTATUS s, ULONG n) { (void)irp;(void)n;return s; }
'''
tests = r'''
static int valid_layout(size_t size, size_t lo, size_t selector, size_t mid, size_t high, size_t reserved) { return size==16 && lo==0 && selector==2 && mid==6 && high==8 && reserved==12; }
int main(void) {
 IDT_INFO info; IRP irp={{&info}}; IO_STACK_LOCATION stack={{{sizeof(info)}}};
 NTSTATUS status=WinSysHandleQueryIdt(&irp,&stack);
 if(status || info.EntryCount!=2 || info.Entries[0].IsrAddress!=0xFFFFF807D6BCB100ULL || info.Entries[1].IsrAddress!=0xABCD987612345678ULL || info.Entries[0].Segment!=0x10 || info.Entries[1].Segment!=0x20 || info.Entries[0].Type!=14 || info.Entries[1].Type!=15 || info.Entries[1].IST!=3 || info.Entries[1].DPL!=3 || !info.Entries[1].Present) {
  printf("FAIL actual C IDT adjacent gates: count=%lu ISR0=%016llX ISR1=%016llX\n",info.EntryCount,info.Entries[0].IsrAddress,info.Entries[1].IsrAddress);return 1;
 }
 puts("PASS actual C IDT adjacent gates and attributes"); return 0;
}
'''
gate = re.search(r'} (\w+), \*\w+;\s*#pragma pack\(pop\)', source).group(1)
layout = f'\nif(!valid_layout(sizeof({gate}), offsetof({gate},OffsetLow), offsetof({gate},Selector), offsetof({gate},OffsetMiddle), offsetof({gate},OffsetHigh), offsetof({gate},Reserved1))) {{ puts("FAIL raw gate size/offsets"); return 1; }}\n'
tests = tests.replace(' IDT_INFO info;',layout+' IDT_INFO info;')
(out/'idt.c').write_text(shim+'\n'+source+'\n'+tests)
cmd=f'call "{vc}" 10.0.26100.0 -vcvars_ver={os.environ["NTWARDEN_VCTOOLS_VERSION"]} >nul && cl /nologo /TC /std:c11 /W4 /I"{ROOT}" /Fo:"{out}/idt.obj" /Fe:"{out}/idt.exe" "{out}/idt.c" && "{out}/idt.exe"'
sys.exit(subprocess.run(cmd,shell=True,cwd=ROOT).returncode)
