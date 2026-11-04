#include "pch.h"
#include "DescriptorDecode.h"
#include <stdexcept>
#include <array>
#include <iostream>
using namespace NtWardenDescriptors;
void DescriptorChecks() {
 auto require=[](bool ok,const char* label){if(!ok) throw std::runtime_error(label);};
 std::array<unsigned long long,256> raw{};
 raw[1]=0x00CF9B000000FFFFULL; raw[2]=0x00CF93000000FFFFULL;
 raw[8]=0x22008BFAC0000067ULL; raw[9]=0x00000000FFFF9981ULL;
 auto rows=DecodeGdtRows(raw.data(),11,0x57,256);
 require(rows.size()==10,"TSS must consume continuation instead of rendering it");
 const auto& tss=rows[8];
 require(tss.Slot==8 && tss.Slots==2 && tss.HasBase && tss.Descriptor.Base==0xFFFF998122FAC000ULL,"TSS full base, original selector index and slot range");
 require(rows[9].Slot==10,"logical clipping after TSS must start at slot10");
 require(rows[1].Slots==1 && rows[1].Descriptor.System && rows[1].Descriptor.Limit==0xFFFFFFFFUL,"ordinary code is one slot");
 require(rows[2].Slots==1 && rows[2].Descriptor.Type==3,"ordinary data is one slot");
 raw[8]=0x220082FAC0000067ULL;
 rows=DecodeGdtRows(raw.data(),10,79,256);
 require(rows[8].HasBase && rows[8].Descriptor.Base==0xFFFF998122FAC000ULL,"valid LDT uses full upper base");
 raw[8]=0x220009FAC0000067ULL;
 rows=DecodeGdtRows(raw.data(),10,79,256);
 require(!rows[8].Descriptor.Present && rows[8].Slots==2,"absent TSS still owns upper slot");
 for(auto count:{9u,10u}) {
  rows=DecodeGdtRows(raw.data(),count,71,256);
  require(rows.size()==9 && rows[8].Slots==1 && !rows[8].HasBase && rows[8].Status,"GDTR extent clips upper slot safely");
 }
 rows=DecodeGdtRows(raw.data(),9,79,256);
 require(rows[8].Status && !rows[8].HasBase,"returned count clips upper slot safely");
 raw[9]=0x100000000ULL;
 rows=DecodeGdtRows(raw.data(),10,79,256);
 require(rows[8].Slots==2 && !rows[8].HasBase && rows[8].Status,"malformed reserved upper bits do not fabricate base");
 raw[8]=0x22008CFAC0000067ULL;raw[9]=0xFFFF9981ULL;
 rows=DecodeGdtRows(raw.data(),10,79,256);
 require(rows[8].Slots==2 && !rows[8].HasBase && rows[8].Status,"system call gate is not TSS base layout");
 raw.fill(0); raw[255]=0x220089FAC0000067ULL;
 rows=DecodeGdtRows(raw.data(),~0u,0xFFFF,256);
 require(rows.size()==256 && rows.back().Slot==255 && rows.back().Status,"maximum count bounds and truncated final slot");
 rows=DecodeGdtRows(raw.data(),256,0xFFFF,2);
 require(rows.size()==2,"actual supplied capacity bounds input");
 require(DecodeGdtRows(nullptr,0,0,0).empty(),"empty input");
 std::cout << "PASS logical GDT descriptor rows and bounds\n";
}
