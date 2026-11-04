#include "pch.h"
#include <iostream>
#include <stdexcept>
#include "RegistryData.h"
#include "../../NtWarden/LolDriversDb.cpp"
void LoggerView::AddLog(int, const char*, ...) {}
void ConnectionChecks();
void DiagnosticChecks();
void ServiceViewChecks();
void ProcessChecks();
void ErrorChecks();
void MemoryChecks();
void LifecycleChecks();
void SymbolChecks();
void RegistryChecks();
void ModuleCacheChecks();
void PropertyChecks();
void ObjectChecks();
void MiniFilterChecks();
void SymbolLockChecks();
int main() {
 try {
  LolDriversDb::s_hashMap["abc"].Description = "original";
  auto result = LolDriversDb::LookupByHash("ABC");
  LolDriversDb::s_hashMap["abc"].Description = "replaced";
  if (!result || result->Description != "original") throw std::runtime_error("lookup result must own its snapshot across database refresh");
  ErrorChecks();
  MemoryChecks();
  LifecycleChecks();
  SymbolChecks();
  RegistryChecks();
  ModuleCacheChecks();
  PropertyChecks();
  ObjectChecks();
  MiniFilterChecks();
  SymbolLockChecks();
  ProcessChecks();
  ServiceViewChecks();
  DiagnosticChecks();
  ConnectionChecks();
  const wchar_t text[] = L"ABhidden";
  if (RegistryData::RegDataToString(REG_SZ, reinterpret_cast<const BYTE*>(text), 4) != L"AB") throw std::runtime_error("registry preview must stop at byte count without NUL");

  std::cout << "desktop ownership checks passed\n";
 } catch (const std::exception& e) { std::cerr << e.what() << "\n"; return 1; }
}
