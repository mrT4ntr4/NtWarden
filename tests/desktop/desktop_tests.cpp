#include "pch.h"
#include <iostream>
#include <stdexcept>
#include "RegistryData.h"
#include "../../NtWarden/LolDriversDb.cpp"
void LoggerView::AddLog(int, const char*, ...) {}
void DescriptorChecks();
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
void NamespaceChecks();
void SymbolRefreshOverlapChecks();
void ObjectRefreshSortChecks();
void ViewportLifecycleChecks();
int main(int argc, char** argv) {
 if (argc > 1 && std::string(argv[1]) == "viewport-lifecycle") {
  try { ViewportLifecycleChecks(); return 0; }
  catch(const std::exception& error) { std::cerr << error.what() << "\n"; return 1; }
 }
 if (argc > 1 && std::string(argv[1]) == "closure") {
  int failures=0;
  for(auto check : {SymbolRefreshOverlapChecks,ObjectRefreshSortChecks}) {
   try { check(); std::cout << "PASS closure fixture\n"; }
   catch(const std::exception& error) { ++failures; std::cout << "FAIL " << error.what() << "\n"; }
  }
  return failures ? 1 : 0;
 }
 if (argc > 1 && std::string(argv[1]) == "type-contention") {
  try { SymbolLockChecks(); std::cout << "PASS type contention\n"; return 0; }
  catch(const std::exception& error) { std::cout << "FAIL " << error.what() << "\n"; return 1; }
 }
 if (argc > 1 && std::string(argv[1]) == "final-review") {
  int failures=0;
  for (auto check : {ObjectChecks, SymbolChecks, NamespaceChecks, PropertyChecks, SymbolLockChecks}) {
   try { check(); std::cout << "PASS final-review fixture\n"; }
   catch(const std::exception& error) { ++failures; std::cout << "FAIL " << error.what() << "\n"; }
  }
  return failures ? 1 : 0;
 }

 try {
  LolDriversDb::s_hashMap["abc"].Description = "original";
  auto result = LolDriversDb::LookupByHash("ABC");
  LolDriversDb::s_hashMap["abc"].Description = "replaced";
  if (!result || result->Description != "original") throw std::runtime_error("lookup result must own its snapshot across database refresh");
  DescriptorChecks();
  ErrorChecks();
  MemoryChecks();
  LifecycleChecks();
  ViewportLifecycleChecks();
  SymbolChecks();
  SymbolRefreshOverlapChecks();
  RegistryChecks();
  ModuleCacheChecks();
  PropertyChecks();
  ObjectChecks();
  ObjectRefreshSortChecks();
  NamespaceChecks();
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
