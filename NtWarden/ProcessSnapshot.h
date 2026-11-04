#pragma once
#include "ProcessInfo.h"
#include "ThreadInfo.h"
#include <unordered_map>
#include <memory>
#include <vector>

using ProcessRecords = std::vector<std::shared_ptr<WinSys::ProcessInfo>>;
inline ProcessRecords CopyProcessRecords(const ProcessRecords& records) {
 ProcessRecords result; result.reserve(records.size());
 for(const auto& record:records) {
  auto copy=std::make_shared<WinSys::ProcessInfo>(*record);
  copy->ClearThreads();
  for(const auto& thread:record->GetThreads()) copy->AddThread(std::make_shared<WinSys::ThreadInfo>(*thread));
  result.push_back(std::move(copy));
 }
 return result;
}
// UI-thread-only reconciliation. Workers only return CopyProcessRecords results.
struct ProcessPublication {
 ProcessRecords Current, Added, Removed;
 void Apply(ProcessRecords records) {
  std::unordered_map<WinSys::ProcessOrThreadKey,std::shared_ptr<WinSys::ProcessInfo>> prior;
  for(auto& record:Current) prior.emplace(record->Key,record);
  Added.clear(); Removed.clear();
  for(auto& record:records) {
   if(auto it=prior.find(record->Key);it!=prior.end()) {
    *it->second=*record; record=it->second; prior.erase(it);
   } else Added.push_back(record);
  }
  for(auto& [key,record]:prior) Removed.push_back(std::move(record));
  Current=std::move(records);
 }
};
