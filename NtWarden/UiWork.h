#pragma once
#include "RenderPolicy.h"
#include <thread>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <unordered_set>
#include <functional>
#include <vector>
#include <string>

// Only metadata/icon jobs share this small, owned queue. View refreshes keep
// their existing one-future ownership and target-publication contracts.
class UiWorkQueue {
public:
 UiWorkQueue(size_t workers=2,size_t capacity=256) : _capacity(capacity) {
  for(size_t i=0;i<workers;++i) _workers.emplace_back([this]{ Run(); });
 }
 ~UiWorkQueue() { Shutdown(); }
 UiWorkQueue(const UiWorkQueue&)=delete;
 bool Submit(std::wstring key,std::function<void()> work) {
  std::lock_guard lock(_mutex);
  if(_stopping || _queue.size()>=_capacity || !_keys.insert(key).second) return false;
  _queue.push_back({std::move(key),std::move(work)}); _ready.notify_one(); return true;
 }
 size_t Pending() { std::lock_guard lock(_mutex); return _queue.size(); }
 void Shutdown() {
  { std::lock_guard lock(_mutex); _stopping=true; } _ready.notify_all();
  for(auto& worker:_workers) if(worker.joinable()) worker.join();
 }
private:
 void Run() {
  for(;;) {
   std::pair<std::wstring,std::function<void()>> job;
   { std::unique_lock lock(_mutex); _ready.wait(lock,[&]{return _stopping || !_queue.empty();});
    if(_queue.empty()) return; job=std::move(_queue.front()); _queue.pop_front(); }
   try { job.second(); } catch(...) { /* task-specific result remains unavailable */ }
   { std::lock_guard lock(_mutex); _keys.erase(job.first); } WakeUi();
  }
 }
 std::mutex _mutex;
 std::condition_variable _ready;
 std::deque<std::pair<std::wstring,std::function<void()>>> _queue;
 std::unordered_set<std::wstring> _keys;
 std::vector<std::thread> _workers;
 size_t _capacity;
 bool _stopping=false;
};
inline UiWorkQueue& MetadataWorkers() { static UiWorkQueue queue; return queue; }
