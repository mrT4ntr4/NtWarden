#pragma once
#include <deque>
#include <vector>
#include <string>
#include <mutex>
#include <algorithm>
#include <cstdint>

class LogBuffer {
public:
 struct Entry { uint64_t Sequence; int Type; std::string Text; };
 static constexpr size_t HistoryLimit=10000, BacklogLimit=2048;
 void Push(int type,std::string text) {
  std::lock_guard lock(_mutex);
  if(_pending.size()==BacklogLimit) { _pending.pop_front(); ++_dropped; }
  _pending.push_back({++_sequence,type,std::move(text)});
 }
 size_t Pending() const { std::lock_guard lock(_mutex); return _pending.size(); }
 uint64_t Dropped() const { std::lock_guard lock(_mutex); return _dropped; }
 // Drain/history/clear belong exclusively to the UI thread.
 std::vector<Entry> Drain() {
  std::deque<Entry> pending;
  { std::lock_guard lock(_mutex); pending.swap(_pending); }
  std::vector<Entry> batch; batch.reserve(pending.size());
  for(auto& entry:pending) { _history.push_back(entry); batch.push_back(std::move(entry)); }
  while(_history.size()>HistoryLimit) _history.pop_front();
  if(!batch.empty()) ++_revision;
  return batch;
 }
 const std::deque<Entry>& History() const { return _history; }
 uint64_t Revision() const { return _revision; }
 void Clear(int type=-1) {
  std::erase_if(_history,[=](const auto& entry){return type<0 || entry.Type==type;}); ++_revision;
 }
private:
 mutable std::mutex _mutex;
 std::deque<Entry> _pending, _history;
 uint64_t _sequence=0,_dropped=0,_revision=0;
};
