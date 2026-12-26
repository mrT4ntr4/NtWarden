#pragma once
#include <cstddef>
// Loading entries are pinned to prevent duplicate submissions after eviction.
template<typename Map,typename Loading,typename Age>
bool ReserveCompletedCacheEntry(Map& entries,size_t capacity,Loading loading,Age age) {
 if(entries.size()<capacity) return true;
 auto oldest=entries.end();
 for(auto it=entries.begin();it!=entries.end();++it) {
  if(loading(it->second)) continue;
  if(oldest==entries.end() || age(it->second)<age(oldest->second)) oldest=it;
 }
 if(oldest==entries.end()) return false;
 entries.erase(oldest); return true;
}
