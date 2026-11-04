#pragma once
#include <filesystem>
#include <fstream>
#include <string_view>
#include <algorithm>

// Serialized caller owns ordering (Logger's UI drain/clear/shutdown path).
inline bool AppendRotatingLog(const std::filesystem::path& path,std::string_view bytes,bool truncate=false) {
 constexpr uintmax_t limit=4*1024*1024;
 std::error_code error;
 auto size=truncate ? 0 : std::filesystem::file_size(path,error);
 if(error) size=0;
 std::ofstream output(path,std::ios::binary | (truncate ? std::ios::trunc : std::ios::app));
 if(!output) return false;
 while(!bytes.empty()) {
  if(size>=limit) {
   output.close();
   auto backup=path; backup+=L".1";
   error.clear(); std::filesystem::remove(backup,error); if(error) return false;
   std::filesystem::rename(path,backup,error); if(error) return false;
   output.open(path,std::ios::binary | std::ios::trunc); if(!output) return false;
   size=0;
  }
  auto count=static_cast<size_t>((std::min)(limit-size,static_cast<uintmax_t>(bytes.size())));
  output.write(bytes.data(),static_cast<std::streamsize>(count)); if(!output) return false;
  bytes.remove_prefix(count); size+=count;
 }
 output.flush(); return static_cast<bool>(output);
}
