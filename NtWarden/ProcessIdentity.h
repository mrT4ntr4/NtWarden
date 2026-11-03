#pragma once
#include <Windows.h>
#include <cstdint>
inline bool MatchesProcessIdentity(HANDLE process, int64_t expectedCreateTime) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!expectedCreateTime || !GetProcessTimes(process, &created, &exited, &kernel, &user)) return false;
    return ((uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime) == uint64_t(expectedCreateTime);
}
