#include "pch.h"
#include <future>
#include <mutex>
#include <stdexcept>
#define private public
#include "DriverHelper.h"
#undef private
#include "../../NtWarden/DriverHelper.cpp"
void ErrorChecks() {
 DriverHelper::SetLastErrorText(L"original");
 auto text = DriverHelper::GetLastErrorText();
 std::async(std::launch::async, [] { DriverHelper::SetLastErrorText(L"replacement"); }).get();
 if (std::wstring(text) != L"original") throw std::runtime_error("error text consumption must not observe another thread's update");
}

bool SecurityHelper::IsRunningElevated() { return false; }

