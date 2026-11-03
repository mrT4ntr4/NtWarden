#include "pch.h"
#include <stdexcept>
#include <future>
#include <mutex>
#define private public
#include "MemoryView.h"
#undef private
#define DriverHelper FixtureDriverHelper
#include "../../NtWarden/MemoryView.cpp"
#undef DriverHelper
static int localReads;
static bool remoteMode = true;
static uint64_t epoch = 1;
static bool requestSucceeded;
void AdvanceDesktopEpoch() { ++epoch; }
void SetDesktopRequestSuccess(bool value) { requestSucceeded = value; }
bool RemoteClient::IsConnected() { return false; }
bool RemoteClient::IsRemoteMode() { return remoteMode; }
uint64_t RemoteClient::GetSessionGeneration() { return epoch; }
bool RemoteClient::LastRequestSucceeded() { return requestSucceeded; }
bool RemoteClient::MemoryRead(const MEMORY_READ_REQUEST&, MEMORY_READ_RESULT&) { return false; }
bool RemoteClient::MemoryWrite(const MEMORY_WRITE_REQUEST&, MEMORY_WRITE_RESULT&, uint64_t) { return false; }
bool FixtureDriverHelper::MemoryRead(const MEMORY_READ_REQUEST&, MEMORY_READ_RESULT&) { ++localReads; return false; }
bool FixtureDriverHelper::MemoryWrite(const MEMORY_WRITE_REQUEST&, MEMORY_WRITE_RESULT&) { return false; }
const wchar_t* FixtureDriverHelper::GetLastErrorText() { return L"fixture"; }
std::string Utils::WideToUtf8(const wchar_t*) { return "fixture"; }
void MemoryChecks() {
 MemoryView view;
 view.ReadMemory();
 if (localReads) throw std::runtime_error("failed remote session must never route memory reads locally");
 view._hasReadRequest = view._hasReadResult = true;
 strcpy_s(view._writeHex, "AB");
 view.ResetForTargetChange();
 if (view._hasReadRequest || view._hasReadResult || view._addressText[0] || view._writeHex[0])
  throw std::runtime_error("target reset must clear memory address, write input and read data");
}

