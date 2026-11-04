#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "IrpDispatchView.h"
#include "KernelHooksView.h"
#include "NdisView.h"
#undef private
#include "../../NtWarden/IrpDispatchView.cpp"
#include "../../NtWarden/KernelHooksView.cpp"
#include "../../NtWarden/NdisView.cpp"

void AdvanceDesktopEpoch();
void SetDesktopRequestSuccess(bool);
std::vector<AdapterInfoNet> RemoteClient::GetAdapters() { return {}; }
std::vector<KERNEL_MODULE_ENTRY> RemoteClient::GetModuleSnapshot() { return {}; }
unsigned long long* RemoteClient::GetSSDT() { return nullptr; }
bool RemoteClient::GetIrpDispatch(const std::string&, IRP_DISPATCH_RESULT&) { return false; }
std::vector<NtdllFunctionNet> RemoteClient::GetNtdllFunctions() { return {}; }

template<class T> static std::future<T> Ready(T value) {
 std::promise<T> promise; promise.set_value(std::move(value)); return promise.get_future();
}
void LifecycleChecks() {
 NdisView adapters;
 adapters._adapters.emplace_back();
 adapters.RefreshNow();
 adapters._refreshFuture.wait(); adapters.PollAsyncResults();
 if (adapters._adapters.size() != 1) throw std::runtime_error("failed remote refresh must retain cached adapter rows");
 SetDesktopRequestSuccess(true); adapters.RefreshNow(); adapters._refreshFuture.wait(); adapters.PollAsyncResults();
 if (!adapters._adapters.empty()) throw std::runtime_error("successful empty adapter response must replace old rows");
 SetDesktopRequestSuccess(true);
 std::promise<TargetResult<NdisView::Snapshot>> delayed;
 auto previousTarget=TargetToken::Capture(); adapters._refreshFuture=delayed.get_future();
 AdvanceDesktopEpoch(); adapters.ResetForTargetChange(); adapters.RefreshNow();
 if(!adapters._refreshRequested || !adapters._refreshFuture.valid()) throw std::runtime_error("new target initial refresh must queue behind retained old work");
 delayed.set_value({previousTarget,{},true}); adapters.PollAsyncResults();
 if(!adapters._refreshFuture.valid() || adapters._refreshRequested) throw std::runtime_error("hidden old completion must launch one queued newest-target fetch");
 adapters._refreshFuture.wait(); adapters.PollAsyncResults();
 if(adapters._refreshFuture.valid() || !adapters._adapters.empty()) throw std::runtime_error("new target queued initial result must drain");
 SetDesktopRequestSuccess(false);

 IrpDispatchView irp;
 irp._entries.emplace_back(); irp._queried = true;
 auto old = TargetToken::Capture();
 irp._loading = true;
 irp._queryFuture = Ready(TargetResult<std::vector<IrpDispatchView::IrpEntry>>{old, {{}}, true});
 AdvanceDesktopEpoch(); irp.ResetForTargetChange(); irp.PollAsyncResults();
 if (irp._loading || irp._queryFuture.valid() || !irp._entries.empty() || irp._queried || irp._driverNameBuf[0])
  throw std::runtime_error("target reset must clear IRP selection and hidden polling must discard old results");
 std::promise<TargetResult<std::vector<IrpDispatchView::IrpEntry>>> failure;
 irp._loading = true; irp._queryFuture = failure.get_future();
 failure.set_exception(std::make_exception_ptr(std::runtime_error("query failure")));
 irp.PollAsyncResults();
 if (irp._loading || irp._queryFuture.valid()) throw std::runtime_error("exceptional IRP query must drain without leaving loading set");

 KernelHooksView hooks;
 hooks._entries.emplace_back(); hooks._loaded = true; hooks._loading = true;
 hooks._scanFuture = Ready(TargetResult<KernelHooksView::ScanResult>{TargetToken::Capture(), {}, false});
 hooks.PollAsyncResults();
 if (!hooks._loaded || hooks._entries.size() != 1 || hooks._loading)
  throw std::runtime_error("failed hook refresh must retain previous snapshot while draining hidden work");
 hooks._loading = true;
 hooks._scanFuture = Ready(TargetResult<KernelHooksView::ScanResult>{TargetToken::Capture(), {}, true});
 hooks.PollAsyncResults();
 if (!hooks._entries.empty() || !hooks._loaded) throw std::runtime_error("successful empty hook snapshot must publish");
}
