#include "pch.h"
#include <future>
#include <stdexcept>
#define private public
#include "ServicesView.h"
#undef private
#include "../../NtWarden/ServicesView.cpp"
std::vector<ServiceInfoNet> RemoteClient::GetServices() { return {}; }
void ServiceViewChecks() {
 ServicesView view; view._services.push_back(std::make_shared<WinSys::ServiceInfo>());
 std::promise<TargetResult<ServicesView::LocalSnapshot>> fail; view._localFuture=fail.get_future(); fail.set_value({TargetToken::Capture(),{},false}); view.PollAsyncResults();
 if(view._services.size()!=1) throw std::runtime_error("failed service collection preserves UI snapshot");
 std::promise<TargetResult<ServicesView::LocalSnapshot>> empty; view._localFuture=empty.get_future(); empty.set_value({TargetToken::Capture(),{},true}); view.PollAsyncResults();
 if(!view._services.empty()) throw std::runtime_error("successful empty service collection clears UI snapshot");
}
