#include "pch.h"
#include <stdexcept>
#include <future>
#include <deque>
#define private public
#include "RegistryView.h"
#undef private
#include "../../NtWarden/RegistryView.cpp"
ID3D11Device* g_pd3dDevice = nullptr;

std::vector<RegistryKeyNet> RemoteClient::EnumRegistrySubKeys(const std::wstring&) { return {}; }
std::vector<RegistryValueNet> RemoteClient::EnumRegistryValues(const std::wstring&) { return {}; }
void RegistryChecks() {
 RegistryView view;
 // Exercise the actual queued-path storage without pumping/native enumeration.
 for(int i=0;i<40;++i) {
  RegistryView::RegistryNode node; node.FullPath=L"fixture\\"+std::to_wstring(i);
  view.QueueRequest(node,false);
 }
 if(view._requests.size()!=32 || view._requests.front().Path!=L"fixture\\8" || view._requests.back().Path!=L"fixture\\39")
  throw std::runtime_error("registry queue must cap32 and evict oldest queued path");
 RegistryView::RegistryNode duplicate; duplicate.FullPath=L"fixture\\39";
 view.QueueRequest(duplicate,false);
 if(view._requests.size()!=32 || view._requests.front().Path!=L"fixture\\8") throw std::runtime_error("registry duplicate must not consume capacity or evict");
 view._activePath=L"active"; duplicate.FullPath=L"active"; view.QueueRequest(duplicate,false);
 if(view._requests.size()!=32 || view._requests.back().Path==L"active") throw std::runtime_error("registry active path must deduplicate");
 view._requests.clear(); view._activePath.clear();
 view.Refresh();
 if (view._roots.empty()) throw std::runtime_error("registry fixture setup must create hive roots before selection");
 // Complete an ancestor refresh while a child is queuing during traversal.
 // Compare ownership only: the failing baseline may retire the child, so never
 // dereference it after QueueRequest until the ownership assertion passes.
 for(int i=0;i<4 && (view._refreshFuture.valid() || !view._requests.empty());++i) { if(view._refreshFuture.valid()) view._refreshFuture.wait(); view.PollAsyncResults(); }
 if(view._refreshFuture.valid() || !view._requests.empty()) throw std::runtime_error("registry fixture must drain setup before ancestor case");
 auto& root=*view._roots.front();
 auto child=std::make_unique<RegistryView::RegistryNode>(); child->Name=L"child"; child->FullPath=root.FullPath+L"\\child";
 auto* originalChild=child.get(); root.Children.push_back(std::move(child)); view._selectedNode=originalChild;
 RegistryView::Snapshot replacement; replacement.Node.FullPath=root.FullPath;
 auto nextChild=std::make_unique<RegistryView::RegistryNode>(); nextChild->Name=L"child"; nextChild->FullPath=originalChild->FullPath;
 auto* publishedChild=nextChild.get(); replacement.Node.Children.push_back(std::move(nextChild));
 std::promise<TargetResult<RegistryView::Snapshot>> ancestor; view._refreshFuture=ancestor.get_future();
 ancestor.set_value({TargetToken::Capture(),std::move(replacement),true});
 view.QueueRequest(*originalChild,false);
 if(root.Children.size()!=1 || root.Children.front().get()!=originalChild) throw std::runtime_error("queuing a child must not publish ready ancestor completion during traversal");
 view.PollAsyncResults();
 if(root.Children.front().get()!=publishedChild || view._selectedNode!=publishedChild) throw std::runtime_error("safe registry pump must replace ancestor children and rebind selection");
 if(view._refreshFuture.valid()) { view._refreshFuture.wait(); view.PollAsyncResults(); }
 view._values.emplace_back(); view._values.back().Name = L"old hive value";
 view.SelectNode(view._roots.back().get());
 if (!view._values.empty()) throw std::runtime_error("failed registry selection query must not display another key's values");
 view._values.emplace_back(); view._selectedValueIndex = view._editingValueIndex = 0;
 view._openEditPopup = view._keyWritable = true;
 strcpy_s(view._editBuffer, "old target"); view.ResetForTargetChange();
 if (view._selectedNode || !view._roots.empty() || !view._values.empty() || view._selectedValueIndex != -1 ||
     view._editingValueIndex != -1 || view._openEditPopup || view._keyWritable || view._editBuffer[0])
  throw std::runtime_error("target reset must clear registry tree, selection, cached values and edit state");
}
