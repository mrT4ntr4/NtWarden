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
 view.Refresh();
 if (view._roots.empty()) throw std::runtime_error("registry fixture setup must create hive roots before selection");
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
