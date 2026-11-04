#include "LoggerView.h"
#include "LogBuffer.h"
#include "RenderPolicy.h"
#include "RotatingLogFile.h"
#include <fstream>
#include <filesystem>
#include <shellapi.h>
#include <cstdarg>
#include <algorithm>

namespace {
 LogBuffer Logs;
 ImGuiTextFilter Filter;
 bool AutoScroll=true, ScrollToBottom=false;
 uint64_t SelectionStart=0,SelectionEnd=0;
 const std::string& Directory() {
  static const std::string path=[] { char p[MAX_PATH]{}; ::GetModuleFileNameA(nullptr,p,MAX_PATH); auto slash=strrchr(p,'\\'); if(slash) *slash=0; return std::string(p); }(); return path;
 }
 std::string Path(int type=-1) { return Directory()+(type<0 ? "\\NtWarden.log" : type==0 ? "\\NtWarden.user.log" : "\\NtWarden.kernel-driver.log"); }
 void WriteBatch(const std::string& path,const std::vector<LogBuffer::Entry>& batch,int type,bool truncate=false) {
  std::string bytes;
  for(const auto& entry:batch) if(type<0 || entry.Type==type) { bytes+=entry.Text; bytes+="\r\n"; }
  if(!AppendRotatingLog(path,bytes,truncate)) ::OutputDebugStringA("NtWarden: log file write unavailable\n");
 }
 void Rewrite() {
  std::vector<LogBuffer::Entry> batch(Logs.History().begin(),Logs.History().end());
  WriteBatch(Path(),batch,-1,true); WriteBatch(Path(0),batch,0,true); WriteBatch(Path(1),batch,1,true);
 }
 std::string CopyRows(const std::vector<size_t>& rows,bool selected) {
  std::string text;
  for(auto row:rows) {
   auto& entry=Logs.History()[row];
   if(selected && (entry.Sequence<(std::min)(SelectionStart,SelectionEnd) || entry.Sequence>(std::max)(SelectionStart,SelectionEnd))) continue;
   text+=entry.Text; text+="\r\n";
  }
  return text;
 }
}
void LoggerView::AddLog(int type,const char* fmt,...) {
 va_list args; va_start(args,fmt); va_list copy; va_copy(copy,args);
 const int length=vsnprintf(nullptr,0,fmt,copy); va_end(copy);
 if(length<0) { va_end(args); return; }
 std::string text(static_cast<size_t>(length)+1,'\0'); vsnprintf(text.data(),text.size(),fmt,args); va_end(args); text.resize(length);
 time_t time=std::time(nullptr); tm local{}; localtime_s(&local,&time); char stamp[32]{}; strftime(stamp,sizeof(stamp),"[%H:%M:%S]",&local);
 Logs.Push(type,std::string(stamp)+(type==0 ? " [user] " : " [kernel-driver] ")+text); WakeUi();
}
void LoggerView::PollPending() {
 auto batch=Logs.Drain();
 if(batch.empty()) return;
 WriteBatch(Path(),batch,-1); WriteBatch(Path(0),batch,0); WriteBatch(Path(1),batch,1);
 ScrollToBottom=true;
 if(!Logs.History().empty() && SelectionStart<Logs.History().front().Sequence) SelectionStart=SelectionEnd=0;
 static uint64_t reported=0;
 auto dropped=Logs.Dropped();
 if(dropped!=reported) { auto count=dropped-reported; reported=dropped; AddLog(UserModeLog,"Log backlog full: dropped %llu older pending messages",static_cast<unsigned long long>(count)); }
}
void LoggerView::Shutdown() { PollPending(); PollPending(); }
void LoggerView::ClearLog(int type) { PollPending(); Logs.Clear(type); SelectionStart=SelectionEnd=0; Rewrite(); }
void LoggerView::RenderLogWindow() {
 PollPending();
 static int type=0;
 const char* types[]={"All Logs","User Mode Logs","Kernel Driver Logs"};
 ImGui::SetNextItemWidth(160); ImGui::Combo("##LogType",&type,types,3);
 ImGui::SameLine(); if(ImGui::Button("Open Log")) ::ShellExecuteA(nullptr,"open",Path().c_str(),nullptr,nullptr,SW_SHOWNORMAL);
 ImGui::SameLine(); if(ImGui::Button("Folder")) ::ShellExecuteA(nullptr,"open",Directory().c_str(),nullptr,nullptr,SW_SHOWNORMAL);
 ImGui::SameLine(); if(ImGui::Button("Clear UI")) ClearLog(type-1);
 ImGui::SameLine(); ImGui::Checkbox("AutoScroll",&AutoScroll);
 ImGui::SameLine(); Filter.Draw("Filter",180);
 ImGui::TextDisabled("%s",Path().c_str());
 static std::vector<size_t> rows;
 static uint64_t revision=~uint64_t{}; static int oldType=-1; static std::string oldFilter;
 if(revision!=Logs.Revision() || oldType!=type || oldFilter!=Filter.InputBuf) {
  rows.clear(); auto& history=Logs.History();
  for(size_t i=0;i<history.size();++i) if((type==0 || history[i].Type==type-1) && Filter.PassFilter(history[i].Text.c_str())) rows.push_back(i);
  revision=Logs.Revision(); oldType=type; oldFilter=Filter.InputBuf;
 }
 const bool visible=ImGui::BeginChild("##ScrollingRegion",ImVec2(0,0),false);
 if(visible) {
  const float height=ImGui::GetTextLineHeightWithSpacing();
  ImGuiListClipper clipper; clipper.Begin(static_cast<int>(rows.size()),height);
  while(clipper.Step()) for(int i=clipper.DisplayStart;i<clipper.DisplayEnd;++i) {
   const auto& entry=Logs.History()[rows[i]];
   bool selected=SelectionStart && entry.Sequence>=(std::min)(SelectionStart,SelectionEnd) && entry.Sequence<=(std::max)(SelectionStart,SelectionEnd);
   ImGui::PushID(i); const auto position=ImGui::GetCursorScreenPos();
   if(ImGui::Selectable("##entry",selected,ImGuiSelectableFlags_None,ImVec2(0,ImGui::GetTextLineHeight()))) {
    if(!ImGui::GetIO().KeyShift || !SelectionStart) SelectionStart=entry.Sequence;
    SelectionEnd=entry.Sequence;
   }
   if(ImGui::IsItemClicked(ImGuiMouseButton_Right) && !selected) SelectionStart=SelectionEnd=entry.Sequence;
   std::string line=entry.Text; std::replace(line.begin(),line.end(),'\n',' '); std::replace(line.begin(),line.end(),'\r',' ');
   auto right=ImGui::GetItemRectMax(); ImVec4 clip(position.x,position.y,right.x,right.y);
   const auto& background=ImGui::GetStyle().Colors[ImGuiCol_WindowBg];
   const bool light=background.x*.299f+background.y*.587f+background.z*.114f>.5f;
   const ImVec4 color=entry.Type==KernelDriverLog ? (light ? ImVec4(.65f,.42f,0,1) : ImVec4(1,.78f,.28f,1)) : (light ? ImVec4(.08f,.38f,.72f,1) : ImVec4(.5f,.82f,1,1));
   ImGui::GetWindowDrawList()->AddText(nullptr,0,position,ImGui::GetColorU32(color),line.c_str(),nullptr,0,&clip);
   if(ImGui::IsItemHovered()) { ImGui::BeginTooltip(); ImGui::PushTextWrapPos(ImGui::GetFontSize()*70); ImGui::TextUnformatted(entry.Text.c_str()); ImGui::PopTextWrapPos(); ImGui::EndTooltip(); }
   if(ImGui::BeginPopupContextItem()) {
    if(ImGui::MenuItem("Copy Message")) ImGui::SetClipboardText(entry.Text.c_str());
    if(ImGui::MenuItem("Copy Selected")) ImGui::SetClipboardText(CopyRows(rows,true).c_str());
    if(ImGui::MenuItem("Copy Visible")) ImGui::SetClipboardText(CopyRows(rows,false).c_str());
    ImGui::EndPopup();
   }
   ImGui::PopID();
  }
  if(ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) && ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_C)) ImGui::SetClipboardText(CopyRows(rows,SelectionStart!=0).c_str());
  if(AutoScroll && ScrollToBottom) ImGui::SetScrollHereY(1);
  ScrollToBottom=false;
 }
 ImGui::EndChild();
}
