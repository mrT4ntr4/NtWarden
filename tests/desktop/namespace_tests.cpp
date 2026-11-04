#include "pch.h"
#include <future>
#include <winternl.h>
#include <stdexcept>
#define private public
#include "ObjectManagerView.h"
#undef private
static int namespaceMode;
extern "C" NTSTATUS NTAPI FixtureNamespaceOpen(PHANDLE handle, ACCESS_MASK, POBJECT_ATTRIBUTES attributes) {
 if(namespaceMode==1 || (namespaceMode==4 && attributes->ObjectName->Length>sizeof(WCHAR))) return STATUS_ACCESS_DENIED;
 *handle=CreateEventW(nullptr,FALSE,FALSE,nullptr); return STATUS_SUCCESS;
}
extern "C" NTSTATUS NTAPI FixtureNamespaceQuery(HANDLE,PVOID buffer,ULONG size,BOOLEAN,BOOLEAN,PULONG context,PULONG returned) {
 if(namespaceMode==3 || *context) return namespaceMode==2 ? STATUS_ACCESS_DENIED : STATUS_NO_MORE_ENTRIES;
 ++*context; memset(buffer,0,size);
 struct Entry { UNICODE_STRING Name,Type; };
 static wchar_t name[]=L"fixture",type[]=L"Event",directory[]=L"Directory";
 auto entry=static_cast<Entry*>(buffer);
 RtlInitUnicodeString(&entry->Name,name); RtlInitUnicodeString(&entry->Type,namespaceMode==4 ? directory : type);
 *returned=sizeof(Entry)*2; return STATUS_MORE_ENTRIES;
}
#undef NTSYSAPI
#define NTSYSAPI
#define NtOpenDirectoryObject FixtureNamespaceOpen
#define NtQueryDirectoryObject FixtureNamespaceQuery
#include "../../NtWarden/ObjectManagerView.cpp"
#undef NtOpenDirectoryObject
#undef NtQueryDirectoryObject
void SetDesktopRemoteMode(bool);
std::vector<ObjectEntryNet> RemoteClient::GetObjDirectory(const std::string&) { return {}; }
void NamespaceChecks() {
 SetDesktopRemoteMode(false);
 ObjectManagerView view;
 auto refresh=[&] { view.Refresh(); view._refreshFuture.wait(); view.PollAsyncResults(); };
 namespaceMode=0; refresh();
 bool initial=view._root && view._root->Objects.size()==1;
 bool retained=initial;
 for(int mode : {1,2,4}) { namespaceMode=mode; refresh(); retained=retained && view._root && view._root->Objects.size()==1 && view._root->Objects[0].TypeName==L"Event"; }
 namespaceMode=3; refresh(); bool empty=view._root && view._root->Objects.empty();
 SetDesktopRemoteMode(true);
 if(!initial || !retained || !empty) throw std::runtime_error("namespace actual native failure must retain complete tree; valid empty must clear");
}
