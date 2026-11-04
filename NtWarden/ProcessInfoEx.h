#pragma once

#include "imgui.h"
#include <atlbase.h>
#include <ProcessInfo.h>
#include <d3d11_1.h>
#include <memory>


enum class ProcessAttributes {
	NotComputed = -1,
	None = 0,
	Protected = 1,
	InJob = 2,
	Service = 4,
	Managed = 8,
	Secure = 0x10,
	Immersive = 0x20,
};
DEFINE_ENUM_FLAG_OPERATORS(ProcessAttributes);

class ProcessInfoEx {
public:
	enum class IconLoadState {
		NotRequested,
		Loading,
		Ready,
		Failed,
	};

	ProcessInfoEx(WinSys::ProcessInfo* pi) : _pi(std::make_shared<WinSys::ProcessInfo>(*pi)) {}

	bool IsNew() const {
		return _isNew;
	}

	bool IsTerminated() const {
		return _isTerminated;
	}

	std::pair<ImVec4, ImVec4> GetColors() const;
	ProcessAttributes GetAttributes() const;
	const std::wstring& UserName() const;

	bool Update();
	void New(uint32_t ms);
	void Term(uint32_t ms);
	const std::wstring& GetExecutablePath() const;
	ID3D11ShaderResourceView* Icon(bool allowCreate = true) const;
	IconLoadState GetIconLoadState() const {
		return _iconState;
	}

	void Rebind(std::shared_ptr<const WinSys::ProcessInfo> process) { _pi=std::move(process); }
	void SetParentIsServices(bool value) { _parentIsServices=value; }
	static void ShutdownWorkersAndIcons();
	static void InvalidateIconCache();
	void ResetMetadata();
	struct GeneralDetails {
		bool Available=false,Elevated=false,Wow64=false,Managed=false,Immersive=false;
		std::wstring CommandLine;
		int Integrity=0,Priority=0,MemoryPriority=0,IoPriority=0;
		unsigned char Protection=0;
	};
	const GeneralDetails* Details() const;
	bool Filtered{ false };

	struct IconTaskState;

private:
	struct MetadataTaskState;
	struct GeneralTaskState;
	mutable std::shared_ptr<GeneralTaskState> _generalTask;

	void StartMetadataLoad(bool parentIsServices) const;
	void ConsumeMetadataResult() const;

	mutable CComPtr<ID3D11ShaderResourceView> m_spIcon;
	mutable std::shared_ptr<IconTaskState> _iconFallbackTask;
	mutable std::shared_ptr<MetadataTaskState> _metadataTask;
	DWORD64 _expiryTime;
	std::shared_ptr<const WinSys::ProcessInfo> _pi;
	mutable std::wstring _executablePath;
	mutable ProcessAttributes _attributes = ProcessAttributes::NotComputed;
	mutable std::wstring _username;
	mutable IconLoadState _iconState = IconLoadState::NotRequested;
	bool _parentIsServices{false};
	mutable bool _metadataComplete{false};
	bool _isNew : 1 = false, _isTerminated : 1 = false;
};

