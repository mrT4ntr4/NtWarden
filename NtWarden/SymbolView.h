#pragma once

#include "SymbolHelper.h"
#include "WindowsVersionDetector.h"

#include <memory>
#include <vector>
#include <unordered_map>
#include <future>
#include "TargetToken.h"
#include <mutex>

enum class SymbolScope {
	Kernel,
	User,
};

class SymbolView {
public:
	SymbolView();
	~SymbolView();
	void PollAsyncResults();
	void ResetForTargetChange();
	void BuildWindow(SymbolScope scope);
	void RefreshNow(SymbolScope scope);

private:
	void RefreshModules(SymbolScope scope);
	void StartModuleRefresh();
	void StartTypeInspection();
	void LoadSymbolsAsync(int moduleIndex);
	void BuildModulePane();
	void BuildSymbolsPane();
	void BuildSymbolsTable(SymbolTag filterTag, bool typesOnly);
	void BuildTypeBrowser();
	bool MatchesFilter(const std::wstring& name) const;
	void EnsureScope(SymbolScope scope);
	void SelectType(const std::wstring& typeName);

private:
	WindowsBuildInfo _buildInfo;
	std::shared_ptr<SymbolHelper> _symbolHelper;
	SymbolScope _activeScope{ SymbolScope::Kernel };

	std::vector<LoadedModuleInfo> _modules;
	int _selectedModuleIndex{ -1 };
	bool _modulesEnumerated{ false };

	std::unordered_map<int, std::vector<SymbolEntry>> _moduleSymbols;
	std::unordered_map<int, std::vector<SymbolEntry>> _moduleTypes;
	std::unordered_map<int, std::unordered_map<std::wstring, std::vector<TypeMemberEntry>>> _typeMembers;
	std::wstring _selectedTypeName;
	ULONG _selectedTypeSize{ 0 };
	float _typeListHeight{ 260.0f };
	char _filter[128]{};
	char _memberFilter[128]{};

	struct LoadResult {
		std::shared_ptr<SymbolHelper> Helper;
		LoadedModuleInfo Module;
		std::vector<SymbolEntry> Symbols, Types;
		TargetToken Target;
		uint64_t Revision{};
		int Index{};
	};
	struct ModuleResult {
		TargetToken Target;
		uint64_t Revision{};
		SymbolScope Scope{};
		std::vector<LoadedModuleInfo> Modules;
		bool Succeeded{};
	};
	static ModuleResult CollectModules(TargetToken target, uint64_t revision, SymbolScope scope);
	struct TypeResult {
		TargetToken Target;
		uint64_t Revision{}, Selection{};
		int Index{};
		std::wstring Name;
		ULONG Size{};
		std::vector<TypeMemberEntry> Members;
	};
	std::future<ModuleResult> _moduleFuture;
	std::future<TypeResult> _typeFuture;
	std::unordered_map<int, std::unordered_map<std::wstring, ULONG>> _typeSizes;
	bool _moduleRefreshRequested{}, _typeInspectionRequested{};
	uint64_t _typeSelection{};
	uint64_t _revision{};
	std::future<LoadResult> _loadFuture;
	std::mutex _mutex;
};
