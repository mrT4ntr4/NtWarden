#pragma once
#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

// All offsets from disk and remote images are untrusted. Keep the checked PE
// boundary shared by the hook, stomping and syscall-stub scanners.
namespace AnalysisPe {
inline bool Range(size_t size, size_t offset, size_t count) {
    return offset <= size && count <= size - offset;
}
struct Image {
    bool Is64{};
    DWORD Size{}, Headers{};
    ULONGLONG PreferredBase{};
    IMAGE_DATA_DIRECTORY Directories[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};
    std::vector<IMAGE_SECTION_HEADER> Sections;
};
template<typename T> inline bool Read(const BYTE* data, size_t size, size_t offset, T& out) {
    if (!data || !Range(size, offset, sizeof(T))) return false;
    memcpy(&out, data + offset, sizeof(T)); return true;
}
inline bool Parse(const BYTE* data, size_t size, Image& out, bool file = false) {
    out = {};
    IMAGE_DOS_HEADER dos{}; DWORD signature{}; IMAGE_FILE_HEADER fh{};
    if (!Read(data, size, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < sizeof(dos)) return false;
    size_t nt = static_cast<size_t>(dos.e_lfanew);
    if (!Read(data, size, nt, signature) || signature != IMAGE_NT_SIGNATURE ||
        !Read(data, size, nt + sizeof(DWORD), fh)) return false;
    size_t optional = nt + sizeof(DWORD) + sizeof(fh);
    WORD magic{};
    if (!Range(size, optional, fh.SizeOfOptionalHeader) || !Read(data, size, optional, magic)) return false;
    DWORD directories{};
    size_t directoryOffset{};
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) ||
            !Range(size, optional, offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory))) return false;
        memcpy(&oh, data + optional, offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory));
        out.Is64 = true; out.Size = oh.SizeOfImage; out.Headers = oh.SizeOfHeaders;
        out.PreferredBase = oh.ImageBase; directories = oh.NumberOfRvaAndSizes;
        directoryOffset = offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 oh{};
        if (fh.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) ||
            !Range(size, optional, offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory))) return false;
        memcpy(&oh, data + optional, offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory));
        out.Size = oh.SizeOfImage; out.Headers = oh.SizeOfHeaders;
        out.PreferredBase = oh.ImageBase; directories = oh.NumberOfRvaAndSizes;
        directoryOffset = offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
    } else return false;
    if (directories > IMAGE_NUMBEROF_DIRECTORY_ENTRIES ||
        directories * sizeof(IMAGE_DATA_DIRECTORY) > fh.SizeOfOptionalHeader - directoryOffset) return false;
    memcpy(out.Directories, data + optional + directoryOffset, directories * sizeof(IMAGE_DATA_DIRECTORY));
    // Bound allocations and reject partial images instead of fabricating zero bytes.
    if (!out.Size || out.Size > 256 * 1024 * 1024 || !out.Headers || out.Headers > out.Size ||
        !Range(size, 0, out.Headers)) return false;
    size_t sections = optional + fh.SizeOfOptionalHeader;
    size_t sectionBytes = size_t(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (!Range(size, sections, sectionBytes) || !Range(out.Headers, sections, sectionBytes)) return false;
    out.Sections.resize(fh.NumberOfSections);
    if (sectionBytes) memcpy(out.Sections.data(), data + sections, sectionBytes);
    for (auto& s : out.Sections) {
        auto span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
        if (!Range(out.Size, s.VirtualAddress, span) ||
            (file && s.SizeOfRawData && !Range(size, s.PointerToRawData, s.SizeOfRawData))) return false;
    }
    for (size_t i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++i) {
        auto& d = out.Directories[i];
        if (i == IMAGE_DIRECTORY_ENTRY_SECURITY && !file) continue; // certificates use file offsets, never mapped RVAs
        if (d.Size && !Range(i == IMAGE_DIRECTORY_ENTRY_SECURITY ? size : out.Size, d.VirtualAddress, d.Size)) return false;
    }
    return file || size >= out.Size;
}
inline bool Executable(const Image& image, DWORD rva) {
    for (auto& s : image.Sections) {
        size_t span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
        if (rva >= s.VirtualAddress && size_t(rva - s.VirtualAddress) < span)
            return (s.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    }
    return false;
}
inline const char* String(const BYTE* data, size_t size, size_t rva) {
    if (!data || rva >= size || !memchr(data + rva, 0, size - rva)) return nullptr;
    return reinterpret_cast<const char*>(data + rva);
}
inline bool Differences(const BYTE* reference, size_t size, size_t rva,
    const BYTE* memory, size_t count, DWORD& changes) {
    changes = 0;
    if (!reference || !memory || !Range(size, rva, count)) return false;
    for (size_t i = 0; i < count; ++i) if (reference[rva + i] != memory[i]) ++changes;
    return true;
}
inline bool MapFile(const BYTE* data, size_t size, std::vector<BYTE>& mapped) {
    mapped.clear(); Image image;
    if (!Parse(data, size, image, true)) return false;
    mapped.resize(image.Size);
    memcpy(mapped.data(), data, image.Headers);
    for (auto& s : image.Sections) if (s.SizeOfRawData)
        memcpy(mapped.data() + s.VirtualAddress, data + s.PointerToRawData, s.SizeOfRawData);
    return true;
}
inline bool LoadFile(const wchar_t* path, std::vector<BYTE>& mapped) {
    mapped.clear();
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{}; bool ok = GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= 256 * 1024 * 1024;
    std::vector<BYTE> bytes; DWORD read{};
    if (ok) { bytes.resize(static_cast<size_t>(size.QuadPart)); ok = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) && read == bytes.size(); }
    CloseHandle(file);
    return ok && MapFile(bytes.data(), bytes.size(), mapped);
}
// Normalize only documented base relocations. Unknown/invalid relocation types
// make comparison unavailable; never ignore arbitrary changed instruction bytes.
inline bool Relocate(std::vector<BYTE>& bytes, ULONGLONG actualBase) {
    Image image; if (!Parse(bytes.data(), bytes.size(), image)) return false;
    auto delta = actualBase - image.PreferredBase;
    if (!delta) return true;
    auto d = image.Directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!d.Size) return false;
    size_t pos = d.VirtualAddress, end = pos + d.Size;
    while (pos < end) {
        IMAGE_BASE_RELOCATION block{};
        if (!Read(bytes.data(), end, pos, block) || block.SizeOfBlock < sizeof(block) ||
            !Range(end, pos, block.SizeOfBlock) || (block.SizeOfBlock - sizeof(block)) % sizeof(WORD)) return false;
        for (size_t entry = pos + sizeof(block); entry < pos + block.SizeOfBlock; entry += sizeof(WORD)) {
            WORD item{}; Read(bytes.data(), end, entry, item);
            WORD type = item >> 12; if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (!Range(image.Size, block.VirtualAddress, item & 0xfff)) return false;
            size_t rva = size_t(block.VirtualAddress) + (item & 0xfff);
            if (type == IMAGE_REL_BASED_DIR64 && image.Is64) {
                ULONGLONG value{}; if (!Read(bytes.data(), bytes.size(), rva, value)) return false;
                value += delta; memcpy(bytes.data() + rva, &value, sizeof(value));
            } else if (type == IMAGE_REL_BASED_HIGHLOW && !image.Is64) {
                DWORD value{}; if (!Read(bytes.data(), bytes.size(), rva, value)) return false;
                value += static_cast<DWORD>(delta); memcpy(bytes.data() + rva, &value, sizeof(value));
            } else return false;
        }
        pos += block.SizeOfBlock;
    }
    return pos == end;
}
struct Exports {
    IMAGE_EXPORT_DIRECTORY Directory{};
    const DWORD* Functions{}; const DWORD* Names{}; const WORD* Ordinals{};
};
inline bool GetExports(const BYTE* data, size_t size, const Image& image, Exports& out) {
    auto d = image.Directories[IMAGE_DIRECTORY_ENTRY_EXPORT]; out = {};
    if (!d.Size) return true;
    if (d.Size < sizeof(out.Directory) || !Read(data, size, d.VirtualAddress, out.Directory)) return false;
    auto& e = out.Directory;
    if (e.NumberOfFunctions > size / sizeof(DWORD) || e.NumberOfNames > size / sizeof(DWORD) ||
        e.NumberOfNames > size / sizeof(WORD)) return false;
    if (!Range(size, e.AddressOfFunctions, size_t(e.NumberOfFunctions) * sizeof(DWORD)) ||
        !Range(size, e.AddressOfNames, size_t(e.NumberOfNames) * sizeof(DWORD)) ||
        !Range(size, e.AddressOfNameOrdinals, size_t(e.NumberOfNames) * sizeof(WORD))) return false;
    out.Functions = reinterpret_cast<const DWORD*>(data + e.AddressOfFunctions);
    out.Names = reinterpret_cast<const DWORD*>(data + e.AddressOfNames);
    out.Ordinals = reinterpret_cast<const WORD*>(data + e.AddressOfNameOrdinals);
    for (DWORD i = 0; i < e.NumberOfFunctions; ++i)
        if (out.Functions[i] && out.Functions[i] >= image.Size) return false;
    for (DWORD i = 0; i < e.NumberOfNames; ++i)
        if (out.Ordinals[i] >= e.NumberOfFunctions || !String(data, size, out.Names[i])) return false;
    return true;
}
}
