#include "carver/structural_parsers.h"
#include "carver/file_validators.h"
#include <algorithm>
#include <cstring>

namespace byteback {
namespace carver {

namespace {

uint32_t readLe32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

const uint8_t* findEocd(const uint8_t* data, size_t size) {
    if (size < 22) return nullptr;
    size_t scanStart = size > 65557 ? size - 65557 : 0;
    for (size_t i = size - 22; i >= scanStart; --i) {
        if (data[i] == 'P' && data[i + 1] == 'K' && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            return data + i;
        }
        if (i == 0) break;
    }
    return nullptr;
}

std::string sniffZipContainerSubtype(const uint8_t* data, size_t size) {
    struct Marker { const char* needle; size_t len; const char* ext; };
    static const Marker kMarkers[] = {
        {"word/document.xml", 17, "docx"},
        {"xl/workbook.xml", 15, "xlsx"},
        {"ppt/presentation.xml", 20, "pptx"},
        {"visio/document.xml", 18, "vsdx"},
        {"word/", 5, "docx"},
        {"xl/", 3, "xlsx"},
        {"ppt/", 4, "pptx"},
        {"AndroidManifest.xml", 19, "apk"},
        {"META-INF/MANIFEST.MF", 20, "jar"},
        {"extension.vsixmanifest", 22, "vsix"},
        {"AppxManifest.xml", 16, "appx"},
        {"application/epub+zip", 20, "epub"},
        {"application/vnd.oasis.opendocument.text", 39, "odt"},
        {"application/vnd.oasis.opendocument.spreadsheet", 46, "ods"},
        {"application/vnd.oasis.opendocument.presentation", 47, "odp"},
        {"application/vnd.oasis.opendocument.graphics", 43, "odg"},
        {"application/vnd.oasis.opendocument.formula", 42, "odf"},
        {"application/x-krita", 19, "kra"},
        {"image/openraster", 16, "ora"},
        {"3D/3dmodel.model", 16, "3mf"},
        {"doc.kml", 7, "kmz"},
        {"install.rdf", 11, "xpi"},
        {"Payload/", 8, "ipa"},
        {"FixedDocumentSequence.fdseq", 27, "xps"},
        {"project.json", 12, "sb3"},
        {"geogebra.xml", 12, "ggb"},
        {"Index/Document.iwa", 18, "pages"},
        {"document.json", 13, "sketch"},
        {"content.xml", 11, "xmind"},
        {".nuspec", 7, "nupkg"},
        {".dist-info/WHEEL", 16, "whl"},
        {"dwf/document.xml", 16, "dwfx"},
    };
    const size_t probe = std::min<size_t>(size, 256 * 1024);
    for (const auto& m : kMarkers) {
        if (probe < m.len) continue;
        for (size_t i = 0; i + m.len <= probe; ++i) {
            if (data[i] == static_cast<uint8_t>(m.needle[0]) &&
                std::memcmp(data + i, m.needle, m.len) == 0) {
                return m.ext;
            }
        }
    }
    return {};
}

} // namespace

StructuralParseResult parseZipFamily(const uint8_t* data, size_t size) {
    StructuralParseResult r;
    if (size < 4 || data[0] != 'P' || data[1] != 'K' || data[2] != 0x03 || data[3] != 0x04) return r;

    int base = validateZip(data, size);
    if (base <= 0) return r;

    r.valid = true;
    r.confidence = base;
    r.size = size;

    if (const uint8_t* eocd = findEocd(data, size)) {
        uint16_t commentLen = static_cast<uint16_t>(eocd[20]) | (static_cast<uint16_t>(eocd[21]) << 8);
        uint64_t end = static_cast<uint64_t>((eocd - data) + 22 + commentLen);
        if (end <= size && end > 0) {
            r.size = end;
            r.confidence = std::max(r.confidence, 92);
        }
    }

    std::string sub = sniffZipContainerSubtype(data, size);
    if (!sub.empty()) {
        r.extension = sub;
        r.confidence = std::max(r.confidence, 88);
    }
    return r;
}

} // namespace carver
} // namespace byteback
