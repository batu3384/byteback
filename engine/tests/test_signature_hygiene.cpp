// CA-001/CA-002 hygiene: the signature set must not contain text-magic
// garbage generators, duplicate anchors, or dead entries. These are the
// regressions that flooded results with phantom "files".
#include "byteback_carver.h"
#include "byteback_io.h"
#include <gtest/gtest.h>
#include <atomic>
#include <set>
#include <string>
#include <vector>
#include <filesystem>
#include <fstream>

using namespace byteback;

static std::vector<FileSignature> loadAll() {
    CarvingEngine carver;
    EXPECT_TRUE(carver.loadSignatures(""));
    return carver.getSignatures();
}

TEST(SignatureHygiene, NoTextMagics) {
    // Magics that match ordinary text/config files and opened maxSize-sized
    // phantom carves. None may ever return.
    const std::vector<std::string> forbidden = {
        "From ", "---\n", "# ", "elif", ":status", "import ", "package ",
        "Received:", "<svg", "#!AMR", "Microsoft", " Manager", "REDIS",
        "<html", "<?xml", "\\document", "From:", "#!/",
    };
    for (const auto& sig : loadAll()) {
        for (const auto& f : forbidden) {
            ASSERT_FALSE(sig.header.size() == f.size() &&
                         std::equal(f.begin(), f.end(), sig.header.begin()))
                << "text magic returned: " << sig.format << " (" << f << ")";
        }
    }
}

TEST(SignatureHygiene, NoMicroHeaders) {
    // 1-2 byte headers match everywhere. BMP is the one deliberate exception:
    // its weak magic is guarded by validateBmp at emit and expire paths.
    for (const auto& sig : loadAll()) {
        if (sig.extension == ".bmp") continue;
        ASSERT_GE(sig.header.size(), 3u) << "micro header: " << sig.format;
    }
}

TEST(SignatureHygiene, NoDuplicateHeaders) {
    std::set<std::string> seen;
    for (const auto& sig : loadAll()) {
        std::string hex;
        for (uint8_t b : sig.header) hex += "0123456789abcdef"[b >> 4], hex += "0123456789abcdef"[b & 15];
        ASSERT_TRUE(seen.insert(hex).second) << "duplicate header: " << sig.format << " (" << hex << ")";
    }
}

TEST(SignatureHygiene, NoDeadSignatures) {
    for (const auto& sig : loadAll()) {
        ASSERT_FALSE(sig.header.empty()) << "empty header (never matches): " << sig.format;
        ASSERT_GT(sig.maxSize, 0u) << "maxSize 0 (can never emit): " << sig.format;
    }
}

TEST(SignatureHygiene, TextDiskYieldsNoCarves) {
    // A text/config-heavy region: exactly the content that used to flood
    // results with phantom Python/YAML/EML "recoveries".
    std::string text;
    for (int i = 0; i < 400; ++i) {
        text += "---\ntitle: note\nimport os\npackage main\nelif x:\nFrom: a@b.c\n# heading\n";
    }
    std::vector<uint8_t> disk(text.begin(), text.end());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));

    std::atomic<bool> running{true};
    int records = 0;
    ASSERT_TRUE(carver.scan(reader, [&](const FileRecord& fr) {
        if (fr.id != -1) ++records;
    }, &running));
    EXPECT_EQ(records, 0);
}

// P0-3: the user overlay loads on top of built-ins and resets cleanly.
TEST(SignatureHygiene, OverlayLoadsAndResets) {
    const std::string dir = (std::filesystem::temp_directory_path() / "bb_overlay_sig").string();
    std::filesystem::create_directories(dir);
    const std::string file = dir + "/overlay.json";
    {
        std::ofstream f(file, std::ios::binary);
        f << R"([{"format":"Overlay Probe","extension":".bbprobe","category":"Document","header":"cafebabe1234","footer":"","max_size":1048576}])";
    }
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(file));
    {
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        const size_t withOverlay = carver.signatureCount();
        ASSERT_TRUE(CarvingEngine::setSignatureOverlay(""));
        CarvingEngine plain;
        ASSERT_TRUE(plain.loadSignatures(""));
        EXPECT_EQ(withOverlay, plain.signatureCount() + 1);
    }
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(""));
    std::filesystem::remove_all(dir);
}

TEST(SignatureHygiene, OverlayRejectsUnparseableJson) {
    const std::string dir = (std::filesystem::temp_directory_path() / "bb_overlay_bad").string();
    std::filesystem::create_directories(dir);
    const std::string good = dir + "/good.json";
    const std::string bad = dir + "/bad.json";
    {
        std::ofstream f(good, std::ios::binary);
        f << R"([{"format":"Overlay Probe","extension":".bbprobe","category":"Document","header":"cafebabe1234","footer":"","max_size":1048576}])";
    }
    {
        std::ofstream f(bad, std::ios::binary);
        f << "{\"not\":\"signatures\"}";
    }
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(good));
    size_t withGood = 0;
    {
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        withGood = carver.signatureCount();
    }
    EXPECT_FALSE(CarvingEngine::setSignatureOverlay(bad));
    {
        CarvingEngine carver;
        ASSERT_TRUE(carver.loadSignatures(""));
        EXPECT_EQ(carver.signatureCount(), withGood);
    }
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(""));
    EXPECT_FALSE(CarvingEngine::setSignatureOverlay(bad));
    {
        CarvingEngine plain;
        ASSERT_TRUE(plain.loadSignatures(""));
        EXPECT_EQ(plain.signatureCount() + 1, withGood);
    }
    ASSERT_TRUE(CarvingEngine::setSignatureOverlay(""));
    std::filesystem::remove_all(dir);
}

// Wave 4 Track A: Real hygiene gate across embedded + all shipped resource JSONs.
TEST(SignatureHygiene, ResourceCatalogNoPoisonOrHallucinatedMagicsAndValidOffsets) {
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    struct ResourceReset {
        ~ResourceReset() { CarvingEngine::setResourceSignatureDir(""); }
    } reset;
    ASSERT_GT(CarvingEngine::setResourceSignatureDir(resources.u8string()), 0);

    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));
    const auto& sigs = carver.getSignatures();

    const std::vector<uint8_t> tenSpaces(10, 0x20);
    const std::vector<uint8_t> fakeKdbx1 = {0x03, 0x4B, 0x44, 0x42, 0x58};
    const std::vector<uint8_t> fakeKdbx2 = {0x03, 0x4B, 0x44, 0x53, 0x58};
    const std::vector<uint8_t> fttyBytes = {0x66, 0x74, 0x74, 0x79};
    const std::vector<std::string> forbidden = {
        "From ", "---\n", "# ", "elif", ":status", "import ", "package ",
        "Received:", "<svg", "#!AMR", "Microsoft", " Manager", "REDIS",
        "<html", "<?xml", "\\document", "From:", "#!/",
    };

    std::set<std::string> verifiedOffsets;
    for (const auto& sig : sigs) {
        ASSERT_FALSE(sig.header.empty()) << sig.format;
        ASSERT_GT(sig.maxSize, 0u) << sig.format;
        if (sig.extension != ".bmp" && sig.extension != ".ac3") {
            ASSERT_GE(sig.header.size(), 3u) << "micro header: " << sig.format;
        }
        EXPECT_NE(sig.header, tenSpaces) << "poison 10-space header: " << sig.format;
        EXPECT_NE(sig.header, fakeKdbx1) << "hallucinated KDBX header: " << sig.format;
        EXPECT_NE(sig.header, fakeKdbx2) << "hallucinated KDSX header: " << sig.format;
        // Must never contain the "ftty" typo bytes
        for (size_t i = 0; i + 4 <= sig.header.size(); ++i) {
            EXPECT_FALSE(std::equal(fttyBytes.begin(), fttyBytes.end(), sig.header.begin() + i))
                << "ftty typo in " << sig.format;
        }
        for (const auto& f : forbidden) {
            EXPECT_FALSE(sig.header.size() == f.size() &&
                         std::equal(f.begin(), f.end(), sig.header.begin()))
                << "forbidden text magic in " << sig.format;
        }
        if (sig.extension == ".tar") { EXPECT_EQ(sig.headerOffset, 257u); verifiedOffsets.insert("tar"); }
        if (sig.extension == ".cbt") { EXPECT_EQ(sig.headerOffset, 257u); verifiedOffsets.insert("cbt"); }
        if (sig.extension == ".mrc") { EXPECT_EQ(sig.headerOffset, 208u); verifiedOffsets.insert("mrc"); }
        if (sig.extension == ".mod") { EXPECT_EQ(sig.headerOffset, 1080u); verifiedOffsets.insert("mod"); }
        if (sig.extension == ".s3m") { EXPECT_EQ(sig.headerOffset, 44u); verifiedOffsets.insert("s3m"); }
        if (sig.extension == ".mobi") { EXPECT_EQ(sig.headerOffset, 60u); verifiedOffsets.insert("mobi"); }
        if (sig.extension == ".prc") { EXPECT_EQ(sig.headerOffset, 60u); verifiedOffsets.insert("prc"); }
        if (sig.extension == ".nro") { EXPECT_EQ(sig.headerOffset, 16u); verifiedOffsets.insert("nro"); }
        if (sig.extension == ".ace") { EXPECT_EQ(sig.headerOffset, 7u); verifiedOffsets.insert("ace"); }
        if (sig.extension == ".edb") { EXPECT_EQ(sig.headerOffset, 4u); verifiedOffsets.insert("edb"); }
        if (sig.extension == ".sdb") { EXPECT_EQ(sig.headerOffset, 8u); verifiedOffsets.insert("sdb"); }
        if (sig.extension == ".tflite") { EXPECT_EQ(sig.headerOffset, 4u); verifiedOffsets.insert("tflite"); }
        if (sig.extension == ".r3d") { EXPECT_EQ(sig.headerOffset, 4u); verifiedOffsets.insert("r3d"); }
        if (sig.extension == ".nds") { EXPECT_EQ(sig.headerOffset, 192u); verifiedOffsets.insert("nds"); }
        if (sig.extension == ".dcm") { EXPECT_EQ(sig.headerOffset, 128u); verifiedOffsets.insert("dcm"); }
        if (sig.extension == ".mrw") {
            EXPECT_EQ(sig.headerOffset, 0u);
            ASSERT_EQ(sig.header.size(), 4u);
            EXPECT_EQ(sig.header[0], 0x00);
            EXPECT_EQ(sig.header[1], 'M');
            EXPECT_EQ(sig.header[2], 'R');
            EXPECT_EQ(sig.header[3], 'M');
            verifiedOffsets.insert("mrw");
        }
        // RTF must NOT have the broken 1-byte '}' footer
        if (sig.extension == ".rtf") {
            EXPECT_TRUE(sig.footer.empty()) << "RTF must use balanced-brace parser, not 1-byte '}' footer";
        }
    }
    EXPECT_EQ(verifiedOffsets.size(), 16u);
}
