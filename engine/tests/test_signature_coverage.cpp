#include "byteback_carver.h"
#include "carver/structural_parsers.h"
#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

using namespace byteback;

TEST(SignatureCoverage, LoadsAtLeastOneHundredFortySignatures) {
    // Counts the full production catalog: embedded + ftyp brand rows + the
    // resource JSONs the shell ships. The resource dir is process-wide state,
    // so it is restored before the test returns. __FILE__ anchors the repo
    // root: engine/tests/test_signature_coverage.cpp -> ../../resources.
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    struct ResourceReset {
        ~ResourceReset() { CarvingEngine::setResourceSignatureDir(""); }
    } reset;
    ASSERT_GT(CarvingEngine::setResourceSignatureDir(resources.u8string()), 0)
        << "resource signature dir not loadable: " << resources.u8string();
    CarvingEngine carver;
    ASSERT_TRUE(carver.loadSignatures(""));
    EXPECT_GE(carver.signatureCount(), 900u);
    EXPECT_GE(carver.activeSignatureCount(), 800u);
    EXPECT_GE(carver.activeUniqueExtensionCount(), 400u);
}

TEST(SignatureCoverage, ZeroFttyTyposAndAllNewlyWiredParsersActive) {
    const auto resources = std::filesystem::path(__FILE__).parent_path()
                               .parent_path().parent_path() / "resources";
    for (const char* fn : {"signatures-extended.json", "signatures-supplement.json", "signatures-pro.json"}) {
        std::ifstream f(resources / fn, std::ios::binary);
        ASSERT_TRUE(f.is_open()) << fn;
        std::ostringstream ss;
        ss << f.rdbuf();
        const std::string body = ss.str();
        EXPECT_EQ(body.find("66747479"), std::string::npos) << "ftty typo in " << fn;
        EXPECT_EQ(body.find("66747479"), std::string::npos);
        // Ensure no UTF-8 BOM
        if (body.size() >= 3) {
            EXPECT_FALSE(static_cast<uint8_t>(body[0]) == 0xEF &&
                         static_cast<uint8_t>(body[1]) == 0xBB &&
                         static_cast<uint8_t>(body[2]) == 0xBF) << "BOM in " << fn;
        }
    }

    // All 10 formerly unwired parsers + pat must be active in structural parser tables.
    for (const char* ext : {"ad", "ds_store", "assets", "jks", "sid",
                            "mozlz4", "jsonlz4", "pcx", "emf", "nii", "pat"}) {
        EXPECT_TRUE(carver::hasExtendedStructuralParser(ext)) << "unwired parser: " << ext;
    }
}

TEST(SignatureCoverage, OverlayLoadsFromNonAsciiUtf8Path) {
    const auto dir = std::filesystem::temp_directory_path() /
                     std::filesystem::u8path("byteback_sig_ş_" + std::to_string(bytebackTestPid()));
    std::filesystem::create_directories(dir);
    const auto file = dir / "overlay.json";
    {
        std::ofstream out(file);
        out << R"([{"format":"Test","extension":".tst","category":"Archive",)"
            << R"("header":"0011223344556677","footer":"","max_size":4096}])";
    }

    EXPECT_TRUE(CarvingEngine::setSignatureOverlay(file.u8string()));
    CarvingEngine::setSignatureOverlay(""); // process-wide: leave no overlay behind
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
