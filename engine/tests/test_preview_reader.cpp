#include "recovery/preview_reader.h"
#include "byteback_io.h"
#include "zlib.h"

#include <gtest/gtest.h>
#include <cstring>
#include <vector>

using namespace byteback;

namespace {

std::vector<uint8_t> minimalJpeg() {
    std::vector<uint8_t> jpeg;
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD8);
    // DQT
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDB);
    jpeg.push_back(0x00);
    jpeg.push_back(0x03);
    jpeg.push_back(0x00);
    // SOF0: 8x8 1-component baseline frame header
    jpeg.push_back(0xFF);
    jpeg.push_back(0xC0);
    jpeg.push_back(0x00);
    jpeg.push_back(0x0B);
    jpeg.push_back(0x08);
    jpeg.push_back(0x00);
    jpeg.push_back(0x08);
    jpeg.push_back(0x00);
    jpeg.push_back(0x08);
    jpeg.push_back(0x01);
    jpeg.push_back(0x01);
    jpeg.push_back(0x11);
    jpeg.push_back(0x00);
    // SOS
    jpeg.push_back(0xFF);
    jpeg.push_back(0xDA);
    jpeg.push_back(0x00);
    jpeg.push_back(0x08);
    jpeg.push_back(0x01);
    jpeg.push_back(0x01);
    jpeg.push_back(0x00);
    jpeg.push_back(0x00);
    jpeg.push_back(0x3F);
    jpeg.push_back(0x00);
    for (int i = 0; i < 20; ++i) jpeg.push_back(0x11);
    jpeg.push_back(0xFF);
    jpeg.push_back(0xD9);
    return jpeg;
}

void appendAtom(std::vector<uint8_t>& out, const char type[4], const std::vector<uint8_t>& payload) {
    const uint32_t sz = static_cast<uint32_t>(8 + payload.size());
    out.push_back(static_cast<uint8_t>((sz >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((sz >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((sz >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(sz & 0xFF));
    out.insert(out.end(), type, type + 4);
    out.insert(out.end(), payload.begin(), payload.end());
}

std::vector<uint8_t> minimalFtypPayload() {
    return {'i', 's', 'o', 'm', 0, 0, 0, 0, 'i', 's', 'o', 'm'};
}

} // namespace

TEST(PreviewReader, ResidentTextPreview) {
    DiskReader reader;
    FileRecord rec;
    rec.name = "note.txt";
    rec.sizeBytes = 11;
    rec.residentData = {'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd'};

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "text");
    EXPECT_EQ(preview.data.size(), 11u);
}

TEST(PreviewReader, ContiguousSectorImagePreview) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "photo.jpg";
    rec.sizeBytes = static_cast<int64_t>(jpeg.size());
    rec.startSector = 1;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.data.size(), jpeg.size());
}

TEST(PreviewReader, MagicBeatsMisleadingBmpExtension) {
    DiskReader reader;
    FileRecord rec;
    rec.name = "carved_1.bmp";
    rec.residentData = minimalJpeg();
    rec.sizeBytes = static_cast<int64_t>(rec.residentData.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.mime, "image/jpeg");
}

TEST(PreviewReader, FakeBmpHeaderIsBinary) {
    DiskReader reader;
    FileRecord rec;
    rec.name = "junk.bmp";
    rec.residentData = {'B', 'M', 0x01, 0x00, 0x00, 0x00}; // too short / invalid
    rec.sizeBytes = 6;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "binary");
    EXPECT_TRUE(preview.mime.empty());
}

TEST(PreviewReader, UnsniffableImageExtIsBinary) {
    DiskReader reader;
    FileRecord rec;
    rec.name = "photo.heic";
    rec.residentData = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    rec.sizeBytes = 8;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "binary");
    EXPECT_TRUE(preview.mime.empty());
}

TEST(PreviewReader, PrefixCapAt64KiB) {
    std::vector<uint8_t> payload(kPreviewMaxBytes + 1024, 0x41);
    DiskReader reader;
    FileRecord rec;
    rec.name = "big.bin";
    rec.sizeBytes = static_cast<int64_t>(payload.size());
    rec.residentData = std::move(payload);

    std::vector<uint8_t> out;
    ASSERT_TRUE(readRecordPrefix(reader, rec, out, kPreviewMaxBytes));
    EXPECT_EQ(out.size(), kPreviewMaxBytes);
}

TEST(PreviewReader, VideoEmbeddedJpegFrame) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> avi(512, 0);
    avi[0] = 'R';
    avi[1] = 'I';
    avi[2] = 'F';
    avi[3] = 'F';
    avi[8] = 'A';
    avi[9] = 'V';
    avi[10] = 'I';
    avi[11] = ' ';
    std::memcpy(avi.data() + 64, jpeg.data(), jpeg.size());

    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.avi";
    rec.category = "Video";
    rec.residentData = avi;
    rec.sizeBytes = static_cast<int64_t>(avi.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.mime, "image/jpeg");
    EXPECT_GE(preview.data.size(), jpeg.size());
}

TEST(PreviewReader, Mp4CoverArt) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> dataPayload(8, 0);
    dataPayload.push_back(0);
    dataPayload.push_back(0);
    dataPayload.push_back(0);
    dataPayload.push_back(13);
    dataPayload.insert(dataPayload.end(), jpeg.begin(), jpeg.end());

    std::vector<uint8_t> ilst;
    appendAtom(ilst, "data", dataPayload);
    std::vector<uint8_t> moov;
    appendAtom(moov, "ilst", ilst);
    std::vector<uint8_t> file;
    appendAtom(file, "ftyp", minimalFtypPayload());
    appendAtom(file, "moov", moov);
    appendAtom(file, "mdat", {0x00});

    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.mp4";
    rec.category = "Video";
    rec.residentData = file;
    rec.sizeBytes = static_cast<int64_t>(file.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.mime, "image/jpeg");
}

TEST(PreviewReader, Mp4ClassifiesBinaryNotText) {
    std::vector<uint8_t> file;
    appendAtom(file, "ftyp", minimalFtypPayload());
    appendAtom(file, "mdat", {0x00});

    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.mp4";
    rec.category = "Video";
    rec.residentData = file;
    rec.sizeBytes = static_cast<int64_t>(file.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "binary");
}

TEST(PreviewReader, Mp4MdatIdrHint) {
    const uint8_t sps[] = {0x00, 0x00, 0x00, 0x07, 0x67, 0x42, 0x00, 0x0A,
                           0xF8, 0x41, 0xA2};
    const uint8_t idr[] = {0x00, 0x00, 0x00, 0x05, 0x65, 0x88, 0x84, 0x00, 0x10};
    std::vector<uint8_t> mdatPayload;
    mdatPayload.insert(mdatPayload.end(), sps, sps + sizeof(sps));
    mdatPayload.insert(mdatPayload.end(), idr, idr + sizeof(idr));

    std::vector<uint8_t> file;
    appendAtom(file, "ftyp", minimalFtypPayload());
    appendAtom(file, "mdat", mdatPayload);

    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.mp4";
    rec.category = "Video";
    rec.residentData = file;
    rec.sizeBytes = static_cast<int64_t>(file.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "binary");
    // CA-052: notes are machine codes; the renderer localizes them.
    EXPECT_NE(preview.note.find("video.h264.idr_frame"), std::string::npos) << preview.note;
}

TEST(PreviewReader, MkvEmbeddedJpegFrame) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> mkv(512, 0);
    mkv[0] = 0x1a;
    mkv[1] = 0x45;
    mkv[2] = 0xdf;
    mkv[3] = 0xa3;
    std::memcpy(mkv.data() + 128, jpeg.data(), jpeg.size());

    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.mkv";
    rec.category = "Video";
    rec.residentData = mkv;
    rec.sizeBytes = static_cast<int64_t>(mkv.size());

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.mime, "image/jpeg");
}

// Carved records start startByteOffset bytes into their start sector. The
// preview must read from the byte-exact start (like recovery does), not from
// the sector floor — shifted data misclassifies and renders garbage.
TEST(PreviewReader, CarvedRecordPreviewHonorsStartByteOffset) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512 + 300, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "carved_0_1.jpg";
    rec.source = "carver";
    rec.sizeBytes = static_cast<int64_t>(jpeg.size());
    rec.startSector = 1;
    rec.startByteOffset = 300;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.mime, "image/jpeg");
    EXPECT_EQ(preview.data, jpeg);
}

// Same for run-backed (BGC-stitched) records: the first run's data begins
// startByteOffset bytes in.
TEST(PreviewReader, RunBackedPreviewHonorsStartByteOffset) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> img(512 * 4, 0);
    std::memcpy(img.data() + 512 + 300, jpeg.data(), jpeg.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    FileRecord rec;
    rec.name = "carved_0_1.jpg";
    rec.source = "carver_bgc";
    rec.sizeBytes = static_cast<int64_t>(jpeg.size());
    rec.startSector = 1;
    rec.startByteOffset = 300;
    rec.runs.push_back({1, 1});

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.mime, "image/jpeg");
    EXPECT_EQ(preview.data, jpeg);
}

TEST(PreviewReader, WavPreviewIsAudioKind) {
    std::vector<uint8_t> wav = {
        'R','I','F','F', 40,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 0x40,0x1F,0,0, 0x40,0x1F,0,0, 1,0, 8,0,
        'd','a','t','a', 1,0,0,0, 0x80
    };
    DiskReader reader;
    FileRecord rec;
    rec.name = "tone.wav";
    rec.sizeBytes = wav.size();
    rec.residentData = wav;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "audio");
    EXPECT_EQ(preview.mime, "audio/wav");
}

TEST(PreviewReader, AviRiffIsNotAudioKind) {
    std::vector<uint8_t> avi(12, 0);
    avi[0] = 'R'; avi[1] = 'I'; avi[2] = 'F'; avi[3] = 'F';
    avi[8] = 'A'; avi[9] = 'V'; avi[10] = 'I'; avi[11] = ' ';
    DiskReader reader;
    FileRecord rec;
    rec.name = "clip.avi";
    rec.category = "Video";
    rec.sizeBytes = avi.size();
    rec.residentData = avi;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_NE(preview.kind, "audio");
}

TEST(PreviewReader, RawTiffEmbeddedJpegThumbnail) {
    const auto jpeg = minimalJpeg();
    std::vector<uint8_t> cr2(512, 0);
    // Little-endian TIFF / CR2 header + embedded JPEG preview at offset 128.
    cr2[0] = 'I'; cr2[1] = 'I'; cr2[2] = 0x2A; cr2[3] = 0x00;
    cr2[4] = 0x10;
    cr2[8] = 'C'; cr2[9] = 'R';
    std::memcpy(cr2.data() + 128, jpeg.data(), jpeg.size());

    DiskReader reader;
    FileRecord rec;
    rec.name = "IMG_0001.CR2";
    rec.category = "Image";
    rec.extension = "cr2";
    rec.sizeBytes = cr2.size();
    rec.residentData = cr2;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "image");
    EXPECT_EQ(preview.mime, "image/jpeg");
    EXPECT_EQ(preview.data, jpeg);
}

TEST(PreviewReader, OoxmlDocxTextPreview) {
    // Minimal stored (method 0) ZIP local file header containing word/document.xml.
    const std::string entryName = "word/document.xml";
    const std::string xml = "<w:document><w:body><w:p><w:r><w:t>Hello Byteback DOCX</w:t></w:r></w:p></w:body></w:document>";
    std::vector<uint8_t> zip;
    auto push16 = [&](uint16_t v) { zip.push_back(v & 0xFF); zip.push_back((v >> 8) & 0xFF); };
    auto push32 = [&](uint32_t v) {
        zip.push_back(v & 0xFF); zip.push_back((v >> 8) & 0xFF);
        zip.push_back((v >> 16) & 0xFF); zip.push_back((v >> 24) & 0xFF);
    };
    push32(0x04034B50); // PK\x03\x04
    push16(20); push16(0); push16(0); // ver, flags, method=stored
    push16(0); push16(0); push32(0);  // time, date, crc
    push32(static_cast<uint32_t>(xml.size()));
    push32(static_cast<uint32_t>(xml.size()));
    push16(static_cast<uint16_t>(entryName.size()));
    push16(0);
    zip.insert(zip.end(), entryName.begin(), entryName.end());
    zip.insert(zip.end(), xml.begin(), xml.end());

    DiskReader reader;
    FileRecord rec;
    rec.name = "report.docx";
    rec.category = "Document";
    rec.extension = "docx";
    rec.sizeBytes = zip.size();
    rec.residentData = zip;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "text");
    const std::string text(preview.data.begin(), preview.data.end());
    EXPECT_NE(text.find("Hello Byteback DOCX"), std::string::npos) << text;
}

TEST(PreviewReader, Ole2CfbfFatStreamUnicodeTurkishText) {
    // Minimal 4-sector (2048 B) OLE2 Compound Binary File (512-byte sectors):
    // Header -> FAT at sector 0 -> Directory at sector 1 -> WordDocument at sector 2.
    std::vector<uint8_t> doc(512 * 4, 0);
    auto wr16 = [&](size_t off, uint16_t v) { doc[off] = v & 0xFF; doc[off + 1] = (v >> 8) & 0xFF; };
    auto wr32 = [&](size_t off, uint32_t v) {
        doc[off] = v & 0xFF; doc[off + 1] = (v >> 8) & 0xFF;
        doc[off + 2] = (v >> 16) & 0xFF; doc[off + 3] = (v >> 24) & 0xFF;
    };
    const uint8_t sig[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
    std::memcpy(doc.data(), sig, 8);
    wr16(24, 0x003E); // minor version
    wr16(26, 0x0003); // major version 3 (512B sectors)
    wr16(28, 0xFFFE); // byte order
    wr16(30, 9);      // sector shift = 9 -> 512 bytes
    wr16(32, 6);      // mini sector shift = 6 -> 64 bytes
    wr32(44, 1);      // num FAT sectors
    wr32(48, 1);      // first directory sector = 1
    wr32(56, 4096);   // mini stream cutoff = 4096
    wr32(60, 0xFFFFFFFEu); // no miniFAT
    wr32(68, 0xFFFFFFFEu); // no DIFAT continuation
    wr32(76, 0);      // DIFAT[0] = FAT sector 0
    for (size_t i = 1; i < 109; ++i) wr32(76 + i * 4, 0xFFFFFFFFu);

    // Sector 0 (offset 512): FAT table
    const size_t fatOff = 512;
    wr32(fatOff + 0 * 4, 0xFFFFFFFDu); // FATSECT
    wr32(fatOff + 1 * 4, 0xFFFFFFFEu); // ENDOFCHAIN (Directory)
    wr32(fatOff + 2 * 4, 0xFFFFFFFEu); // ENDOFCHAIN (WordDocument)

    // Sector 1 (offset 1024): Directory entries (Root Entry + WordDocument)
    const size_t dirOff = 1024;
    const std::string rootName = "Root Entry";
    for (size_t i = 0; i < rootName.size(); ++i) wr16(dirOff + i * 2, static_cast<uint8_t>(rootName[i]));
    wr16(dirOff + 64, static_cast<uint16_t>((rootName.size() + 1) * 2));
    doc[dirOff + 66] = 5; // Root Storage
    wr32(dirOff + 116, 0xFFFFFFFEu);

    const size_t wdDir = dirOff + 128;
    const std::string wdName = "WordDocument";
    for (size_t i = 0; i < wdName.size(); ++i) wr16(wdDir + i * 2, static_cast<uint8_t>(wdName[i]));
    wr16(wdDir + 64, static_cast<uint16_t>((wdName.size() + 1) * 2));
    doc[wdDir + 66] = 2; // Stream
    wr32(wdDir + 116, 2); // Start sector = 2
    wr32(wdDir + 120, 4096); // Size >= miniCutoff -> read from FAT chain

    // Sector 2 (offset 1536): UTF-16LE Turkish text ("Merhaba Şehir İstanbul")
    const std::vector<uint16_t> u16 = {
        'M','e','r','h','a','b','a',' ',
        0x015E,'e','h','i','r',' ',      // Şehir
        0x0130,'s','t','a','n','b','u','l' // İstanbul
    };
    const size_t wdOff = 1536;
    for (size_t i = 0; i < u16.size(); ++i) wr16(wdOff + 16 + i * 2, u16[i]);

    DiskReader reader;
    FileRecord rec;
    rec.name = "rapor.doc";
    rec.category = "Document";
    rec.extension = "doc";
    rec.sizeBytes = static_cast<int64_t>(doc.size());
    rec.residentData = std::move(doc);

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "text");
    const std::string text(preview.data.begin(), preview.data.end());
    EXPECT_NE(text.find("Merhaba \xC5\x9E""ehir \xC4\xB0stanbul"), std::string::npos) << text;
}

TEST(PreviewReader, ZipAndTarArchiveContentListing) {
    // 1. ZIP listing
    const std::string entryName = "docs/budget.csv";
    const std::string payload = "a,b,c\n1,2,3\n";
    std::vector<uint8_t> zip;
    auto push16 = [&](uint16_t v) { zip.push_back(v & 0xFF); zip.push_back((v >> 8) & 0xFF); };
    auto push32 = [&](uint32_t v) {
        zip.push_back(v & 0xFF); zip.push_back((v >> 8) & 0xFF);
        zip.push_back((v >> 16) & 0xFF); zip.push_back((v >> 24) & 0xFF);
    };
    push32(0x04034B50);
    push16(20); push16(0); push16(0);
    push16(0); push16(0); push32(0);
    push32(static_cast<uint32_t>(payload.size()));
    push32(static_cast<uint32_t>(payload.size()));
    push16(static_cast<uint16_t>(entryName.size()));
    push16(0);
    zip.insert(zip.end(), entryName.begin(), entryName.end());
    zip.insert(zip.end(), payload.begin(), payload.end());

    DiskReader reader;
    FileRecord zrec;
    zrec.name = "archive.zip";
    zrec.category = "Archive";
    zrec.extension = "zip";
    zrec.sizeBytes = static_cast<int64_t>(zip.size());
    zrec.residentData = std::move(zip);

    FilePreviewResult zprev = readFilePreview(reader, zrec);
    EXPECT_TRUE(zprev.success) << zprev.error;
    EXPECT_EQ(zprev.kind, "text");
    const std::string ztext(zprev.data.begin(), zprev.data.end());
    EXPECT_NE(ztext.find("docs/budget.csv"), std::string::npos) << ztext;

    // 2. USTAR TAR listing
    std::vector<uint8_t> tar(1024, 0);
    const std::string tname = "logs/system.log";
    std::memcpy(tar.data(), tname.data(), tname.size());
    std::memcpy(tar.data() + 124, "00000000020", 11); // 16 bytes octal
    std::memcpy(tar.data() + 257, "ustar", 5);

    FileRecord trec;
    trec.name = "backup.tar";
    trec.category = "Archive";
    trec.extension = "tar";
    trec.sizeBytes = static_cast<int64_t>(tar.size());
    trec.residentData = std::move(tar);

    FilePreviewResult tprev = readFilePreview(reader, trec);
    EXPECT_TRUE(tprev.success) << tprev.error;
    EXPECT_EQ(tprev.kind, "text");
    const std::string ttext(tprev.data.begin(), tprev.data.end());
    EXPECT_NE(ttext.find("logs/system.log"), std::string::npos) << ttext;
}

TEST(PreviewReader, EmbeddedJpegWithApp1ExifThumbnailReturnsFullOuterJpeg) {
    // Build an outer JPEG that embeds an APP1 EXIF segment containing a complete
    // nested thumbnail JPEG (FF D8 ... FF D9). A naive FF D9 scanner truncates
    // right at the inner EXIF thumbnail's FF D9; the marker walker must skip APP1
    // cleanly and return the FULL outer JPEG through the real outer FF D9!
    const auto innerThumb = minimalJpeg();

    std::vector<uint8_t> app1Payload = {'E', 'x', 'i', 'f', 0x00, 0x00,
                                        'I', 'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00};
    app1Payload.insert(app1Payload.end(), innerThumb.begin(), innerThumb.end());

    std::vector<uint8_t> outerJpeg;
    auto pushBe16 = [&](uint16_t v) {
        outerJpeg.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        outerJpeg.push_back(static_cast<uint8_t>(v & 0xFFu));
    };
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xD8); // Outer SOI
    // APP1 containing nested EXIF thumbnail (FF D8 ... FF D9)
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xE1);
    pushBe16(static_cast<uint16_t>(2u + app1Payload.size()));
    outerJpeg.insert(outerJpeg.end(), app1Payload.begin(), app1Payload.end());
    // Outer DQT
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xDB);
    pushBe16(67);
    outerJpeg.push_back(0x00);
    outerJpeg.insert(outerJpeg.end(), 64, 16);
    // Outer SOF0 (640x480)
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xC0);
    pushBe16(11);
    outerJpeg.push_back(8);
    pushBe16(480); pushBe16(640);
    outerJpeg.push_back(1);
    outerJpeg.push_back(1); outerJpeg.push_back(0x11); outerJpeg.push_back(0);
    // Outer SOS
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xDA);
    pushBe16(8);
    outerJpeg.push_back(1);
    outerJpeg.push_back(1); outerJpeg.push_back(0x00);
    outerJpeg.push_back(0); outerJpeg.push_back(63); outerJpeg.push_back(0);
    // Entropy scan containing byte-stuffed FF 00 and RST0 marker (FF D0)
    outerJpeg.insert(outerJpeg.end(), 32, 0x42);
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0x00); // stuffed FF
    outerJpeg.insert(outerJpeg.end(), 16, 0x55);
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xD0); // RST0
    outerJpeg.insert(outerJpeg.end(), 48, 0x77);
    outerJpeg.push_back(0xFF); outerJpeg.push_back(0xD9); // REAL outer EOI

    // 1) Inside a Canon CR2 RAW container
    {
        std::vector<uint8_t> cr2(128, 0);
        cr2[0] = 'I'; cr2[1] = 'I'; cr2[2] = 0x2A; cr2[3] = 0x00;
        cr2[4] = 0x10;
        cr2[8] = 'C'; cr2[9] = 'R';
        cr2.insert(cr2.end(), outerJpeg.begin(), outerJpeg.end());
        cr2.insert(cr2.end(), 64, 0xCC); // trailing RAW CFA bytes

        DiskReader reader;
        FileRecord rec;
        rec.name = "IMG_EXIF.CR2";
        rec.category = "Image";
        rec.extension = "cr2";
        rec.sizeBytes = cr2.size();
        rec.residentData = std::move(cr2);

        FilePreviewResult preview = readFilePreview(reader, rec);
        EXPECT_TRUE(preview.success) << preview.error;
        EXPECT_EQ(preview.kind, "image");
        EXPECT_EQ(preview.mime, "image/jpeg");
        EXPECT_EQ(preview.data, outerJpeg)
            << "Must return FULL outer JPEG (with SOF+SOS+outer EOI), not truncated APP1 fragment";
    }

    // 2) Inside an MP4 covr/data atom
    {
        std::vector<uint8_t> dataPayload(8, 0);
        dataPayload.insert(dataPayload.end(), {0, 0, 0, 13});
        dataPayload.insert(dataPayload.end(), outerJpeg.begin(), outerJpeg.end());
        std::vector<uint8_t> ilst, moov, mp4;
        appendAtom(ilst, "data", dataPayload);
        appendAtom(moov, "ilst", ilst);
        appendAtom(mp4, "ftyp", minimalFtypPayload());
        appendAtom(mp4, "moov", moov);
        appendAtom(mp4, "mdat", {0x00});

        DiskReader reader;
        FileRecord rec;
        rec.name = "clip_exif.mp4";
        rec.category = "Video";
        rec.sizeBytes = mp4.size();
        rec.residentData = std::move(mp4);

        FilePreviewResult preview = readFilePreview(reader, rec);
        EXPECT_TRUE(preview.success) << preview.error;
        EXPECT_EQ(preview.kind, "image");
        EXPECT_EQ(preview.mime, "image/jpeg");
        EXPECT_EQ(preview.data, outerJpeg);
    }
}

TEST(PreviewReader, RawLargeEmbeddedPreviewBeyond512KiBAndNonTiffFallbackMimes) {
    // 1) Embedded JPEG placed at offset 600 KiB inside a CR2 (beyond old 512 KiB limit).
    {
        const auto jpeg = minimalJpeg();
        constexpr size_t kOffset = 600u * 1024u;
        const size_t totalSz = ((kOffset + jpeg.size() + 4096u + 511u) / 512u) * 512u;
        std::vector<uint8_t> cr2(totalSz, 0);
        cr2[0] = 'I'; cr2[1] = 'I'; cr2[2] = 0x2A; cr2[3] = 0x00;
        cr2[4] = 0x10;
        std::memcpy(cr2.data() + kOffset, jpeg.data(), jpeg.size());

        DiskReader reader;
        reader.attachMemoryVolume(cr2);
        FileRecord rec;
        rec.name = "HIGHRES.CR2";
        rec.category = "Image";
        rec.extension = "cr2";
        rec.startSector = 0;
        rec.sizeBytes = cr2.size();

        FilePreviewResult preview = readFilePreview(reader, rec, 4u * 1024u * 1024u);
        EXPECT_TRUE(preview.success) << preview.error;
        EXPECT_EQ(preview.kind, "image");
        EXPECT_EQ(preview.mime, "image/jpeg");
        EXPECT_EQ(preview.data, jpeg);
    }

    // 2) Canon CR3 without embedded JPEG -> image/x-canon-cr3 (NOT image/tiff).
    {
        std::vector<uint8_t> cr3;
        appendAtom(cr3, "ftyp", {'c', 'r', 'x', ' ', 0, 0, 0, 1, 'c', 'r', 'x', ' '});
        appendAtom(cr3, "mdat", std::vector<uint8_t>(128, 0x33));

        DiskReader reader;
        FileRecord rec;
        rec.name = "IMG_0001.CR3";
        rec.category = "Image";
        rec.extension = "cr3";
        rec.sizeBytes = cr3.size();
        rec.residentData = std::move(cr3);

        FilePreviewResult preview = readFilePreview(reader, rec);
        EXPECT_TRUE(preview.success) << preview.error;
        EXPECT_EQ(preview.kind, "image");
        EXPECT_EQ(preview.mime, "image/x-canon-cr3");
    }

    // 3) Fujifilm RAF without embedded JPEG -> image/x-fuji-raf (NOT image/tiff).
    {
        std::vector<uint8_t> raf(256, 0);
        std::memcpy(raf.data(), "FUJIFILMCCD-RAW ", 16);

        DiskReader reader;
        FileRecord rec;
        rec.name = "DSCF0001.RAF";
        rec.category = "Image";
        rec.extension = "raf";
        rec.sizeBytes = raf.size();
        rec.residentData = std::move(raf);

        FilePreviewResult preview = readFilePreview(reader, rec);
        EXPECT_TRUE(preview.success) << preview.error;
        EXPECT_EQ(preview.kind, "image");
        EXPECT_EQ(preview.mime, "image/x-fuji-raf");
    }
}

TEST(PreviewReader, ImageHeavyDocxPast512KiBExtractsDocumentXmlViaCentralDirectory) {
    // Build a >600 KiB valid ZIP (.docx) starting with a 620 KiB media entry so
    // word/document.xml sits well past the 512 KiB prefix window, deflated with
    // raw DEFLATE (method 8) and indexed by ZIP Central Directory + EOCD at tail.
    const std::string imgName = "word/media/image1.jpg";
    const std::vector<uint8_t> imgPayload(620u * 1024u, 0x5A);

    const std::string docName = "word/document.xml";
    const std::string xml =
        "<w:document><w:body><w:p><w:r><w:t>"
        "Byteback Large DOCX Preview Verified"
        "</w:t></w:r></w:p></w:body></w:document>";

    // Raw DEFLATE (windowBits = -MAX_WBITS) of xml payload
    std::vector<uint8_t> deflatedXml(xml.size() + 64u);
    z_stream zs{};
    ASSERT_EQ(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY), Z_OK);
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(xml.data()));
    zs.avail_in = static_cast<uInt>(xml.size());
    zs.next_out = deflatedXml.data();
    zs.avail_out = static_cast<uInt>(deflatedXml.size());
    ASSERT_EQ(deflate(&zs, Z_FINISH), Z_STREAM_END);
    deflatedXml.resize(zs.total_out);
    deflateEnd(&zs);

    std::vector<uint8_t> zip;
    auto push16 = [&](uint16_t v) {
        zip.push_back(static_cast<uint8_t>(v & 0xFFu));
        zip.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    };
    auto push32 = [&](uint32_t v) {
        zip.push_back(static_cast<uint8_t>(v & 0xFFu));
        zip.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        zip.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        zip.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    };

    // Local entry 1: word/media/image1.jpg (stored, 620 KiB)
    const uint32_t off1 = static_cast<uint32_t>(zip.size());
    push32(0x04034B50u);
    push16(20); push16(0); push16(0); // ver, flags, method=0
    push16(0); push16(0); push32(0);
    push32(static_cast<uint32_t>(imgPayload.size()));
    push32(static_cast<uint32_t>(imgPayload.size()));
    push16(static_cast<uint16_t>(imgName.size()));
    push16(0);
    zip.insert(zip.end(), imgName.begin(), imgName.end());
    zip.insert(zip.end(), imgPayload.begin(), imgPayload.end());

    // Local entry 2: word/document.xml (method=8 deflate, sits at >620 KiB!)
    const uint32_t off2 = static_cast<uint32_t>(zip.size());
    ASSERT_GT(off2, 512u * 1024u);
    push32(0x04034B50u);
    push16(20); push16(0); push16(8); // ver, flags, method=8 (deflate)
    push16(0); push16(0); push32(0);
    push32(static_cast<uint32_t>(deflatedXml.size()));
    push32(static_cast<uint32_t>(xml.size()));
    push16(static_cast<uint16_t>(docName.size()));
    push16(4); // non-zero local extra field to test local header parsing
    zip.insert(zip.end(), docName.begin(), docName.end());
    zip.insert(zip.end(), {0x01, 0x02, 0x03, 0x04});
    zip.insert(zip.end(), deflatedXml.begin(), deflatedXml.end());

    // Central Directory
    const uint32_t cdOff = static_cast<uint32_t>(zip.size());
    auto appendCdEntry = [&](const std::string& name, uint16_t method,
                             uint32_t compSz, uint32_t uncompSz, uint32_t locOff) {
        push32(0x02014B50u);
        push16(20); push16(20); push16(0); push16(method);
        push16(0); push16(0); push32(0);
        push32(compSz); push32(uncompSz);
        push16(static_cast<uint16_t>(name.size()));
        push16(0); push16(0); push16(0); push16(0); push32(0);
        push32(locOff);
        zip.insert(zip.end(), name.begin(), name.end());
    };
    appendCdEntry(imgName, 0, static_cast<uint32_t>(imgPayload.size()),
                  static_cast<uint32_t>(imgPayload.size()), off1);
    appendCdEntry(docName, 8, static_cast<uint32_t>(deflatedXml.size()),
                  static_cast<uint32_t>(xml.size()), off2);
    const uint32_t cdSize = static_cast<uint32_t>(zip.size()) - cdOff;

    // EOCD
    push32(0x06054B50u);
    push16(0); push16(0);
    push16(2); push16(2);
    push32(cdSize);
    push32(cdOff);
    push16(0);

    // Disk-backed volume test (sector-aligned startSector = 2)
    std::vector<uint8_t> vol(((zip.size() + 2048u) / 512u) * 512u, 0);
    std::memcpy(vol.data() + 1024u, zip.data(), zip.size());

    DiskReader reader;
    reader.attachMemoryVolume(std::move(vol));
    FileRecord rec;
    rec.name = "brochure.docx";
    rec.category = "Document";
    rec.extension = "docx";
    rec.startSector = 2;
    rec.sizeBytes = zip.size();

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success) << preview.error;
    EXPECT_EQ(preview.kind, "text");
    EXPECT_EQ(preview.mime, "text/plain");
    const std::string text(preview.data.begin(), preview.data.end());
    EXPECT_NE(text.find("Byteback Large DOCX Preview Verified"), std::string::npos) << text;
}

TEST(PreviewReader, Ole2BinaryHighBytesNotDecodedAsTurkishCp1254) {
    // Construct an OLE2 .doc whose WordDocument stream contains ONLY binary bytes
    // >= 0xC0 (e.g. FAT sentinels / struct pointers 0xD0 0xDD 0xDE 0xF0 0xFD 0xFE 0xFF).
    // Preview must remain "binary" rather than hallucinating Turkish CP1254 gibberish!
    std::vector<uint8_t> doc(512 * 4, 0);
    auto wr16 = [&](size_t off, uint16_t v) { doc[off] = v & 0xFF; doc[off + 1] = (v >> 8) & 0xFF; };
    auto wr32 = [&](size_t off, uint32_t v) {
        doc[off] = v & 0xFF; doc[off + 1] = (v >> 8) & 0xFF;
        doc[off + 2] = (v >> 16) & 0xFF; doc[off + 3] = (v >> 24) & 0xFF;
    };
    const uint8_t sig[8] = {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1};
    std::memcpy(doc.data(), sig, 8);
    wr16(24, 0x003E); wr16(26, 0x0003); wr16(28, 0xFFFE);
    wr16(30, 9); wr16(32, 6);
    wr32(44, 1); wr32(48, 1); wr32(56, 4096);
    wr32(60, 0xFFFFFFFEu); wr32(68, 0xFFFFFFFEu);
    wr32(76, 0);
    for (size_t i = 1; i < 109; ++i) wr32(76 + i * 4, 0xFFFFFFFFu);

    wr32(512 + 0, 0xFFFFFFFDu);
    wr32(512 + 4, 0xFFFFFFFEu);
    wr32(512 + 8, 0xFFFFFFFEu);

    const std::string rootName = "Root Entry";
    for (size_t i = 0; i < rootName.size(); ++i) wr16(1024 + i * 2, static_cast<uint8_t>(rootName[i]));
    wr16(1024 + 64, static_cast<uint16_t>((rootName.size() + 1) * 2));
    doc[1024 + 66] = 5;
    wr32(1024 + 116, 0xFFFFFFFEu);

    const size_t wdDir = 1024 + 128;
    const std::string wdName = "WordDocument";
    for (size_t i = 0; i < wdName.size(); ++i) wr16(wdDir + i * 2, static_cast<uint8_t>(wdName[i]));
    wr16(wdDir + 64, static_cast<uint16_t>((wdName.size() + 1) * 2));
    doc[wdDir + 66] = 2;
    wr32(wdDir + 116, 2);
    wr32(wdDir + 120, 4096);

    const uint8_t binaryPattern[8] = {0xD0, 0xDD, 0xDE, 0xF0, 0xFD, 0xFE, 0xFF, 0xFF};
    for (size_t i = 0; i < 256; ++i) doc[1536 + i] = binaryPattern[i % 8];

    DiskReader reader;
    FileRecord rec;
    rec.name = "binary_only.doc";
    rec.category = "Document";
    rec.extension = "doc";
    rec.sizeBytes = doc.size();
    rec.residentData = doc;

    FilePreviewResult preview = readFilePreview(reader, rec);
    EXPECT_TRUE(preview.success);
    EXPECT_EQ(preview.kind, "binary") << "Binary high bytes >= 0xC0 must not be misinterpreted as text";

    // Now place genuine 8-bit ASCII/Latin-1 text ("Quarterly Report Caf\xE9 2026")
    // inside WordDocument and verify clean extraction as UTF-8 text.
    std::memset(doc.data() + 1536, 0, 512);
    const std::string latinText = "Quarterly Financial Report - Caf\xE9 2026";
    std::memcpy(doc.data() + 1536 + 32, latinText.data(), latinText.size());
    rec.residentData = doc;

    FilePreviewResult textPreview = readFilePreview(reader, rec);
    EXPECT_TRUE(textPreview.success);
    EXPECT_EQ(textPreview.kind, "text");
    const std::string extracted(textPreview.data.begin(), textPreview.data.end());
    EXPECT_NE(extracted.find("Quarterly Financial Report - Caf\xC3\xA9 2026"), std::string::npos) << extracted;
}
