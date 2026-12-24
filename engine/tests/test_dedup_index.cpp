#include "scan/dedup_index.h"
#include <gtest/gtest.h>

using namespace byteback;

namespace {
FileRecord makeRec(const char* source, uint64_t start, uint64_t end) {
    FileRecord r;
    r.source = source;
    r.startSector = start;
    r.endSector = end;
    r.confidence = 80;
    r.name = "rec";
    return r;
}
} // namespace

// CA-009 regression: the old query lower_bound'ed a startSector-sorted vector
// with an endSector comparator. With a long-span entry early in the vector the
// binary search could land past it and a carve living inside its span leaked
// through as a "new" file.
TEST(DedupIndex, LongSpanEntryIsFoundByMismatchedOrderQuery) {
    DedupIndex idx;
    idx.observe(makeRec("ntfs_mft", 0, 10));
    FileRecord longSpan = makeRec("ntfs_mft", 20, 200000);
    longSpan.path = "/Users/big.mov";
    longSpan.name = "big.mov";
    idx.observe(longSpan);
    idx.observe(makeRec("ntfs_mft", 30, 40));
    idx.observe(makeRec("ntfs_mft", 50, 60));

    FileRecord carve = makeRec("carver", 100, 110); // inside the long span
    EXPECT_TRUE(idx.markDuplicate(carve));
    EXPECT_EQ(carve.source, "carver_duplicate");
    EXPECT_EQ(carve.path, "/dup_of/Users/big.mov");
}

TEST(DedupIndex, CarverDuplicateMarksOverlappingCarveOfCarve) {
    DedupIndex idx;
    FileRecord first = makeRec("carver", 20, 200000);
    EXPECT_FALSE(idx.markDuplicate(first)); // registers the span

    FileRecord second = makeRec("carver", 100, 110); // inside the first span
    EXPECT_TRUE(idx.markDuplicate(second));
    EXPECT_EQ(second.source, "carver_duplicate");
}

TEST(DedupIndex, MarksOverlappingCarveAsDuplicate) {
    DedupIndex idx;
    FileRecord mft;
    mft.source = "ntfs_mft";
    mft.startSector = 100;
    mft.endSector = 108;
    mft.sizeBytes = 4096;
    mft.confidence = 90;
    mft.path = "/Users/photo.jpg";
    mft.name = "photo.jpg";
    idx.observe(mft);

    FileRecord carve;
    carve.source = "carver";
    carve.startSector = 102;
    carve.endSector = 110;
    carve.sizeBytes = 4096;
    carve.confidence = 80;
    carve.name = "carved_0_102.jpg";

    EXPECT_TRUE(idx.markDuplicate(carve));
    EXPECT_EQ(carve.source, "carver_duplicate");
    EXPECT_EQ(carve.path, "/dup_of/Users/photo.jpg");
}

TEST(DedupIndex, KeepsDistinctCarveWhenNoOverlap) {
    DedupIndex idx;
    FileRecord mft;
    mft.source = "fat";
    mft.startSector = 100;
    mft.endSector = 108;
    mft.confidence = 80;
    idx.observe(mft);

    FileRecord carve;
    carve.source = "carver";
    carve.startSector = 500;
    carve.endSector = 520;
    carve.confidence = 70;
    EXPECT_FALSE(idx.markDuplicate(carve));
    EXPECT_EQ(carve.source, "carver");
}

TEST(DedupIndex, HighConfidenceCarveStillDupOfMetadata) {
    DedupIndex idx;
    FileRecord mft;
    mft.source = "ntfs_mft";
    mft.startSector = 100;
    mft.endSector = 108;
    mft.sizeBytes = 4096;
    mft.confidence = 70;
    mft.path = "/Users/photo.jpg";
    mft.name = "photo.jpg";
    idx.observe(mft);

    FileRecord carve;
    carve.source = "carver";
    carve.startSector = 100;
    carve.endSector = 108;
    carve.sizeBytes = 4096;
    carve.confidence = 98; // inflated — must not beat metadata
    carve.name = "carved_0_100.jpg";

    EXPECT_TRUE(idx.markDuplicate(carve));
    EXPECT_EQ(carve.source, "carver_duplicate");
    EXPECT_LE(carve.confidence, 35);
}

TEST(DedupIndex, LoadFromRecordsHydratesResumeDedup) {
    DedupIndex idx;
    FileRecord mft;
    mft.source = "ntfs_mft";
    mft.startSector = 200;
    mft.endSector = 210;
    mft.sizeBytes = 4096;
    mft.confidence = 90;
    mft.path = "/Users/photo.jpg";
    mft.name = "photo.jpg";
    idx.loadFromRecords({mft});

    FileRecord carve;
    carve.source = "carver";
    carve.startSector = 205;
    carve.endSector = 212;
    carve.sizeBytes = 4096;
    carve.confidence = 75;
    EXPECT_TRUE(idx.markDuplicate(carve));
    EXPECT_EQ(carve.source, "carver_duplicate");
}

TEST(DedupIndex, MarksOverlappingCarveAgainstPriorCarve) {
    DedupIndex idx;
    FileRecord first;
    first.source = "carver";
    first.startSector = 300;
    first.endSector = 310;
    first.sizeBytes = 5120;
    first.confidence = 80;
    first.name = "carved_a.jpg";
    EXPECT_FALSE(idx.markDuplicate(first));

    FileRecord second;
    second.source = "carver";
    second.startSector = 305;
    second.endSector = 315;
    second.sizeBytes = 5120;
    second.confidence = 75;
    second.name = "carved_b.jpg";
    EXPECT_TRUE(idx.markDuplicate(second));
    EXPECT_EQ(second.source, "carver_duplicate");
}

// P0-6: identical content at disjoint sectors is a duplicate even when the
// sector-overlap heuristics see nothing.
TEST(DedupIndex, SameContentHashAtDisjointSectorsIsDuplicate) {
    DedupIndex idx;
    FileRecord first = makeRec("carver", 1000, 1010);
    first.contentHash = "d41d8cd98f00b204e9800998ecf8427e";
    first.sizeBytes = 4096;
    EXPECT_FALSE(idx.markDuplicate(first));

    FileRecord second = makeRec("carver", 5000, 5010);
    second.contentHash = "d41d8cd98f00b204e9800998ecf8427e";
    second.sizeBytes = 4096;
    EXPECT_TRUE(idx.markDuplicate(second));
    EXPECT_EQ(second.source, "carver_duplicate");
    EXPECT_EQ(second.path, "/dup_of/content");
}

// Prefix-collision guard: the hash covers first min(64KB, size) bytes, so two
// files sharing a prefix (same EXIF header, zero-padded DB pages) but with
// DIFFERENT sizes are distinct — hash alone must not demote a real file.
TEST(DedupIndex, SameHashDifferentSizeIsNotDuplicate) {
    DedupIndex idx;
    FileRecord first = makeRec("carver", 1000, 1010);
    first.contentHash = "prefixcollision";
    first.sizeBytes = 65536;
    EXPECT_FALSE(idx.markDuplicate(first));

    FileRecord second = makeRec("carver", 5000, 5010);
    second.contentHash = "prefixcollision";
    second.sizeBytes = 900000; // same 64KB prefix, different real size
    EXPECT_FALSE(idx.markDuplicate(second));
    EXPECT_EQ(second.source, "carver");
}

// Resume (loadFromRecords) must rehydrate content hashes too — an identical
// payload re-carved after resume at disjoint sectors is still a duplicate.
TEST(DedupIndex, LoadFromRecordsRehydratesContentHashes) {
    DedupIndex idx;
    FileRecord persisted = makeRec("carver", 1000, 1010);
    persisted.contentHash = "d41d8cd98f00b204e9800998ecf8427e";
    idx.loadFromRecords({persisted});

    FileRecord again = makeRec("carver", 5000, 5010);
    again.contentHash = "d41d8cd98f00b204e9800998ecf8427e";
    EXPECT_TRUE(idx.markDuplicate(again));
    EXPECT_EQ(again.source, "carver_duplicate");
}

// A resumed carve re-reads the span behind its checkpoint and finds the same
// files again. Rows already stored for this scan must be recognised exactly —
// not re-inserted as extra "duplicate" rows that inflate every count.
TEST(DedupIndex, StoredCarveIsRecognisedAfterResumeHydrate) {
    FileRecord stored = makeRec("carver", 100, 108);
    stored.sizeBytes = 4096;
    FileRecord storedDup = makeRec("carver_duplicate", 300, 308);
    storedDup.sizeBytes = 4096;
    FileRecord meta = makeRec("ntfs_mft", 500, 508);
    meta.sizeBytes = 4096;

    DedupIndex idx;
    idx.loadFromRecords({stored, storedDup, meta});

    FileRecord again = makeRec("carver", 100, 108);
    again.sizeBytes = 4096;
    EXPECT_TRUE(idx.isStoredCarve(again));
    FileRecord againDup = makeRec("carver", 300, 308); // re-found before dedup marks it
    againDup.sizeBytes = 4096;
    EXPECT_TRUE(idx.isStoredCarve(againDup));

    FileRecord otherSize = makeRec("carver", 100, 116);
    otherSize.sizeBytes = 8192;
    EXPECT_FALSE(idx.isStoredCarve(otherSize));
    FileRecord otherOffset = again;
    otherOffset.startByteOffset = 7;
    EXPECT_FALSE(idx.isStoredCarve(otherOffset));
    FileRecord carveOverMeta = makeRec("carver", 500, 508); // same span as a metadata row: not a stored carve
    carveOverMeta.sizeBytes = 4096;
    EXPECT_FALSE(idx.isStoredCarve(carveOverMeta));
    EXPECT_FALSE(idx.isStoredCarve(meta));

    idx.clear();
    EXPECT_FALSE(idx.isStoredCarve(again));
}

TEST(DedupIndex, LoadFromRecordsSortsUnsortedCarvesAndBuildsPrefixMaxEnd) {
    // Load unsorted carves with a long-span carve preceding a short-span carve,
    // verifying loadFromRecords sorts and populates prefixMaxEnd before lookup.
    FileRecord late = makeRec("carver", 500, 520);
    late.sizeBytes = 10240;
    FileRecord wide = makeRec("carver", 100, 400);
    wide.sizeBytes = 153600;
    FileRecord narrow = makeRec("carver", 120, 130);
    narrow.sizeBytes = 5120;

    DedupIndex idx;
    idx.loadFromRecords({late, narrow, wide});

    FileRecord probe = makeRec("carver", 250, 260);
    probe.sizeBytes = 5120;
    EXPECT_TRUE(idx.markDuplicate(probe));
    EXPECT_EQ(probe.source, "carver_duplicate");

    // clear() must also drop rehydrated content hashes.
    FileRecord withHash = makeRec("carver", 800, 810);
    withHash.contentHash = "0123456789abcdef0123456789abcdef";
    idx.loadFromRecords({withHash});
    idx.clear();
    FileRecord fresh = makeRec("carver", 900, 910);
    fresh.contentHash = "0123456789abcdef0123456789abcdef";
    EXPECT_FALSE(idx.markDuplicate(fresh));
}

// 100K-entry interval-tree test: a huge container spanning across >70,000
// short files MUST still be found (proves the old kMaxWindowScan = 65536
// blind spot is completely eliminated).
TEST(DedupIndex, AugmentedIntervalTreeFindsLongSpanAcross100kEntries) {
    DedupIndex idx;

    // 10 GiB-scale metadata container spanning sectors [100, 20'971'620].
    FileRecord container = makeRec("ntfs_mft", 100, 20971620);
    container.sizeBytes = 10ull * 1024ull * 1024ull * 1024ull;
    container.path = "/Volumes/Archive/big_container.mp4";
    container.name = "big_container.mp4";
    idx.observe(container);

    // Insert 100,000 short metadata files strictly inside the container's span,
    // far more than the old 65,536 linear window cap.
    for (uint64_t i = 0; i < 100000; ++i) {
        FileRecord small = makeRec("ntfs_mft", 1000 + i * 20, 1000 + i * 20 + 4);
        small.sizeBytes = 2048;
        small.name = "small.bin";
        idx.observe(small);
    }

    // Query near the middle/end of the 10 GiB container, past all 100K short entries.
    FileRecord carveInside = makeRec("carver", 15000000, 15000015);
    carveInside.sizeBytes = 8192;
    EXPECT_TRUE(idx.markDuplicate(carveInside));
    EXPECT_EQ(carveInside.source, "carver_duplicate");
    EXPECT_EQ(carveInside.path, "/dup_of/Volumes/Archive/big_container.mp4");

    // Non-overlapping carve beyond the container must remain distinct.
    FileRecord carveOutside = makeRec("carver", 25000000, 25000015);
    carveOutside.sizeBytes = 8192;
    EXPECT_FALSE(idx.markDuplicate(carveOutside));
    EXPECT_EQ(carveOutside.source, "carver");
}

// Embedded thumbnail guard: a small enclosed carve must NOT suppress the much
// larger parent container, yet a real full-size sibling carve overlapping both
// MUST still mark a duplicate.
TEST(DedupIndex, EmbeddedThumbnailDoesNotSuppressParentNorHideRealDuplicate) {
    DedupIndex idx;

    // Small embedded EXIF/preview thumbnail inside [1000, 2000].
    FileRecord thumb = makeRec("carver", 1010, 1018);
    thumb.sizeBytes = 4096;
    EXPECT_FALSE(idx.markDuplicate(thumb));

    // Parent container wholly enclosing the thumbnail (> 2x span) survives.
    FileRecord parent = makeRec("carver", 1000, 2000);
    parent.sizeBytes = 512000;
    EXPECT_FALSE(idx.markDuplicate(parent));
    EXPECT_EQ(parent.source, "carver");

    // Second carve matching the parent (and also enclosing the thumbnail) MUST
    // be detected as duplicate of the parent, not excused by the thumbnail.
    FileRecord parentDup = makeRec("carver", 1000, 2000);
    parentDup.sizeBytes = 512000;
    EXPECT_TRUE(idx.markDuplicate(parentDup));
    EXPECT_EQ(parentDup.source, "carver_duplicate");
    EXPECT_EQ(parentDup.path, "/dup_of/carve");
}

// Composite (contentHash, sizeBytes) dedup: two distinct sizes sharing a 64 KiB
// prefix hash must BOTH track independently without overwriting each other.
TEST(DedupIndex, SamePrefixHashDifferentSizesTrackIndependently) {
    DedupIndex idx;
    const std::string sharedPrefixHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    FileRecord smallA = makeRec("carver", 100, 110);
    smallA.contentHash = sharedPrefixHash;
    smallA.sizeBytes = 65536;
    EXPECT_FALSE(idx.markDuplicate(smallA));

    FileRecord largeA = makeRec("carver", 500, 600);
    largeA.contentHash = sharedPrefixHash;
    largeA.sizeBytes = 500000;
    EXPECT_FALSE(idx.markDuplicate(largeA));

    // Second large file with same hash + large size MUST be duplicate of largeA.
    FileRecord largeB = makeRec("carver", 900, 1000);
    largeB.contentHash = sharedPrefixHash;
    largeB.sizeBytes = 500000;
    EXPECT_TRUE(idx.markDuplicate(largeB));
    EXPECT_EQ(largeB.source, "carver_duplicate");
    EXPECT_EQ(largeB.path, "/dup_of/content");

    // Second small file with same hash + small size MUST be duplicate of smallA.
    FileRecord smallB = makeRec("carver", 1200, 1210);
    smallB.contentHash = sharedPrefixHash;
    smallB.sizeBytes = 65536;
    EXPECT_TRUE(idx.markDuplicate(smallB));
    EXPECT_EQ(smallB.source, "carver_duplicate");
}

// Streaming observeHydrationRow populates metadata intervals, carve intervals,
// stored-carve lookup, and composite content hashes with O(1) temporary RAM.
TEST(DedupIndex, ObserveHydrationRowStreamsAllDedupState) {
    DedupIndex idx;
    idx.observeHydrationRow(100, 200, 0, 51200, 90, "ntfs_mft", "/docs/report.pdf", "report.pdf", "");
    idx.observeHydrationRow(500, 520, 128, 10240, 80, "carver", "/carved/a.jpg", "a.jpg",
                            "0123456789abcdef0123456789abcdef");
    idx.observeHydrationRow(700, 710, 0, 4096, 30, "carver_duplicate", "/dup_of/carve", "b.jpg", "");

    // Stored carve checks (exact startSector, startByteOffset, sizeBytes).
    FileRecord storedA = makeRec("carver", 500, 520);
    storedA.startByteOffset = 128;
    storedA.sizeBytes = 10240;
    EXPECT_TRUE(idx.isStoredCarve(storedA));

    FileRecord storedDup = makeRec("carver", 700, 710);
    storedDup.sizeBytes = 4096;
    EXPECT_TRUE(idx.isStoredCarve(storedDup));

    // Overlap with hydrated metadata interval.
    FileRecord overMeta = makeRec("carver", 120, 140);
    overMeta.sizeBytes = 10240;
    EXPECT_TRUE(idx.markDuplicate(overMeta));
    EXPECT_EQ(overMeta.path, "/dup_of/docs/report.pdf");

    // Exact content hash + size match hydrated from carve row.
    FileRecord sameContent = makeRec("carver", 2000, 2020);
    sameContent.sizeBytes = 10240;
    sameContent.contentHash = "0123456789abcdef0123456789abcdef";
    EXPECT_TRUE(idx.markDuplicate(sameContent));
    EXPECT_EQ(sameContent.path, "/dup_of/content");

    // Different size with same hash must NOT collide.
    FileRecord diffSize = makeRec("carver", 3000, 3040);
    diffSize.sizeBytes = 20480;
    diffSize.contentHash = "0123456789abcdef0123456789abcdef";
    EXPECT_FALSE(idx.markDuplicate(diffSize));
}
