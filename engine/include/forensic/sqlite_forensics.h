#pragma once

// SQLite Deleted-Row / Freeblock / Freelist / WAL Forensics & Mobile Artifact
// Parser (Disk Drill 6.3 / UFS Explorer Pro 10 parity).

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {
namespace forensic {

struct SqliteCarvedRecord {
    std::string source;   // "freeblock", "unallocated", "freelist", "wal"
    uint32_t pageNumber = 0;
    uint32_t offsetInPage = 0;
    std::vector<std::string> fields;
};

struct MobileArtifactSummary {
    std::string kind; // "ios_sms", "ios_contacts", "ios_calls", "whatsapp", "generic_sqlite"
    size_t liveCount = 0;
    size_t deletedCount = 0;
    std::string json; // structured UTF-8 JSON report
};

// Scan raw SQLite 3 B-tree leaf pages (freeblocks + unallocated cell space),
// freelist pages, and optional companion "-wal" file to recover deleted records.
std::vector<SqliteCarvedRecord> carveSqliteDeletedRecords(const std::string& dbPath,
                                                          size_t maxRecords = 2000u);

// Open a SQLite database (iOS sms.db, AddressBook.sqlitedb, CallHistory.storedata,
// WhatsApp ChatStorage.sqlite / msgstore.db, or generic SQLite), extract structured
// live records + raw deleted/WAL carved records, and format as UTF-8 JSON.
bool extractMobileArtifacts(const std::string& dbPath, MobileArtifactSummary& out, std::string& errOut);

} // namespace forensic
} // namespace byteback
