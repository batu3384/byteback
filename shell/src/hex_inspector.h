#ifndef BYTEBACK_HEX_INSPECTOR_H
#define BYTEBACK_HEX_INSPECTOR_H

#include <QByteArray>
#include <QString>
#include <QVariantList>

#include <atomic>

#include "preview_gate.h"

namespace byteback::shell {

struct HexPageResult {
    QString text;
    QByteArray rawBytes;
    qulonglong offset = 0;
    int bytesRead = 0;
    double entropy = 0.0;
    QString error;
};

struct HexSearchResult {
    QVariantList hits;
    QString error;
    bool cancelled = false;
};

// Formats a hex+ASCII table (16 bytes/row) starting at baseOffset.
QString formatHexLines(const QByteArray& buffer, qulonglong baseOffset);

// Computes Shannon entropy in bits/byte (0.0..8.0) via engine facade.
double computeShannonEntropy(const QByteArray& buffer);

// Reads the prefix of a scanned file under a SessionReadLease and formats up
// to dumpBytes as a hex dump.
QString readHexPrefixDump(PreviewGate& gate, qulonglong fileId, int dumpBytes = 512);

// Reads one hex page either from a scanned file (rawSource == false, via
// PreviewGate SessionReadLease) or directly from a raw source drive/image
// (rawSource == true, works even with no active scan session).
HexPageResult readHexPage(PreviewGate* gate, const QString& sourceId,
                          qulonglong fileId, qulonglong offset,
                          int pageSize, bool rawSource);

// Validates and parses a user-supplied hex or UTF-8 search pattern (1..64 bytes).
bool parseHexSearchPattern(const QString& query, bool isHex,
                           QByteArray& needleOut, QString& errorOut);

// Searches a raw source (physical drive, image, or RAID) for up to 64 hits of
// needle, checking cancelFlag on every 1 MiB chunk so teardown aborts cleanly.
HexSearchResult searchSourceHex(const QString& sourceId, const QByteArray& needle,
                                const std::atomic<bool>& cancelFlag);

// Reads up to 4 KiB at offset (raw source or scanned file) and decodes a
// binary structure template into JSON via bb_hex_decode_template.
QString decodeHexTemplate(PreviewGate* gate, const QString& sourceId,
                          qulonglong fileId, qulonglong offset,
                          bool rawSource, const QString& templateName);

// Live Data Interpreter: decodes Int8/UInt8, Int16/UInt16/Int32/UInt32/
// Int64/UInt64 (LE/BE), Float32/Float64 (LE), Unix32 UTC, Windows FILETIME UTC,
// DOS Date/Time, UTF-8, and UTF-16LE at offsetInPage into {label, value} rows.
QVariantList decodeDataInterpreter(const QByteArray& bytes, int offsetInPage);

} // namespace byteback::shell

#endif // BYTEBACK_HEX_INSPECTOR_H
