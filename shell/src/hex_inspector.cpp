#include "hex_inspector.h"

#include <QCoreApplication>
#include <QDate>
#include <QDateTime>
#include <QRegularExpression>
#include <QTimeZone>
#include <QVariantMap>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "api/api_common.h"
#include "api/api_session.h"
#include "byteback_api.h"
#include "byteback_io.h"
#include "expert_format.h"
#include "search/hex_search.h"

namespace byteback::shell {

namespace {

bool openRawSourceReader(const QString& sourceId, byteback::DiskReader& reader, QString& errorOut)
{
    const QByteArray srcUtf8 = sourceId.toUtf8();
    const std::string srcStr(srcUtf8.constData(), static_cast<size_t>(srcUtf8.size()));
    if (byteback::api::isRaidSourceId(srcStr)) {
        std::string err;
        const auto raid = byteback::api::assembleRaidSet(srcStr, err);
        if (!raid) {
            errorOut = QString::fromUtf8(err.data(), static_cast<qsizetype>(err.size()));
            return false;
        }
        reader.setRaidBackend(raid);
        return true;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveSource(srcStr, drivePath, target, driveIndex)) {
        errorOut = QCoreApplication::translate("ScanController", "Invalid source identifier.");
        return false;
    }
    std::string err;
    const bool opened = !target.imagePath.empty()
        ? reader.attachEvidenceImage(target.imagePath, &err)
        : reader.openDrive(driveIndex);
    if (!opened) {
        errorOut = err.empty()
            ? QCoreApplication::translate("ScanController", "Could not open the source.")
            : QString::fromUtf8(err.data(), static_cast<qsizetype>(err.size()));
        return false;
    }
    return true;
}

QString formatFloat(double val, int precision)
{
    if (std::isnan(val)) return QStringLiteral("NaN");
    if (std::isinf(val)) return val < 0.0 ? QStringLiteral("-Inf") : QStringLiteral("+Inf");
    return QString::number(val, 'g', precision);
}

QString sanitizeSingleLine(const QString& raw)
{
    QString out;
    out.reserve(raw.size());
    for (const QChar c : raw) {
        const ushort u = c.unicode();
        if (u < 0x20 || u == 0x7F) {
            out += QLatin1Char('.');
        } else {
            out += c;
        }
    }
    return out;
}

} // namespace

QString formatHexLines(const QByteArray& buffer, qulonglong baseOffset)
{
    QString text;
    constexpr int kRow = 16;
    for (int i = 0; i < buffer.size(); i += kRow) {
        if (i > 0) text += QLatin1Char('\n');
        text += QString::asprintf("%08llx  ", static_cast<unsigned long long>(baseOffset + static_cast<qulonglong>(i)));
        const int end = std::min<int>(i + kRow, static_cast<int>(buffer.size()));
        for (int j = 0; j < kRow; ++j) {
            if (j == 8) text += QLatin1Char(' ');
            if (i + j < end) {
                text += QString::asprintf("%02x ", static_cast<unsigned char>(buffer.at(i + j)));
            } else {
                text += QStringLiteral("   ");
            }
        }
        text += QLatin1Char(' ');
        for (int j = i; j < end; ++j) {
            const unsigned char c = static_cast<unsigned char>(buffer.at(j));
            text += (c >= 0x20 && c <= 0x7e) ? QChar::fromLatin1(static_cast<char>(c)) : QLatin1Char('.');
        }
    }
    return text;
}

double computeShannonEntropy(const QByteArray& buffer)
{
    if (buffer.isEmpty()) {
        return 0.0;
    }
    return bb_calc_entropy(reinterpret_cast<const uint8_t*>(buffer.constData()),
                           static_cast<uint32_t>(buffer.size()));
}

QString readHexPrefixDump(PreviewGate& gate, qulonglong fileId, int dumpBytes)
{
    const SessionReadLease lease = gate.acquire();
    if (!lease.valid()) {
        return QString();
    }
    constexpr int kBufferBytes = 64 * 1024;
    QByteArray buffer(kBufferBytes, Qt::Uninitialized);
    const int n = bb_read_prefix(lease.session(), fileId,
                                 reinterpret_cast<uint8_t*>(buffer.data()), kBufferBytes);
    if (n < 0) {
        return QCoreApplication::translate("ScanController", "Could not read this file. %1")
            .arg(QString::fromUtf8(bb_last_error()));
    }
    buffer.truncate(n);
    return formatHexDump(buffer, dumpBytes);
}

HexPageResult readHexPage(PreviewGate* gate, const QString& sourceId,
                          qulonglong fileId, qulonglong offset,
                          int pageSize, bool rawSource)
{
    HexPageResult out;
    out.offset = offset;
    const uint32_t want = static_cast<uint32_t>(std::clamp(pageSize, 64, 4096));
    QByteArray buffer(static_cast<qsizetype>(want), Qt::Uninitialized);
    uint32_t got = 0;
    int rc = -1;

    if (rawSource) {
        if (sourceId.trimmed().isEmpty()) {
            out.error = QCoreApplication::translate("ScanController", "No source drive or image is loaded.");
            return out;
        }
        const QByteArray srcUtf8 = sourceId.toUtf8();
        rc = bb_read_source_range(srcUtf8.constData(), offset, want,
                                  reinterpret_cast<uint8_t*>(buffer.data()), &got);
    } else {
        if (gate == nullptr) {
            out.error = QCoreApplication::translate("ScanController", "No scan session is active.");
            return out;
        }
        const SessionReadLease lease = gate->acquire();
        if (!lease.valid()) {
            out.error = QCoreApplication::translate("ScanController", "No scan session is active.");
            return out;
        }
        rc = bb_read_file_range(lease.session(), fileId, offset, want,
                                reinterpret_cast<uint8_t*>(buffer.data()), &got);
    }

    if (rc != 0) {
        out.error = QString::fromUtf8(bb_last_error());
        return out;
    }

    buffer.truncate(static_cast<qsizetype>(got));
    out.rawBytes = buffer;
    out.text = formatHexLines(buffer, offset);
    out.bytesRead = static_cast<int>(got);
    out.entropy = computeShannonEntropy(buffer);
    return out;
}

bool parseHexSearchPattern(const QString& query, bool isHex,
                           QByteArray& needleOut, QString& errorOut)
{
    needleOut.clear();
    errorOut.clear();
    if (query.trimmed().isEmpty()) {
        errorOut = QCoreApplication::translate("ScanController", "Enter a hex or text pattern to search.");
        return false;
    }
    if (isHex) {
        QString cleaned = query;
        cleaned.remove(QLatin1Char(' '));
        cleaned.remove(QLatin1Char('\t'));
        cleaned.remove(QStringLiteral("0x"), Qt::CaseInsensitive);
        static const QRegularExpression kHexOnly(QStringLiteral("^[0-9A-Fa-f]+$"));
        if (cleaned.isEmpty() || (cleaned.size() % 2) != 0 || !kHexOnly.match(cleaned).hasMatch()) {
            errorOut = QCoreApplication::translate(
                "ScanController", "Enter an even number of valid hexadecimal characters (e.g. 89 50 4E 47).");
            return false;
        }
        needleOut = QByteArray::fromHex(cleaned.toLatin1());
    } else {
        needleOut = query.toUtf8();
    }
    if (needleOut.isEmpty() || needleOut.size() > static_cast<qsizetype>(byteback::kHexSearchMaxNeedle)) {
        needleOut.clear();
        errorOut = QCoreApplication::translate("ScanController", "Pattern must be between 1 and 64 bytes.");
        return false;
    }
    return true;
}

HexSearchResult searchSourceHex(const QString& sourceId, const QByteArray& needle,
                                const std::atomic<bool>& cancelFlag)
{
    HexSearchResult out;
    if (cancelFlag.load(std::memory_order_acquire)) {
        out.cancelled = true;
        return out;
    }
    if (sourceId.trimmed().isEmpty() || needle.isEmpty() ||
        needle.size() > static_cast<qsizetype>(byteback::kHexSearchMaxNeedle)) {
        out.error = QCoreApplication::translate("ScanController", "Invalid hex search parameters.");
        return out;
    }

    byteback::DiskReader reader;
    if (!openRawSourceReader(sourceId, reader, out.error)) {
        return out;
    }

    uint32_t ss = reader.getSectorSize();
    if (ss == 0) ss = 512;
    const uint64_t disk = reader.getDiskSize();
    const size_t needleLen = static_cast<size_t>(needle.size());
    if (disk < needleLen) {
        return out;
    }

    constexpr size_t kMaxHits = 64;
    const size_t overlap = needleLen - 1;
    std::vector<uint8_t> hay(overlap + byteback::kHexSearchChunk);
    size_t carryN = 0;
    uint64_t pos = 0;
    const auto* needleBytes = reinterpret_cast<const uint8_t*>(needle.constData());
    const uint8_t firstByte = needleBytes[0];

    while (pos < disk && static_cast<size_t>(out.hits.size()) < kMaxHits) {
        if (cancelFlag.load(std::memory_order_acquire)) {
            out.cancelled = true;
            return out;
        }
        uint32_t want = static_cast<uint32_t>(std::min<uint64_t>(byteback::kHexSearchChunk, disk - pos));
        byteback::ReadResult res;
        if (want >= ss && (want % ss) == 0) {
            res = reader.readSectors(pos, want, hay.data() + carryN);
        } else if (want >= ss) {
            want = (want / ss) * ss;
            res = reader.readSectors(pos, want, hay.data() + carryN);
        } else {
            res = reader.readBytes(pos, want, hay.data() + carryN);
        }
        if (byteback::ioUnread(res, want)) {
            carryN = 0;
            pos += want;
            continue;
        }

        const size_t totalLen = carryN + want;
        const uint8_t* begin = hay.data();
        const uint8_t* scanEnd = begin + totalLen - needleLen + 1;
        const uint8_t* cur = begin;

        while (cur < scanEnd && static_cast<size_t>(out.hits.size()) < kMaxHits) {
            const void* found = std::memchr(cur, firstByte, static_cast<size_t>(scanEnd - cur));
            if (found == nullptr) {
                break;
            }
            const auto* p = static_cast<const uint8_t*>(found);
            if (needleLen == 1 || std::memcmp(p + 1, needleBytes + 1, needleLen - 1) == 0) {
                const uint64_t hitOffset = pos - carryN + static_cast<uint64_t>(p - begin);
                out.hits.append(static_cast<qulonglong>(hitOffset));
            }
            cur = p + 1;
        }

        if (overlap == 0) {
            carryN = 0;
        } else if (totalLen >= overlap) {
            std::memmove(hay.data(), hay.data() + totalLen - overlap, overlap);
            carryN = overlap;
        } else {
            carryN = 0;
        }
        pos += want;
    }
    return out;
}

QString decodeHexTemplate(PreviewGate* gate, const QString& sourceId,
                          qulonglong fileId, qulonglong offset,
                          bool rawSource, const QString& templateName)
{
    constexpr uint32_t kCap = 4096;
    QByteArray buffer(static_cast<qsizetype>(kCap), Qt::Uninitialized);
    uint32_t got = 0;
    int rc = -1;

    if (rawSource) {
        if (sourceId.trimmed().isEmpty()) {
            return QString();
        }
        const QByteArray srcUtf8 = sourceId.toUtf8();
        rc = bb_read_source_range(srcUtf8.constData(), offset, kCap,
                                  reinterpret_cast<uint8_t*>(buffer.data()), &got);
    } else {
        if (gate == nullptr) {
            return QString();
        }
        const SessionReadLease lease = gate->acquire();
        if (!lease.valid()) {
            return QString();
        }
        rc = bb_read_file_range(lease.session(), fileId, offset, kCap,
                                reinterpret_cast<uint8_t*>(buffer.data()), &got);
    }

    if (rc != 0 || got == 0) {
        return QString();
    }

    const QByteArray nameUtf8 = templateName.toUtf8();
    QByteArray json(32768, Qt::Uninitialized);
    const int n = bb_hex_decode_template(
        reinterpret_cast<const uint8_t*>(buffer.constData()), got,
        nameUtf8.isEmpty() ? nullptr : nameUtf8.constData(),
        json.data(), static_cast<uint32_t>(json.size()));
    if (n <= 0) {
        return QString();
    }
    json.truncate(n);
    return QString::fromUtf8(json);
}

QVariantList decodeDataInterpreter(const QByteArray& bytes, int offsetInPage)
{
    QVariantList rows;
    if (bytes.isEmpty() || offsetInPage < 0 || offsetInPage >= bytes.size()) {
        return rows;
    }

    const auto* data = reinterpret_cast<const uint8_t*>(bytes.constData() + offsetInPage);
    const size_t avail = static_cast<size_t>(bytes.size() - offsetInPage);
    const QString dash = QStringLiteral("—");

    auto addRow = [&rows](const QString& label, const QString& value) {
        rows.append(QVariantMap{
            {QStringLiteral("label"), label},
            {QStringLiteral("value"), value}
        });
    };

    // Int8 / UInt8
    {
        const uint8_t u8 = data[0];
        int8_t i8 = 0;
        std::memcpy(&i8, &u8, 1);
        const QString hexByte = QString::number(u8, 16).toUpper().rightJustified(2, QLatin1Char('0'));
        addRow(QStringLiteral("Int8 / UInt8"),
               QStringLiteral("%1 / %2 (0x%3)")
                   .arg(static_cast<int>(i8))
                   .arg(static_cast<unsigned>(u8))
                   .arg(hexByte));
    }

    // Int16 / UInt16 LE / BE
    uint16_t u16le = 0;
    uint16_t u16be = 0;
    if (avail >= 2) {
        u16le = static_cast<uint16_t>(data[0]) |
                static_cast<uint16_t>(static_cast<uint16_t>(data[1]) << 8);
        u16be = static_cast<uint16_t>(static_cast<uint16_t>(data[0]) << 8) |
                static_cast<uint16_t>(data[1]);
        int16_t i16le = 0;
        int16_t i16be = 0;
        std::memcpy(&i16le, &u16le, 2);
        std::memcpy(&i16be, &u16be, 2);
        addRow(QStringLiteral("Int16 LE / BE"), QStringLiteral("%1 / %2").arg(i16le).arg(i16be));
        addRow(QStringLiteral("UInt16 LE / BE"), QStringLiteral("%1 / %2").arg(u16le).arg(u16be));
    } else {
        addRow(QStringLiteral("Int16 LE / BE"), dash);
        addRow(QStringLiteral("UInt16 LE / BE"), dash);
    }

    // Int32 / UInt32 LE / BE
    uint32_t u32le = 0;
    uint32_t u32be = 0;
    if (avail >= 4) {
        u32le = static_cast<uint32_t>(data[0]) |
                (static_cast<uint32_t>(data[1]) << 8) |
                (static_cast<uint32_t>(data[2]) << 16) |
                (static_cast<uint32_t>(data[3]) << 24);
        u32be = (static_cast<uint32_t>(data[0]) << 24) |
                (static_cast<uint32_t>(data[1]) << 16) |
                (static_cast<uint32_t>(data[2]) << 8) |
                static_cast<uint32_t>(data[3]);
        int32_t i32le = 0;
        int32_t i32be = 0;
        std::memcpy(&i32le, &u32le, 4);
        std::memcpy(&i32be, &u32be, 4);
        addRow(QStringLiteral("Int32 LE / BE"), QStringLiteral("%1 / %2").arg(i32le).arg(i32be));
        addRow(QStringLiteral("UInt32 LE / BE"), QStringLiteral("%1 / %2").arg(u32le).arg(u32be));
    } else {
        addRow(QStringLiteral("Int32 LE / BE"), dash);
        addRow(QStringLiteral("UInt32 LE / BE"), dash);
    }

    // Int64 / UInt64 LE / BE
    uint64_t u64le = 0;
    uint64_t u64be = 0;
    if (avail >= 8) {
        for (int i = 0; i < 8; ++i) {
            u64le |= static_cast<uint64_t>(data[i]) << (i * 8);
            u64be = (u64be << 8) | static_cast<uint64_t>(data[i]);
        }
        int64_t i64le = 0;
        int64_t i64be = 0;
        std::memcpy(&i64le, &u64le, 8);
        std::memcpy(&i64be, &u64be, 8);
        addRow(QStringLiteral("Int64 LE / BE"),
               QStringLiteral("%1 / %2")
                   .arg(static_cast<qlonglong>(i64le))
                   .arg(static_cast<qlonglong>(i64be)));
        addRow(QStringLiteral("UInt64 LE / BE"),
               QStringLiteral("%1 / %2")
                   .arg(static_cast<qulonglong>(u64le))
                   .arg(static_cast<qulonglong>(u64be)));
    } else {
        addRow(QStringLiteral("Int64 LE / BE"), dash);
        addRow(QStringLiteral("UInt64 LE / BE"), dash);
    }

    // Float32 LE
    if (avail >= 4) {
        float f32 = 0.0f;
        std::memcpy(&f32, &u32le, 4);
        addRow(QStringLiteral("Float32 LE"), formatFloat(static_cast<double>(f32), 7));
    } else {
        addRow(QStringLiteral("Float32 LE"), dash);
    }

    // Float64 LE
    if (avail >= 8) {
        double f64 = 0.0;
        std::memcpy(&f64, &u64le, 8);
        addRow(QStringLiteral("Float64 LE"), formatFloat(f64, 15));
    } else {
        addRow(QStringLiteral("Float64 LE"), dash);
    }

    // Unix32 UTC
    if (avail >= 4) {
        const QDateTime dt = QDateTime::fromSecsSinceEpoch(
            static_cast<qint64>(u32le), QTimeZone::utc());
        addRow(QStringLiteral("Unix32 UTC"),
               dt.isValid() ? dt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss 'UTC'")) : dash);
    } else {
        addRow(QStringLiteral("Unix32 UTC"), dash);
    }

    // Windows FILETIME UTC (100-ns ticks since 1601-01-01 00:00:00 UTC)
    if (avail >= 8) {
        constexpr uint64_t kTicksPerSec = 10000000ULL;
        constexpr int64_t kEpochDiffSecs = 11644473600LL;
        constexpr uint64_t kMaxFiletime = 2650467743999999999ULL; // 9999-12-31 23:59:59 UTC
        QString ftText = dash;
        if (u64le > 0 && u64le <= kMaxFiletime) {
            const int64_t secsSince1601 = static_cast<int64_t>(u64le / kTicksPerSec);
            const int64_t epochSecs = secsSince1601 - kEpochDiffSecs;
            const QDateTime dt = QDateTime::fromSecsSinceEpoch(epochSecs, QTimeZone::utc());
            if (dt.isValid()) {
                ftText = dt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss 'UTC'"));
            }
        }
        addRow(QStringLiteral("Windows FILETIME UTC"), ftText);
    } else {
        addRow(QStringLiteral("Windows FILETIME UTC"), dash);
    }

    // DOS Date/Time (FAT / ZIP: 16-bit LE time at +0, 16-bit LE date at +2)
    if (avail >= 4) {
        const uint16_t dosTime = u16le;
        const uint16_t dosDate = static_cast<uint16_t>(data[2]) |
                                 static_cast<uint16_t>(static_cast<uint16_t>(data[3]) << 8);
        const int second = static_cast<int>(dosTime & 0x1Fu) * 2;
        const int minute = static_cast<int>((dosTime >> 5) & 0x3Fu);
        const int hour = static_cast<int>((dosTime >> 11) & 0x1Fu);
        const int day = static_cast<int>(dosDate & 0x1Fu);
        const int month = static_cast<int>((dosDate >> 5) & 0x0Fu);
        const int year = 1980 + static_cast<int>((dosDate >> 9) & 0x7Fu);
        QString dosText = dash;
        if (QDate::isValid(year, month, day) && hour <= 23 && minute <= 59 && second <= 58) {
            dosText = QString::asprintf("%04d-%02d-%02d %02d:%02d:%02d",
                                        year, month, day, hour, minute, second);
        }
        addRow(QStringLiteral("DOS Date/Time"), dosText);
    } else {
        addRow(QStringLiteral("DOS Date/Time"), dash);
    }

    // UTF-8 preview (up to 32 bytes, stopped at NUL)
    {
        const size_t maxTake = std::min<size_t>(avail, 32u);
        size_t len = 0;
        while (len < maxTake && data[len] != 0) {
            ++len;
        }
        if (len > 0) {
            const QString decoded = sanitizeSingleLine(
                QString::fromUtf8(reinterpret_cast<const char*>(data), static_cast<qsizetype>(len)));
            addRow(QStringLiteral("UTF-8"), decoded.isEmpty() ? dash : decoded);
        } else {
            addRow(QStringLiteral("UTF-8"), dash);
        }
    }

    // UTF-16LE preview (up to 16 code units, stopped at NUL)
    if (avail >= 2) {
        const size_t maxUnits = std::min<size_t>(avail / 2u, 16u);
        std::vector<char16_t> units;
        units.reserve(maxUnits);
        for (size_t i = 0; i < maxUnits; ++i) {
            const char16_t cu = static_cast<char16_t>(
                static_cast<uint16_t>(data[i * 2u]) |
                (static_cast<uint16_t>(data[i * 2u + 1u]) << 8));
            if (cu == 0) {
                break;
            }
            units.push_back(cu);
        }
        if (!units.empty()) {
            const QString decoded = sanitizeSingleLine(
                QString::fromUtf16(units.data(), static_cast<qsizetype>(units.size())));
            addRow(QStringLiteral("UTF-16LE"), decoded.isEmpty() ? dash : decoded);
        } else {
            addRow(QStringLiteral("UTF-16LE"), dash);
        }
    } else {
        addRow(QStringLiteral("UTF-16LE"), dash);
    }

    return rows;
}

} // namespace byteback::shell
