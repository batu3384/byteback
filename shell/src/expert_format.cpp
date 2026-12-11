#include "expert_format.h"

namespace {

constexpr int kBytesPerLine = 16;

}

QString formatHexDump(const QByteArray& bytes, int maxBytes)
{
    const int count = qMin(static_cast<int>(bytes.size()), maxBytes);
    QString out;
    for (int offset = 0; offset < count; offset += kBytesPerLine) {
        const int width = qMin(kBytesPerLine, count - offset);
        out += QStringLiteral("%1  ").arg(offset, 8, 16, QLatin1Char('0'));
        QString ascii;
        for (int i = 0; i < kBytesPerLine; ++i) {
            if (i < width) {
                const auto byte = static_cast<unsigned char>(bytes.at(offset + i));
                out += QStringLiteral("%1 ").arg(static_cast<int>(byte), 2, 16, QLatin1Char('0'));
                ascii += (byte >= 0x20 && byte < 0x7f) ? QChar(static_cast<char16_t>(byte)) : QLatin1Char('.');
            } else {
                out += QStringLiteral("   ");
            }
            if (i == 7) {
                out += QLatin1Char(' ');
            }
        }
        out += QStringLiteral(" |%1|\n").arg(ascii);
    }
    return out;
}

QString htmlEscape(const QString& value)
{
    QString out;
    out.reserve(value.size());
    for (const QChar c : value) {
        switch (c.unicode()) {
        case '&': out += QStringLiteral("&amp;"); break;
        case '<': out += QStringLiteral("&lt;"); break;
        case '>': out += QStringLiteral("&gt;"); break;
        case '"': out += QStringLiteral("&quot;"); break;
        case '\'': out += QStringLiteral("&#39;"); break;
        default: out += c;
        }
    }
    return out;
}

QString csvField(const QString& value)
{
    QString field = value;
    if (!field.isEmpty()) {
        const QChar first = field.at(0);
        if (first == QLatin1Char('=') || first == QLatin1Char('+') || first == QLatin1Char('-') ||
            first == QLatin1Char('@') || first == QLatin1Char('\t') || first == QLatin1Char('\r')) {
            field.prepend(QLatin1Char('\''));
        }
    }
    const bool needsQuotes = field.contains(QLatin1Char(',')) || field.contains(QLatin1Char('"')) ||
                             field.contains(QLatin1Char('\n')) || field.contains(QLatin1Char('\r'));
    if (!needsQuotes) {
        return field;
    }
    field.replace(QLatin1Char('"'), QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(field);
}
