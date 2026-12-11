#include <QByteArray>
#include <QString>
#include <QStringList>

#include <cstdio>

#include "expert_format.h"

namespace {

int failures = 0;

void check(bool ok, const char* name)
{
    if (!ok) {
        std::fprintf(stderr, "EXPERT_FORMAT_FAIL %s\n", name);
        ++failures;
    }
}

void hexDumpShowsOffsetsBytesAndAsciiColumn()
{
    const QByteArray bytes("ABC\x00\x7f", 5);
    const QString dump = formatHexDump(bytes, 512);
    const QStringList lines = dump.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    check(lines.size() == 1, "five bytes make one line");
    check(lines.value(0).startsWith(QStringLiteral("00000000  41 42 43 00 7f ")), "offset and hex bytes");
    check(lines.value(0).endsWith(QStringLiteral(" |ABC..|")), "ascii column shows dots for non-printable");
}

void hexDumpWrapsAtSixteenBytesAndRespectsTheLimit()
{
    const QByteArray bytes(40, 'x');
    const QStringList lines = formatHexDump(bytes, 40).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    check(lines.size() == 3, "forty bytes make three lines");
    check(lines.value(1).startsWith(QStringLiteral("00000010  ")), "second line starts at offset 16");
    check(lines.value(2).startsWith(QStringLiteral("00000020  ")), "third line starts at offset 32");
    check(formatHexDump(bytes, 16).split(QLatin1Char('\n'), Qt::SkipEmptyParts).size() == 1,
          "the byte limit caps the dump");
    check(formatHexDump(QByteArray(), 512).isEmpty(), "empty input yields an empty dump");
}

void csvFieldQuotesAndNeutralisesFormulas()
{
    check(csvField(QStringLiteral("plain")) == QStringLiteral("plain"), "plain field is unchanged");
    check(csvField(QStringLiteral("a,b")) == QStringLiteral("\"a,b\""), "comma forces quotes");
    check(csvField(QStringLiteral("say \"hi\"")) == QStringLiteral("\"say \"\"hi\"\"\""),
          "embedded quotes are doubled");
    check(csvField(QStringLiteral("=cmd|' /C calc'!A1")) == QStringLiteral("'=cmd|' /C calc'!A1"),
          "formula prefix is neutralised");
    check(csvField(QStringLiteral("-2+3")) == QStringLiteral("'-2+3"), "minus-led value is neutralised");
    check(csvField(QStringLiteral("line\nbreak")) == QStringLiteral("\"line\nbreak\""), "newline forces quotes");
}

void htmlEscapeNeutralisesMarkup()
{
    check(htmlEscape(QStringLiteral("<img src=x onerror=alert(1)>")) ==
              QStringLiteral("&lt;img src=x onerror=alert(1)&gt;"),
          "angle brackets become entities");
    check(htmlEscape(QStringLiteral("a & b \"c\" 'd'")) == QStringLiteral("a &amp; b &quot;c&quot; &#39;d&#39;"),
          "ampersand and quotes become entities");
    check(htmlEscape(QStringLiteral("plain name.txt")) == QStringLiteral("plain name.txt"),
          "plain text is unchanged");
}

} // namespace

int main()
{
    hexDumpShowsOffsetsBytesAndAsciiColumn();
    hexDumpWrapsAtSixteenBytesAndRespectsTheLimit();
    csvFieldQuotesAndNeutralisesFormulas();
    htmlEscapeNeutralisesMarkup();
    if (failures != 0) {
        return 1;
    }
    std::printf("EXPERT_FORMAT_OK\n");
    return 0;
}
