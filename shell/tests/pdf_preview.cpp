// Offline proof for the WinRT PDF preview wrapper: a hand-built one-page PDF
// must render a non-null image and report exactly one page; garbage and
// truncated input must fail cleanly.
#include "pdf_preview.h"

#include <QByteArray>
#include <QImage>
#include <cstdio>

using namespace byteback::shell;

namespace {

QByteArray minimalPdf()
{
    // One blank 200x200 page, valid xref table. Offsets are fixed up below.
    QByteArray out;
    auto obj = [&](int num, const QByteArray& body) {
        out += QByteArray::number(num) + " 0 obj\n" + body + "\nendobj\n";
    };
    const int xrefAt0 = 0;
    (void)xrefAt0;
    out += "%PDF-1.4\n";
    const int off1 = out.size();
    obj(1, "<</Type/Catalog/Pages 2 0 R>>");
    const int off2 = out.size();
    obj(2, "<</Type/Pages/Kids[3 0 R]/Count 1>>");
    const int off3 = out.size();
    obj(3, "<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 4 0 R/Resources<</ProcSet[/PDF/Text]>>>>");
    const int off4 = out.size();
    obj(4, "<</Length 0>>\nstream\n\nendstream");
    const int xrefAt = out.size();
    out += "xref\n0 5\n0000000000 65535 f \n";
    auto ent = [&](int off) {
        out += QByteArray::number(off).rightJustified(10, '0') + " 00000 n \n";
    };
    ent(off1); ent(off2); ent(off3); ent(off4);
    out += "trailer\n<</Size 5/Root 1 0 R>>\nstartxref\n" +
           QByteArray::number(xrefAt) + "\n%%EOF\n";
    return out;
}

} // namespace

int main()
{
    const QByteArray pdf = minimalPdf();

#ifndef _WIN32
    // POSIX pdf preview is a deliberate stub in this generation (Windows uses
    // WinRT, which needs no bundled renderer; the pinned Qt install carries
    // no QtPdf). Pin the stub contract instead of render output: no crash on
    // any input, always null, count zero.
    if (!renderPdfPage(pdf, 0, 512).isNull()) {
        std::fprintf(stderr, "stub must render null\n");
        return 1;
    }
    if (probePdfPageCount(pdf) != 0) {
        std::fprintf(stderr, "stub must report zero pages\n");
        return 1;
    }
    renderPdfPage("not a pdf at all", 0, 512);
    renderPdfPage(pdf.left(pdf.size() / 2), 0, 512);
    std::fprintf(stderr, "PDF_PREVIEW_OK\n");
    return 0;
#endif

    int count = probePdfPageCount(pdf);
    if (count != 1) {
        std::fprintf(stderr, "probe count=%d\n", count);
        return 1;
    }

    int renderCount = 0;
    const QImage img = renderPdfPage(pdf, 0, 512, &renderCount);
    if (img.isNull()) {
        std::fprintf(stderr, "render null\n");
        return 1;
    }
    if (renderCount != 1) {
        std::fprintf(stderr, "render count=%d\n", renderCount);
        return 1;
    }
    if (img.width() <= 0 || img.width() > 1024) {
        std::fprintf(stderr, "implausible width=%d\n", img.width());
        return 1;
    }

    // Out-of-range page: null, no crash.
    if (!renderPdfPage(pdf, 5, 512).isNull()) {
        std::fprintf(stderr, "page 5 should be null\n");
        return 1;
    }
    // Garbage input: null.
    if (!renderPdfPage("not a pdf at all", 0, 512).isNull()) {
        std::fprintf(stderr, "garbage should be null\n");
        return 1;
    }
    // Truncated mid-file: must not crash; result may be null.
    renderPdfPage(pdf.left(pdf.size() / 2), 0, 512);

    std::fprintf(stderr, "PDF_PREVIEW_OK\n");
    return 0;
}
