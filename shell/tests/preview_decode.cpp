#include <QBuffer>
#include <QImage>
#include <QImageWriter>

#include <algorithm>
#include <cstdio>
#include <string>

#include "thumbnail_decoder.h"

namespace {

int failures = 0;

void check(bool ok, const char* name)
{
    if (!ok) {
        std::fprintf(stderr, "THUMBNAIL_DECODE_FAIL %s\n", name);
        ++failures;
    }
}

QByteArray encode(const QImage& image, const char* format)
{
    QByteArray bytes;
    QBuffer buffer(&bytes);
    buffer.open(QIODevice::WriteOnly);
    QImageWriter writer(&buffer, format);
    writer.write(image);
    return bytes;
}

QImage sample(int width, int height)
{
    QImage image(width, height, QImage::Format_RGB32);
    image.fill(qRgb(40, 120, 200));
    return image;
}

// PNG IHDR keeps width and height big-endian at offsets 16 and 20.
void setPngSize(QByteArray& png, quint32 width, quint32 height)
{
    for (int i = 0; i < 4; ++i) {
        png[16 + i] = static_cast<char>((width >> (24 - 8 * i)) & 0xff);
        png[20 + i] = static_cast<char>((height >> (24 - 8 * i)) & 0xff);
    }
}

void pngIsBoundedToTheRequestedEdge()
{
    const QImage thumb = decodeThumbnail(encode(sample(400, 300), "png"), 160);
    check(!thumb.isNull(), "png decodes");
    check(thumb.width() == 160 && thumb.height() == 120, "png keeps aspect within the edge");
}

void jpegDecodes()
{
    const QImage thumb = decodeThumbnail(encode(sample(320, 200), "jpg"), 160);
    check(!thumb.isNull() && std::max(thumb.width(), thumb.height()) <= 160, "jpeg decodes within edge");
}

void smallImageIsNotUpscaled()
{
    const QImage thumb = decodeThumbnail(encode(sample(40, 30), "png"), 160);
    check(thumb.width() == 40 && thumb.height() == 30, "small image keeps its size");
}

void randomBytesAreNull()
{
    QByteArray junk(512, '\0');
    for (int i = 0; i < junk.size(); ++i) {
        junk[i] = static_cast<char>((i * 31) % 251);
    }
    check(decodeThumbnail(junk, 160).isNull(), "random bytes yield no thumbnail");
    check(decodeThumbnail(QByteArray(), 160).isNull(), "empty bytes yield no thumbnail");
}

void truncatedJpegIsBoundedOrNull()
{
    const QByteArray full = encode(sample(640, 480), "jpg");
    const QImage thumb = decodeThumbnail(full.left(full.size() * 2 / 5), 160);
    check(thumb.isNull() || std::max(thumb.width(), thumb.height()) <= 160,
          "truncated jpeg stays bounded or null");
}

void oversizedHeaderIsRejected()
{
    QByteArray png = encode(sample(16, 16), "png");
    setPngSize(png, 65536, 65536);
    check(decodeThumbnail(png, 160).isNull(), "header claiming 4 gigapixels is rejected");
}

void zeroEdgeIsNull()
{
    check(decodeThumbnail(encode(sample(16, 16), "png"), 0).isNull(), "zero edge yields no thumbnail");
}

// A 1 MB image costs 1024 KB, so the budget holds exactly kBudgetKilobytes / 1024 of them.
void cacheEvictsLeastRecentlyUsedWithinByteBudget()
{
    ThumbnailCache cache;
    const QImage big(1024, 256, QImage::Format_ARGB32_Premultiplied);
    const int fits = ThumbnailCache::kBudgetKilobytes / 1024;
    for (int i = 0; i < fits + 36; ++i) {
        cache.put(QStringLiteral("key-%1").arg(i), big);
    }
    check(cache.count() == fits, "cache holds exactly its byte budget");
    QImage out;
    check(!cache.get(QStringLiteral("key-0"), out), "oldest entry was evicted");
    check(cache.get(QStringLiteral("key-%1").arg(fits + 35), out) && out.width() == 1024,
          "newest entry is served");
}

} // namespace

int main()
{
    pngIsBoundedToTheRequestedEdge();
    jpegDecodes();
    smallImageIsNotUpscaled();
    randomBytesAreNull();
    truncatedJpegIsBoundedOrNull();
    oversizedHeaderIsRejected();
    zeroEdgeIsNull();
    cacheEvictsLeastRecentlyUsedWithinByteBudget();
    if (failures != 0) {
        return 1;
    }
    std::printf("THUMBNAIL_DECODE_OK\n");
    return 0;
}
