#include "thumbnail_decoder.h"

#include <QBuffer>
#include <QImageReader>
#include <QMutexLocker>
#include <QSize>

namespace {

// Matches the decoder's own limits: a 16 megapixel ceiling and a 32 MB
// allocation cap, so a hostile header cannot exhaust memory.
constexpr qint64 kMaxPixels = 16LL * 1024 * 1024;
constexpr int kAllocationLimitMb = 32;

} // namespace

QImage decodeThumbnail(const QByteArray& bytes, int maxEdge)
{
    if (bytes.isEmpty() || maxEdge <= 0) {
        return {};
    }
    QBuffer buffer;
    buffer.setData(bytes);
    if (!buffer.open(QIODevice::ReadOnly)) {
        return {};
    }
    QImageReader reader(&buffer);
    reader.setAutoTransform(true);
    reader.setAllocationLimit(kAllocationLimitMb);
    const QSize size = reader.size();
    if (!size.isValid() || size.width() <= 0 || size.height() <= 0) {
        return {};
    }
    if (static_cast<qint64>(size.width()) * size.height() > kMaxPixels) {
        return {};
    }
    const double scale = qMin(1.0, static_cast<double>(maxEdge) / qMax(size.width(), size.height()));
    reader.setScaledSize(QSize(qMax(1, qRound(size.width() * scale)),
                               qMax(1, qRound(size.height() * scale))));
    return reader.read();
}

bool ThumbnailCache::get(const QString& key, QImage& out)
{
    QMutexLocker lock(&mutex_);
    QImage* hit = cache_.object(key);
    if (hit == nullptr) {
        return false;
    }
    out = *hit;
    return true;
}

void ThumbnailCache::put(const QString& key, const QImage& image)
{
    QMutexLocker lock(&mutex_);
    const auto cost = static_cast<int>(qMax<qsizetype>(1, image.sizeInBytes() / 1024));
    cache_.insert(key, new QImage(image), cost);
}

int ThumbnailCache::count()
{
    QMutexLocker lock(&mutex_);
    return static_cast<int>(cache_.count());
}
