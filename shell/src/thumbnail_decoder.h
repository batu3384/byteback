#ifndef BYTEBACK_THUMBNAIL_DECODER_H
#define BYTEBACK_THUMBNAIL_DECODER_H

#include <QByteArray>
#include <QCache>
#include <QImage>
#include <QMutex>
#include <QString>

// Decodes hostile preview bytes into a thumbnail no larger than maxEdge on its
// longest side. Anything that is not a well-formed image within the pixel and
// memory caps yields a null image.
QImage decodeThumbnail(const QByteArray& bytes, int maxEdge);

// Thread-safe LRU of decoded images, bounded by the bytes they occupy. Decodes
// run on worker threads, so every access takes the lock.
class ThumbnailCache
{
public:
    static constexpr int kBudgetKilobytes = 64 * 1024;

    bool get(const QString& key, QImage& out);
    void put(const QString& key, const QImage& image);
    int count();

private:
    QMutex mutex_;
    QCache<QString, QImage> cache_{kBudgetKilobytes};
};

#endif // BYTEBACK_THUMBNAIL_DECODER_H
