#ifndef BYTEBACK_MEDIA_AUDIO_PLAYER_H
#define BYTEBACK_MEDIA_AUDIO_PLAYER_H

#include <QFuture>
#include <QObject>
#include <QString>
#include <QVector>

#include <cstdint>
#include <memory>

#include "preview_gate.h"

namespace byteback::shell {

struct AudioPlaybackControl;

// In-memory Media Foundation + WinMM audio preview player (zero temp files).
// - Reads up to 64 MiB in 256 KiB streaming chunks via PreviewGate SessionReadLease.
// - stop() is strictly non-blocking on the GUI thread (signals stop + waveOutReset).
// - ~MediaAudioPlayer() and waitForShutdown() join retired workers (<20 ms).
class MediaAudioPlayer : public QObject
{
    Q_OBJECT

public:
    explicit MediaAudioPlayer(QObject* parent = nullptr);
    ~MediaAudioPlayer() override;

    bool isPlaying() const { return playing_; }
    QString error() const { return error_; }
    qint64 positionMs() const { return positionMs_; }
    qint64 durationMs() const { return durationMs_; }
    double progress() const;

    void play(std::shared_ptr<PreviewGate> gate, qulonglong fileId);
    // Signals cancellation and resets the audio device immediately without
    // blocking the calling (GUI) thread.
    void stop();
    // Signals stop and joins every in-flight worker (called on session/app teardown).
    void waitForShutdown();

signals:
    void stateChanged();
    void progressChanged(qint64 positionMs, qint64 durationMs);

private:
    void pruneRetiredFutures();
    void updateProgress(int generation, qint64 positionMs, qint64 durationMs);
    void finishPlayback(int generation, const QString& error);

    bool playing_ = false;
    QString error_;
    qint64 positionMs_ = 0;
    qint64 durationMs_ = 0;
    int generation_ = 0;
    std::shared_ptr<AudioPlaybackControl> activeControl_;
    QFuture<void> activeFuture_;
    QVector<QFuture<void>> retiredFutures_;
};

} // namespace byteback::shell

#endif // BYTEBACK_MEDIA_AUDIO_PLAYER_H
