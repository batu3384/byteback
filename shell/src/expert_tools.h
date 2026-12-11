#ifndef BYTEBACK_EXPERT_TOOLS_H
#define BYTEBACK_EXPERT_TOOLS_H

#include <QFuture>
#include <QObject>
#include <QString>
#include <QVariantList>

#include <atomic>
#include <cstdint>
#include <memory>

struct bb_image_job;
struct ImageContext;

struct LostOutcome {
    QVariantList partitions;
    QString error;
};

struct RaidOutcome {
    QVariantMap report;
    QString error;
};

// Expert tools that work on a source by id, without a scan session: a
// signature search for lost partitions and disk imaging. Both run off the GUI
// thread and report through properties.
class ExpertTools : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QVariantList lostPartitions READ lostPartitions NOTIFY lostChanged)
    Q_PROPERTY(bool lostSearching READ lostSearching NOTIFY lostChanged)
    Q_PROPERTY(int lostProgress READ lostProgress NOTIFY lostChanged)
    Q_PROPERTY(QString lostError READ lostError NOTIFY lostChanged)
    Q_PROPERTY(bool imageRunning READ imageRunning NOTIFY imageChanged)
    // Engine image status (see bb_image_status) once a run has ended; -1 before any run.
    Q_PROPERTY(int imageState READ imageState NOTIFY imageChanged)
    Q_PROPERTY(int imageProgress READ imageProgress NOTIFY imageChanged)
    Q_PROPERTY(QString imageMd5 READ imageMd5 NOTIFY imageChanged)
    Q_PROPERTY(QString imageError READ imageError NOTIFY imageChanged)
    // Report of the last RAID check: valid, level, members, stripeBytes, confidence,
    // filesystemConfirmed, memberOrder. Empty before any check.
    Q_PROPERTY(QVariantMap raidReport READ raidReport NOTIFY raidChanged)
    Q_PROPERTY(bool raidSearching READ raidSearching NOTIFY raidChanged)
    Q_PROPERTY(QString raidError READ raidError NOTIFY raidChanged)

public:
    explicit ExpertTools(QObject* parent = nullptr);
    ~ExpertTools() override;

    QVariantList lostPartitions() const;
    bool lostSearching() const;
    int lostProgress() const;
    QString lostError() const;
    bool imageRunning() const;
    int imageState() const;
    int imageProgress() const;
    QString imageMd5() const;
    QString imageError() const;
    QVariantMap raidReport() const;
    bool raidSearching() const;
    QString raidError() const;

    // Reads the layout of a RAID set from its member sources (2 to 16). Detection only.
    Q_INVOKABLE void detectRaid(const QStringList& sources);

    // Searches the whole source for partitions the table no longer lists.
    Q_INVOKABLE void findLostPartitions(const QString& sourceId);
    Q_INVOKABLE void stopLostSearch();

    // Images the source to destPath (a new file). ewf selects the E01 format.
    Q_INVOKABLE void startImage(const QString& sourceId, const QString& destPath, bool ewf);
    Q_INVOKABLE void stopImage();

signals:
    void lostChanged();
    void imageChanged();
    void raidChanged();

private:
    static int lostContinue(uint64_t current, uint64_t total, void* user);
    static void imageProgress(uint64_t current, uint64_t total, void* user);
    void reportLostProgress(int generation, int percent);
    void finishImage(int generation);

    QVariantList lostPartitions_;
    bool lostSearching_ = false;
    int lostProgress_ = 0;
    QString lostError_;
    int lostGeneration_ = 0;
    std::atomic<bool> lostStop_{false};
    QFuture<LostOutcome> lostFuture_;

    bb_image_job* imageJob_ = nullptr;
    std::unique_ptr<ImageContext> imageContext_;
    bool imageRunning_ = false;
    int imageState_ = -1;
    int imageProgress_ = 0;
    QString imageMd5_;
    QString imageError_;
    int imageGeneration_ = 0;

    QVariantMap raidReport_;
    bool raidSearching_ = false;
    QString raidError_;
    int raidGeneration_ = 0;
    QFuture<RaidOutcome> raidFuture_;
};

#endif // BYTEBACK_EXPERT_TOOLS_H
