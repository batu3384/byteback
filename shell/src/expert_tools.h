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

struct RaidPreviewOutcome {
    QString hexText;
    bool fsConfirmed = false;
    QString error;
};

struct EwfVerifyOutcome {
    bool ok = false;
    QString message;
};

struct RemoteProbeOutcome {
    QVariantList drives;
    QString error;
};

// Expert tools that work on a source by id, without a scan session: a
// signature search for lost partitions, disk imaging, and RAID layout checks.
// All run off the GUI thread and report through properties.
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
    Q_PROPERTY(QString imageSha256 READ imageSha256 NOTIFY imageChanged)
    Q_PROPERTY(qulonglong imageBadSectors READ imageBadSectors NOTIFY imageChanged)
    Q_PROPERTY(QString imagePhase READ imagePhase NOTIFY imageChanged)
    Q_PROPERTY(qulonglong imageSpeedBps READ imageSpeedBps NOTIFY imageChanged)
    Q_PROPERTY(QVariantList imageHeatmap READ imageHeatmap NOTIFY imageChanged)
    Q_PROPERTY(QString imageMapPath READ imageMapPath NOTIFY imageChanged)
    Q_PROPERTY(QString imageError READ imageError NOTIFY imageChanged)
    Q_PROPERTY(bool imageIsEwf READ imageIsEwf NOTIFY imageChanged)
    // Report of the last RAID check: valid, level, levelIndex, members, stripeBytes,
    // dataOffsetSectors, algorithm, confidence, filesystemConfirmed, memberOrder.
    Q_PROPERTY(QVariantMap raidReport READ raidReport NOTIFY raidChanged)
    Q_PROPERTY(bool raidSearching READ raidSearching NOTIFY raidChanged)
    Q_PROPERTY(QString raidError READ raidError NOTIFY raidChanged)
    Q_PROPERTY(bool raidPreviewLoading READ raidPreviewLoading NOTIFY raidPreviewChanged)
    Q_PROPERTY(QString raidPreviewText READ raidPreviewText NOTIFY raidPreviewChanged)
    Q_PROPERTY(bool raidPreviewFsConfirmed READ raidPreviewFsConfirmed NOTIFY raidPreviewChanged)
    Q_PROPERTY(QString raidPreviewError READ raidPreviewError NOTIFY raidPreviewChanged)
    Q_PROPERTY(QVariantList remoteDrives READ remoteDrives NOTIFY remoteProbeChanged)
    Q_PROPERTY(bool remoteProbing READ remoteProbing NOTIFY remoteProbeChanged)
    Q_PROPERTY(QString remoteError READ remoteError NOTIFY remoteProbeChanged)
    Q_PROPERTY(bool ewfVerifying READ ewfVerifying NOTIFY ewfVerifyChanged)
    Q_PROPERTY(bool ewfVerifyOk READ ewfVerifyOk NOTIFY ewfVerifyChanged)
    Q_PROPERTY(QString ewfVerifyMessage READ ewfVerifyMessage NOTIFY ewfVerifyChanged)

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
    QString imageSha256() const;
    qulonglong imageBadSectors() const;
    QString imageError() const;
    QString imagePhase() const;
    qulonglong imageSpeedBps() const;
    QVariantList imageHeatmap() const;
    QString imageMapPath() const;
    bool imageIsEwf() const;
    QVariantMap raidReport() const;
    bool raidSearching() const;
    QString raidError() const;
    bool raidPreviewLoading() const;
    QString raidPreviewText() const;
    bool raidPreviewFsConfirmed() const;
    QString raidPreviewError() const;
    QVariantList remoteDrives() const;
    bool remoteProbing() const;
    QString remoteError() const;
    bool ewfVerifying() const;
    bool ewfVerifyOk() const;
    QString ewfVerifyMessage() const;

    // Reads the layout of a RAID set from its member sources (2 to 16). Detection only.
    Q_INVOKABLE void detectRaid(const QStringList& sources);
    // Live preview of a candidate RAID configuration (assembles in memory off GUI thread).
    Q_INVOKABLE void previewRaidCandidate(const QStringList& sources, int level,
                                          qulonglong stripeBytes, qulonglong offsetSectors,
                                          int algorithm, const QVariantList& order,
                                          qulonglong readOffset = 0);
    Q_INVOKABLE void resetRaidPreview();

    // Searches the whole source for partitions the table no longer lists.
    Q_INVOKABLE void findLostPartitions(const QString& sourceId);
    Q_INVOKABLE void stopLostSearch();
    Q_INVOKABLE void resetLostPartitions();

    // Images the source to destPath (a new file). ewf selects the E01 format.
    Q_INVOKABLE void startImage(const QString& sourceId, const QString& destPath, bool ewf,
                                bool allowResume = true, bool reversePass = false, int maxRetries = 0);
    // Polls the live rescue snapshot into the image heatmap properties.
    Q_INVOKABLE void refreshImageHeatmap();
    Q_INVOKABLE bool hasPartialImage(const QString& destPath) const;
    Q_INVOKABLE void stopImage();
    Q_INVOKABLE void resetImageState();

    // Verifies an Expert Witness (.E01) image file's MD5 digest off the GUI thread.
    // Probe a byteback-agent on the LAN: verifies the pairing token and lists
    // the agent's drives. On success the facade remembers the token in process
    // memory, so a scan can then start on "remote://host:port/diskN" ids.
    Q_INVOKABLE void probeRemoteAgent(const QString& host, int port, const QString& token);
    Q_INVOKABLE void resetRemoteProbe();
    Q_INVOKABLE void verifyEwfImage(const QString& path);
    Q_INVOKABLE void resetEwfVerify();

signals:
    void lostChanged();
    void imageChanged();
    void raidChanged();
    void raidPreviewChanged();
    void remoteProbeChanged();
    void ewfVerifyChanged();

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
    QString imageSha256_;
    qulonglong imageBadSectors_ = 0;
    QString imagePhase_;
    qulonglong imageSpeedBps_ = 0;
    QVariantList imageHeatmap_;
    QString imageMapPath_;
    QString imageError_;
    bool imageIsEwf_ = false;
    int imageGeneration_ = 0;

    QVariantMap raidReport_;
    bool raidSearching_ = false;
    QString raidError_;
    int raidGeneration_ = 0;
    QFuture<RaidOutcome> raidFuture_;

    bool raidPreviewLoading_ = false;
    QString raidPreviewText_;
    bool raidPreviewFsConfirmed_ = false;
    QString raidPreviewError_;
    int raidPreviewGeneration_ = 0;
    QFuture<RaidPreviewOutcome> raidPreviewFuture_;

    bool ewfVerifying_ = false;
    bool ewfVerifyOk_ = false;
    QString ewfVerifyMessage_;
    int ewfVerifyGeneration_ = 0;
    QVariantList remoteDrives_;
    bool remoteProbing_ = false;
    QString remoteError_;
    int remoteGeneration_ = 0;
    QFuture<RemoteProbeOutcome> remoteFuture_;
    QFuture<EwfVerifyOutcome> ewfVerifyFuture_;
};

#endif // BYTEBACK_EXPERT_TOOLS_H
