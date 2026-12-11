#ifndef BYTEBACK_SCAN_CONTROLLER_H
#define BYTEBACK_SCAN_CONTROLLER_H

#include <QFuture>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "byteback_api.h"
#include "expert_tools.h"
#include "recovery_model.h"
#include "results_model.h"

class QTemporaryDir;

namespace byteback::shell {
struct PreviewGate;
}

struct ContentOutcome {
    QVariantList matches;
    QString error;
};

class ScanController : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(State state READ state NOTIFY stateChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(int filesFound READ filesFound NOTIFY filesFoundChanged)
    Q_PROPERTY(ResultsModel* resultsModel READ resultsModel CONSTANT)
    Q_PROPERTY(bool scanDbOnEvidence READ scanDbOnEvidence NOTIFY scanDbOnEvidenceChanged)
    Q_PROPERTY(bool deepScan READ deepScan NOTIFY stateChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
    Q_PROPERTY(bool recoveryRunning READ recoveryRunning NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveryDone READ recoveryDone NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveryTotal READ recoveryTotal NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveredCount READ recoveredCount NOTIFY recoveryChanged)
    Q_PROPERTY(QString recoveryError READ recoveryError NOTIFY recoveryChanged)
    Q_PROPERTY(QString recoveryFolder READ recoveryFolder NOTIFY recoveryChanged)
    Q_PROPERTY(RecoveryModel* recoveryResults READ recoveryResults CONSTANT)
    Q_PROPERTY(QVariantList partitions READ partitions NOTIFY driveInfoChanged)
    Q_PROPERTY(QString partitionError READ partitionError NOTIFY driveInfoChanged)
    Q_PROPERTY(QVariantMap health READ health NOTIFY driveInfoChanged)
    Q_PROPERTY(bool driveInfoLoading READ driveInfoLoading NOTIFY driveInfoChanged)
    Q_PROPERTY(ExpertTools* tools READ tools CONSTANT)
    Q_PROPERTY(QString sourceId READ sourceId NOTIFY stateChanged)
    Q_PROPERTY(QVariantList contentMatches READ contentMatches NOTIFY contentChanged)
    Q_PROPERTY(bool contentSearching READ contentSearching NOTIFY contentChanged)
    Q_PROPERTY(QString contentError READ contentError NOTIFY contentChanged)

public:
    enum State {
        Idle = 0,
        Scanning,
        Paused,
        Completed,
        Failed
    };
    Q_ENUM(State)

    explicit ScanController(QObject* parent = nullptr);
    ~ScanController() override;

    // Called once at startup, before QML loads. The session pointer is published
    // through this gate so image previews read the live session safely.
    static void bindPreviewGate(std::shared_ptr<byteback::shell::PreviewGate> gate);

    State state() const;
    double progress() const;
    int filesFound() const;
    ResultsModel* resultsModel();
    bool scanDbOnEvidence() const;
    // Pause and resume are offered for deep scans only: the engine rejects
    // resuming a quick scan.
    bool deepScan() const;
    QString errorMessage() const;
    bool recoveryRunning() const;
    int recoveryDone() const;
    int recoveryTotal() const;
    int recoveredCount() const;
    QString recoveryError() const;
    QString recoveryFolder() const;
    RecoveryModel* recoveryResults();

    QVariantList partitions() const;
    QString partitionError() const;
    QVariantMap health() const;
    bool driveInfoLoading() const;

    // Recovers every selected file into destination. Only one batch runs at a time.
    Q_INVOKABLE void startRecovery(const QString& destination);

    // Expert view: raw bytes of one result, the activity log check, and a CSV
    // export of every result. Each returns plain text for the view, or "" on failure.
    Q_INVOKABLE QString hexDump(qulonglong fileId);
    Q_INVOKABLE QString verifyActivityLog();
    Q_INVOKABLE QString exportResultsCsv(const QString& folder);
    Q_INVOKABLE QString writeReport(const QString& folder);

    // BB_ENCRYPTION_* for the start of a drive or image; negative when detection fails.
    Q_INVOKABLE int detectEncryption(const QString& driveId);

    // Reads the partition table and SMART health of the scanned drive off the GUI thread.
    Q_INVOKABLE void loadDriveInfo();

    // Finds files whose content contains query, off the GUI thread. Only one search runs at a time.
    Q_INVOKABLE void searchContent(const QString& query, bool useRegex);
    Q_INVOKABLE void stopContentSearch();
    ExpertTools* tools();
    QString sourceId() const;
    QVariantList contentMatches() const;
    bool contentSearching() const;
    QString contentError() const;

public slots:
    // secret unlocks an encrypted source (BitLocker password or recovery key, LUKS passphrase).
    void startScan(const QString& driveId, bool deep = true, const QString& secret = QString());
    void cancel();
    void pause();
    void resume();

signals:
    void stateChanged();
    void progressChanged();
    void filesFoundChanged();
    void scanDbOnEvidenceChanged();
    void errorMessageChanged();
    void recoveryChanged();
    void driveInfoChanged();
    void contentChanged();

protected:
    // Protected rather than private so lifecycle tests can drive the state
    // reducer directly; production callers still only see the slots above.
    void handleScanEvent(bb_scan_event_kind kind, const QString& error);

    struct FacadeMessage {
        enum class Type {
            Progress,
            Results,
            Event
        };

        Type type = Type::Progress;
        bb_scan_progress progress{};
        uint32_t streamedCount = 0;
        bb_scan_event_kind eventKind = BB_SCAN_EVENT_FAILED;
        QString error;
    };

    // Same protection rationale as handleScanEvent: the generation-absorption
    // pins drive the delivery path directly instead of racing a live scan.
    void deliverFacadeMessage(FacadeMessage message);

private:
    static void progressCallback(const bb_scan_progress* progress, void* user);
    static void resultsCallback(const bb_file_entry* batch, uint32_t count, void* user);
    static void eventCallback(bb_scan_event_kind kind, const char* error, void* user);
    static void recoveryProgressCallback(uint32_t done, uint32_t total, void* user);
    static void recoveryResultCallback(const bb_recover_result* result, void* user);
    void setRecoveryProgress(int done, int total);
    void appendRecoveryResult(const QString& outcome, bool recovered);
    void finishRecoveryIfDone();

    void postFacadeMessage(FacadeMessage message);
    void destroySession();
    void setState(State state);
    void setProgress(double progress);
    void setFilesFound(int filesFound);
    void setScanDbOnEvidence(bool onEvidence);
    void setErrorMessage(const QString& errorMessage);

    static std::shared_ptr<byteback::shell::PreviewGate> previewGate_;

    ResultsModel resultsModel_;
    RecoveryModel recoveryResults_;
    QStringList recoveryNames_;
    int recoveryIndex_ = 0;
    int recoveryDone_ = 0;
    int recoveryTotal_ = 0;
    int recoveredCount_ = 0;
    bool recoveryRunning_ = false;
    QString recoveryError_;
    QString recoveryFolder_;
    QString driveId_;
    QVariantList partitions_;
    QString partitionError_;
    QVariantMap health_;
    bool driveInfoLoading_ = false;
    int driveInfoGeneration_ = 0;
    QVariantList contentMatches_;
    QString contentError_;
    bool contentSearching_ = false;
    int contentGeneration_ = 0;
    QFuture<ContentOutcome> contentFuture_;
    std::shared_ptr<std::atomic<bool>> contentStop_;
    ExpertTools tools_;
    bb_scan_session* session_ = nullptr;
    std::unique_ptr<QTemporaryDir> scanDir_;
    State state_ = Idle;
    bool terminalEventSeen_ = false;
    bool scanDbOnEvidence_ = false;
    bool deepScan_ = true;
    double progress_ = 0.0;
    int filesFound_ = 0;
    QString errorMessage_;
};

namespace byteback::shell {

// Test-visible pure part of scan-db placement. rootPath is a volume root;
// diskNumbers is the physical-extent classification for that volume. Only
// classified roots disjoint from the scanned physical disk are returned.
struct ScanDbVolumeCandidate {
    QString rootPath;
    std::optional<std::vector<int>> diskNumbers;
};

bool diskNumberSetsOverlap(const std::vector<int>& a, const std::vector<int>& b);
QVector<QString> nonEvidenceRoots(int scannedDriveIndex,
                                  const QVector<ScanDbVolumeCandidate>& candidates);

} // namespace byteback::shell

#endif // BYTEBACK_SCAN_CONTROLLER_H
