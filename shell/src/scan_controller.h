#ifndef BYTEBACK_SCAN_CONTROLLER_H
#define BYTEBACK_SCAN_CONTROLLER_H

#include <QByteArray>
#include <QFuture>
#include <QJsonObject>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#include "byteback_api.h"
#include "expert_tools.h"
#include "hex_inspector.h"
#include "media_audio_player.h"
#include "recovery_model.h"
#include "results_model.h"
#include "session_store.h"
#include "virtual_mount_win.h"

class QTemporaryDir;

namespace byteback::shell {
struct PreviewGate;
}

struct ContentOutcome {
    QVariantList matches;
    QString error;
};

struct AsyncSessionHolder {
    std::mutex mutex;
    bb_scan_session* session = nullptr;
    bool adopted = false;
};

struct AsyncStartOutcome {
    bool ok = false;
    int encryptionKind = 0;
    QString error;
};

struct AsyncOpenOutcome {
    bool ok = false;
    int resumable = 0;
    double progress = 0.0;
    int encryptionKind = 0;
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
    Q_PROPERTY(bool deepScan READ deepScan NOTIFY deepScanChanged)
    Q_PROPERTY(bool openedSessionResumable READ openedSessionResumable NOTIFY stateChanged)
    Q_PROPERTY(int sessionToken READ sessionToken NOTIFY sessionTokenChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
    Q_PROPERTY(bool recoveryRunning READ recoveryRunning NOTIFY recoveryChanged)
    Q_PROPERTY(bool recoveryCancelled READ recoveryCancelled NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveryDone READ recoveryDone NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveryTotal READ recoveryTotal NOTIFY recoveryChanged)
    Q_PROPERTY(int recoveredCount READ recoveredCount NOTIFY recoveryChanged)
    Q_PROPERTY(int skippedCount READ skippedCount NOTIFY recoveryChanged)
    Q_PROPERTY(QString recoveryError READ recoveryError NOTIFY recoveryChanged)
    Q_PROPERTY(QString recoveryFolder READ recoveryFolder NOTIFY recoveryChanged)
    Q_PROPERTY(RecoveryModel* recoveryResults READ recoveryResults CONSTANT)
    Q_PROPERTY(QVariantList partitions READ partitions NOTIFY driveInfoChanged)
    Q_PROPERTY(QString partitionError READ partitionError NOTIFY driveInfoChanged)
    Q_PROPERTY(QVariantMap health READ health NOTIFY driveInfoChanged)
    Q_PROPERTY(bool driveInfoLoading READ driveInfoLoading NOTIFY driveInfoChanged)
    Q_PROPERTY(ExpertTools* tools READ tools CONSTANT)
    Q_PROPERTY(QString sourceId READ sourceId NOTIFY sourceIdChanged)
    Q_PROPERTY(QString sourceLabel READ sourceLabel NOTIFY sourceIdChanged)
    Q_PROPERTY(QVariantList contentMatches READ contentMatches NOTIFY contentChanged)
    Q_PROPERTY(bool contentSearching READ contentSearching NOTIFY contentChanged)
    Q_PROPERTY(QString contentError READ contentError NOTIFY contentChanged)
    Q_PROPERTY(QVariantList recentSessions READ recentSessions NOTIFY recentSessionsChanged)
    Q_PROPERTY(QVariantMap interruptedSession READ interruptedSession NOTIFY recentSessionsChanged)
    Q_PROPERTY(bool sessionOpening READ sessionOpening NOTIFY sessionOpeningChanged)
    Q_PROPERTY(QString language READ language NOTIFY languageChanged)
    Q_PROPERTY(bool isElevated READ isElevated CONSTANT)
    Q_PROPERTY(bool signaturesLoaded READ signaturesLoaded CONSTANT)
    Q_PROPERTY(int activeSignatureCount READ activeSignatureCount NOTIFY signaturesChanged)
    Q_PROPERTY(int uniqueSignatureFormats READ uniqueSignatureFormats NOTIFY signaturesChanged)
    Q_PROPERTY(QString customSignaturePath READ customSignaturePath NOTIFY signaturesChanged)
    Q_PROPERTY(qulonglong bytesScanned READ bytesScanned NOTIFY progressChanged)
    Q_PROPERTY(qulonglong bytesTotal READ bytesTotal NOTIFY progressChanged)
    Q_PROPERTY(int scanElapsedSeconds READ scanElapsedSeconds NOTIFY progressChanged)
    Q_PROPERTY(double scanRateBytesPerSec READ scanRateBytesPerSec NOTIFY progressChanged)
    Q_PROPERTY(int contentProgress READ contentProgress NOTIFY contentChanged)
    Q_PROPERTY(int probedEncryption READ probedEncryption NOTIFY encryptionProbeChanged)
    Q_PROPERTY(bool encryptionProbing READ encryptionProbing NOTIFY encryptionProbeChanged)
    Q_PROPERTY(bool trimProbing READ trimProbing NOTIFY trimProbeChanged)
    Q_PROPERTY(QVariantMap trimInfo READ trimInfo NOTIFY trimProbeChanged)
    Q_PROPERTY(bool expertBusy READ expertBusy NOTIFY expertBusyChanged)
    Q_PROPERTY(QString expertStatusText READ expertStatusText NOTIFY expertBusyChanged)
    Q_PROPERTY(bool expertStatusError READ expertStatusError NOTIFY expertBusyChanged)
    Q_PROPERTY(bool hexLoading READ hexLoading NOTIFY hexChanged)
    Q_PROPERTY(QString hexDumpText READ hexDumpText NOTIFY hexChanged)
    Q_PROPERTY(qulonglong hexOffset READ hexOffset NOTIFY hexChanged)
    Q_PROPERTY(int hexBytesRead READ hexBytesRead NOTIFY hexChanged)
    Q_PROPERTY(double hexEntropy READ hexEntropy NOTIFY hexChanged)
    Q_PROPERTY(QVariantList hexSearchHits READ hexSearchHits NOTIFY hexChanged)
    Q_PROPERTY(QString hexError READ hexError NOTIFY hexChanged)
    Q_PROPERTY(QVariantList hexInterpreterRows READ hexInterpreterRows NOTIFY hexChanged)
    Q_PROPERTY(int hexCursorOffset READ hexCursorOffset NOTIFY hexChanged)
    Q_PROPERTY(QString hexTemplateJson READ hexTemplateJson NOTIFY hexTemplateChanged)
    Q_PROPERTY(bool hexTemplateLoading READ hexTemplateLoading NOTIFY hexTemplateChanged)
    Q_PROPERTY(QString textPreview READ textPreview NOTIFY textPreviewChanged)
    Q_PROPERTY(bool textPreviewLoading READ textPreviewLoading NOTIFY textPreviewChanged)
    Q_PROPERTY(int pdfPageCount READ pdfPageCount NOTIFY pdfPageCountChanged)
    Q_PROPERTY(bool pdfPageCountLoading READ pdfPageCountLoading NOTIFY pdfPageCountChanged)
    Q_PROPERTY(qulonglong selectedTotalBytes READ selectedTotalBytes NOTIFY selectedTotalBytesChanged)
    Q_PROPERTY(qulonglong destAvailableBytes READ destAvailableBytes NOTIFY destAvailableBytesChanged)
    Q_PROPERTY(QVariantList timelineEvents READ timelineEvents NOTIFY forensicTelemetryChanged)
    Q_PROPERTY(qulonglong scanBadSectorCount READ scanBadSectorCount NOTIFY forensicTelemetryChanged)
    Q_PROPERTY(QVariantList scanBadSectorLbas READ scanBadSectorLbas NOTIFY forensicTelemetryChanged)
    Q_PROPERTY(bool audioPlaying READ audioPlaying NOTIFY audioPreviewChanged)
    Q_PROPERTY(QString audioError READ audioError NOTIFY audioPreviewChanged)
    Q_PROPERTY(qint64 audioPositionMs READ audioPositionMs NOTIFY audioPreviewChanged)
    Q_PROPERTY(qint64 audioDurationMs READ audioDurationMs NOTIFY audioPreviewChanged)
    Q_PROPERTY(double audioProgress READ audioProgress NOTIFY audioPreviewChanged)
    Q_PROPERTY(bool virtualMountActive READ virtualMountActive NOTIFY virtualMountChanged)
    Q_PROPERTY(bool virtualMountAvailable READ virtualMountAvailable CONSTANT)
    Q_PROPERTY(bool virtualMountBusy READ virtualMountBusy NOTIFY virtualMountChanged)
    Q_PROPERTY(QString virtualMountPoint READ virtualMountPoint NOTIFY virtualMountChanged)
    Q_PROPERTY(QString virtualMountStatus READ virtualMountStatus NOTIFY virtualMountChanged)
    Q_PROPERTY(QStringList availableMountLetters READ availableMountLetters NOTIFY virtualMountChanged)
    Q_PROPERTY(bool hideKnownOs READ hideKnownOs WRITE setHideKnownOs NOTIFY hideKnownOsChanged)
    Q_PROPERTY(int thermalLimitC READ thermalLimitC WRITE setThermalLimitC NOTIFY scanProtectionChanged)
    Q_PROPERTY(QString runtimeImagePath READ runtimeImagePath WRITE setRuntimeImagePath NOTIFY scanProtectionChanged)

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
    static void setSignaturesLoaded(bool loaded);

    bool isElevated() const;
    bool signaturesLoaded() const;
    int activeSignatureCount() const;
    int uniqueSignatureFormats() const;
    QString customSignaturePath() const;
    Q_INVOKABLE QString loadCustomSignatures(const QUrl& fileUrl);
    Q_INVOKABLE void clearCustomSignatures();
    qulonglong bytesScanned() const;
    qulonglong bytesTotal() const;
    int scanElapsedSeconds() const;
    double scanRateBytesPerSec() const;
    int contentProgress() const;
    int probedEncryption() const;
    bool encryptionProbing() const;
    bool trimProbing() const;
    QVariantMap trimInfo() const;
    bool sessionOpening() const;
    bool expertBusy() const;
    QString expertStatusText() const;
    bool expertStatusError() const;
    bool hexLoading() const;
    QString hexDumpText() const;
    qulonglong hexOffset() const;
    int hexBytesRead() const;
    double hexEntropy() const;
    QVariantList hexSearchHits() const;
    QString hexError() const;
    QVariantList hexInterpreterRows() const;
    int hexCursorOffset() const;
    QString textPreview() const;
    QString hexTemplateJson() const;
    bool hexTemplateLoading() const;
    bool textPreviewLoading() const;
    int pdfPageCount() const;
    qulonglong selectedTotalBytes() const;
    qulonglong destAvailableBytes() const;
    bool pdfPageCountLoading() const;
    QVariantList timelineEvents() const;
    qulonglong scanBadSectorCount() const;
    QVariantList scanBadSectorLbas() const;
    bool audioPlaying() const { return audioPlayer_.isPlaying(); }
    QString audioError() const { return audioPlayer_.error(); }
    qint64 audioPositionMs() const { return audioPlayer_.positionMs(); }
    qint64 audioDurationMs() const { return audioPlayer_.durationMs(); }
    double audioProgress() const { return audioPlayer_.progress(); }
    bool virtualMountActive() const { return virtualMount_.isMounted(); }
    bool virtualMountAvailable() const { return byteback::shell::VirtualDriveMount::isRuntimeAvailable(); }
    bool virtualMountBusy() const { return virtualMountBusy_; }
    QString virtualMountPoint() const { return virtualMount_.mountPoint(); }
    QString virtualMountStatus() const { return virtualMountStatus_; }
    QStringList availableMountLetters() const { return byteback::shell::VirtualDriveMount::availableDriveLetters(); }
    bool hideKnownOs() const { return hideKnownOs_; }
    void setHideKnownOs(bool hide);
    int thermalLimitC() const { return thermalLimitC_; }
    void setThermalLimitC(int maxTempC);
    QString runtimeImagePath() const { return runtimeImagePath_; }
    void setRuntimeImagePath(const QString& path);

    Q_INVOKABLE void playAudioPreview(qulonglong fileId, const QString& ext);
    Q_INVOKABLE void stopAudioPreview();
    Q_INVOKABLE void mountVirtualDrive(const QString& driveLetter = QStringLiteral("AUTO"));
    Q_INVOKABLE void unmountVirtualDrive();

    State state() const;
    double progress() const;
    int filesFound() const;
    ResultsModel* resultsModel();
    bool scanDbOnEvidence() const;
    // Pause and resume are offered for deep scans only: the engine rejects
    // resuming a quick scan.
    bool deepScan() const;
    bool openedSessionResumable() const;
    int sessionToken() const;
    QString errorMessage() const;
    bool recoveryRunning() const;
    bool recoveryCancelled() const;
    int recoveryDone() const;
    int recoveryTotal() const;
    int recoveredCount() const;
    int skippedCount() const;
    QString recoveryError() const;
    QString recoveryFolder() const;
    RecoveryModel* recoveryResults();

    QVariantList partitions() const;
    QString partitionError() const;
    QVariantMap health() const;
    bool driveInfoLoading() const;

    // Sets the selected source drive/image while Idle so Expert Drive Details,
    // Hex Inspector, TRIM probe, and Imaging work before any scan starts.
    Q_INVOKABLE void setSourceSelection(const QString& sourceId, const QString& label = QString());

    // Recovers every selected file into destination. Only one batch runs at a time.
    Q_INVOKABLE void startRecovery(const QString& destination, bool preserveStructure = false,
                                   int conflictPolicy = 0, bool repairMedia = false);
    Q_INVOKABLE void stopRecovery();
    Q_INVOKABLE void resetRecovery();
    Q_INVOKABLE QString localPath(const QUrl& url) const { return url.toLocalFile(); }
    Q_INVOKABLE QUrl localFileUrl(const QString& path) const { return QUrl::fromLocalFile(path); }
    Q_INVOKABLE QStringList imageNameFilters() const;
    Q_INVOKABLE bool saveDiagnostics(const QUrl& destination) const;

    // Expert view: raw bytes, live data interpreter, activity log check, CSV/HTML reports.
    Q_INVOKABLE QString hexDump(qulonglong fileId);
    Q_INVOKABLE QVariantMap hexPage(qulonglong fileId, qulonglong offset, int pageSize = 512);
    Q_INVOKABLE void loadHexPageAsync(qulonglong fileId, qulonglong offset, int pageSize = 512,
                                      bool rawSource = false,
                                      const QString& sourceOverride = QString());
    Q_INVOKABLE void inspectHexByte(int offsetInPage);
    Q_INVOKABLE void searchSourceHexAsync(const QString& query, bool isHex = true,
                                          const QString& sourceOverride = QString());
    Q_INVOKABLE void decodeHexTemplateAsync(const QString& templateName, qint64 offset = -1);
    Q_INVOKABLE void updateDestSpace(const QString& folder);
    Q_INVOKABLE QString readTextPreview(qulonglong fileId);
    Q_INVOKABLE void loadTextPreviewAsync(qulonglong fileId);
    Q_INVOKABLE void loadPdfPageCountAsync(qulonglong fileId);
    Q_INVOKABLE void refreshForensicTelemetry();
    Q_INVOKABLE QString verifyActivityLog();
    Q_INVOKABLE void verifyActivityLogAsync();
    Q_INVOKABLE QString exportResultsCsv(const QString& folder);
    Q_INVOKABLE void exportResultsCsvAsync(const QString& folder);
    // Exports "mobile", "duplicates", or "space" JSON reports to CSV with RFC 4180
    // escaping and formula-injection neutralization. Returns "" on success or error text.
    Q_INVOKABLE QString exportJsonTableCsv(const QString& json, const QString& kind,
                                           const QString& destFilePath);
    Q_INVOKABLE QString writeReport(const QString& folder,
                                    const QString& caseNumber = QString(),
                                    const QString& investigator = QString(),
                                    const QString& notes = QString());
    Q_INVOKABLE void writeReportAsync(const QString& folder,
                                      const QString& caseNumber = QString(),
                                      const QString& investigator = QString(),
                                      const QString& notes = QString());
    Q_INVOKABLE QVariantMap loadCaseInfo() const;

    // BB_ENCRYPTION_* for the start of a drive or image; negative when detection fails.
    Q_INVOKABLE int detectEncryption(const QString& driveId);
    Q_INVOKABLE int detectEncryptionAt(const QString& driveId, qulonglong offsetSectors);
    Q_INVOKABLE void detectEncryptionAsync(const QString& driveId, qulonglong offsetSectors = 0);

    // 0.5-second hardware SSD TRIM/DRAT/DZAT & free-space entropy pre-flight probe.
    Q_INVOKABLE void probeTrimStatusAsync(const QString& driveId);

    // Reads the partition table and SMART health of the scanned drive off the GUI thread.
    Q_INVOKABLE void loadDriveInfo();
    Q_INVOKABLE void loadDriveInfoFor(const QString& sourceId);

    // Saved scan sessions (browse, resume after pause/crash, delete).
    Q_INVOKABLE void refreshSessions();
    Q_INVOKABLE bool openSession(const QString& sessionId, bool resumeScan = false,
                                 const QString& secret = QString());
    Q_INVOKABLE void openSessionAsync(const QString& sessionId, bool resumeScan = false,
                                      const QString& secret = QString());
    Q_INVOKABLE bool resumeOpenedSession();
    Q_INVOKABLE bool deleteSession(const QString& sessionId);
    QVariantList recentSessions() const;
    QVariantMap interruptedSession() const;
    QString language() const;
    Q_INVOKABLE void setLanguage(const QString& lang);
    Q_INVOKABLE void toggleLanguage();

    // Finds files whose content contains query, off the GUI thread. Only one search runs at a time.
    Q_INVOKABLE void searchContent(const QString& query, bool useRegex);
    Q_INVOKABLE void stopContentSearch();
    ExpertTools* tools();
    QString sourceId() const;
    QString sourceLabel() const;
    QVariantList contentMatches() const;
    bool contentSearching() const;
    QString contentError() const;

public slots:
    // secret unlocks an encrypted source (BitLocker password or recovery key, LUKS/FileVault2/VeraCrypt passphrase).
    void startScan(const QString& driveId, bool deep = true, const QString& secret = QString(),
                   qint64 partitionStartSector = -1, qulonglong partitionSizeSectors = 0,
                   const QString& label = QString(), int explicitEncryption = 0);
    void cancel();
    void pause();
    void resume();

signals:
    void stateChanged();
    void sourceIdChanged();
    void deepScanChanged();
    void sessionTokenChanged();
    void progressChanged();
    void filesFoundChanged();
    void scanDbOnEvidenceChanged();
    void errorMessageChanged();
    void recoveryChanged();
    void driveInfoChanged();
    void contentChanged();
    void recentSessionsChanged();
    void sessionOpeningChanged();
    void sessionOpenFinished(bool ok, bool resumed, const QString& error);
    void languageChanged();
    void encryptionProbeChanged();
    void trimProbeChanged();
    void expertBusyChanged();
    void hexChanged();
    void hexTemplateChanged();
    void textPreviewChanged();
    void pdfPageCountChanged();
    void selectedTotalBytesChanged();
    void destAvailableBytesChanged();
    void forensicTelemetryChanged();
    void signaturesChanged();
    void audioPreviewChanged();
    void virtualMountChanged();
    void hideKnownOsChanged();
    void scanProtectionChanged();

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
        uint64_t resultsEpoch = 0;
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
    void flushRecoveryBatch();
    void finishRecoveryIfDone();

private slots:
    void reportContentProgress(int generation, int percent);

private:
    std::shared_ptr<byteback::shell::PreviewGate> activeGate() const;
    void postFacadeMessage(FacadeMessage message);
    void destroySession();
    void destroyOrphanSession(std::shared_ptr<AsyncSessionHolder>& holder);
    void setState(State state);
    void setProgress(double progress);
    void setFilesFound(int filesFound);
    void setScanDbOnEvidence(bool onEvidence);
    void setErrorMessage(const QString& errorMessage);
    void bindSessionReaders();
    void writeSessionMeta(const QString& statusText);
    QString canonicalCleanFolder(const QString& folder) const;
    void waitBackgroundFutures();
    void pauseScanClock();
    void resumeScanClock();
    bool finalizeOpenedSession(bb_scan_session* openedSession,
                               const QString& sessionId,
                               const QString& dirPath,
                               const QString& sourceId,
                               const QJsonObject& metaObj,
                               int openedEncryptionKind,
                               int resumable,
                               double dbProgress,
                               bool resumeScan);

    static std::shared_ptr<byteback::shell::PreviewGate> previewGate_;
    static bool signaturesLoaded_;

    std::shared_ptr<byteback::shell::PreviewGate> localGate_;
    std::shared_ptr<byteback::shell::PreviewGate> boundGate_;
    std::shared_ptr<std::atomic<bool>> bgCancel_;

    ResultsModel resultsModel_;
    RecoveryModel recoveryResults_;
    QStringList recoveryNames_;
    int recoveryIndex_ = 0;
    int recoveryDone_ = 0;
    int recoveryTotal_ = 0;
    int recoveredCount_ = 0;
    int skippedCount_ = 0;
    bool recoveryRunning_ = false;
    bool recoveryCancelled_ = false;
    QString recoveryError_;
    QString recoveryFolder_;
    struct PendingRecoveryItem {
        QString outcome;
        bool recovered = false;
        int outcomeKind = RecoveryModel::Failed;
        QString resolvedName;
    };
    QTimer recoveryFlushTimer_;
    std::mutex recoveryMutex_;
    QVector<PendingRecoveryItem> pendingRecoveryItems_;
    int pendingRecoveryDone_ = 0;
    int pendingRecoveryTotal_ = 0;
    bool pendingRecoveryProgressDirty_ = false;
    int recoveryGeneration_ = 0;
    QString driveId_;
    QVariantList partitions_;
    QString partitionError_;
    QVariantMap health_;
    bool driveInfoLoading_ = false;
    int driveInfoGeneration_ = 0;
    QVariantList contentMatches_;
    QString contentError_;
    bool contentSearching_ = false;
    int contentProgress_ = 0;
    int contentGeneration_ = 0;
    QFuture<ContentOutcome> contentFuture_;
    std::shared_ptr<std::atomic<bool>> contentStop_;
    int probedEncryption_ = 0;
    bool encryptionProbing_ = false;
    int encryptionProbeGeneration_ = 0;
    QString probedEncDriveId_;
    qulonglong probedEncOffset_ = 0;
    bool probedEncValid_ = false;
    bool trimProbing_ = false;
    QVariantMap trimInfo_;
    int trimProbeGeneration_ = 0;
    QVector<QFuture<QVariantMap>> pendingTrimFutures_;
    bool expertBusy_ = false;
    QString expertStatusText_;
    bool expertStatusError_ = false;
    int expertGeneration_ = 0;
    QFuture<QString> expertFuture_;
    bool hexLoading_ = false;
    QString hexDumpText_;
    QByteArray hexRawBytes_;
    QVariantList hexInterpreterRows_;
    int hexCursorOffset_ = 0;
    qulonglong hexOffset_ = 0;
    int hexBytesRead_ = 0;
    double hexEntropy_ = 0.0;
    QVariantList hexSearchHits_;
    QString hexError_;
    QString hexTemplateJson_;
    bool hexTemplateLoading_ = false;
    int hexTemplateGeneration_ = 0;
    qulonglong hexFileId_ = 0;
    int hexPageSize_ = 512;
    bool hexRawSource_ = false;
    QString hexSourceOverride_;
    int hexGeneration_ = 0;
    QVector<QFuture<byteback::shell::HexPageResult>> pendingHexPageFutures_;
    QVector<QFuture<byteback::shell::HexSearchResult>> pendingHexSearchFutures_;
    QVector<QFuture<QString>> pendingHexTemplateFutures_;
    QVector<QFuture<int>> pendingEncFutures_;
    QVector<QFuture<qulonglong>> pendingDestSpaceFutures_;
    QFuture<QString> textPreviewFuture_;
    QString textPreview_;
    bool textPreviewLoading_ = false;
    int textPreviewGeneration_ = 0;
    QFuture<int> pdfPageCountFuture_;
    int pdfPageCount_ = 0;
    bool pdfPageCountLoading_ = false;
    int pdfPageCountGeneration_ = 0;
    qulonglong destAvailableBytes_ = 0;
    QVariantList timelineEvents_;
    qulonglong scanBadSectorCount_ = 0;
    QVariantList scanBadSectorLbas_;
    qulonglong bytesScanned_ = 0;
    qulonglong bytesTotal_ = 0;
    qulonglong rateBaselineBytes_ = 0;
    bool rateBaselineCaptured_ = false;
    qint64 scanStartedMs_ = 0;
    qint64 accumulatedScanMs_ = 0;
    qint64 activeLegStartMs_ = 0;
    double scanRateBytesPerSec_ = 0.0;
    ExpertTools tools_;
    bb_scan_session* session_ = nullptr;
    std::unique_ptr<QTemporaryDir> scanDir_;
    QString currentSessionId_;
    QString currentSessionDir_;
    QString currentSessionLabel_;
    qint64 currentPartitionStart_ = -1;
    qulonglong currentPartitionSize_ = 0;
    int currentEncryptionKind_ = 0;
    qint64 currentSessionCreatedAt_ = 0;
    QVariantList recentSessions_;
    QVariantMap interruptedSession_;
    bool startingAsync_ = false;
    bool pendingCancelDuringStart_ = false;
    int startScanGeneration_ = 0;
    std::shared_ptr<AsyncSessionHolder> activeStartHolder_;
    QFuture<AsyncStartOutcome> startScanFuture_;
    QVector<FacadeMessage> deferredFacadeMessages_;
    std::atomic<uint64_t> resultsEpoch_{0};
    std::atomic<uint32_t> pendingStreamedResults_{0};
    std::atomic<bool> resultsFlushQueued_{false};
    bool sessionOpening_ = false;
    int openSessionGeneration_ = 0;
    std::shared_ptr<AsyncSessionHolder> activeOpenHolder_;
    QFuture<AsyncOpenOutcome> openSessionFuture_;
    State state_ = Idle;
    bool terminalEventSeen_ = false;
    bool scanDbOnEvidence_ = false;
    bool deepScan_ = true;
    bool openedSessionResumable_ = false;
    int sessionToken_ = 0;
    double progress_ = 0.0;
    int filesFound_ = 0;
    QString customSignaturePath_;
    int activeSignatureCount_ = 0;
    int uniqueSignatureFormats_ = 0;
    void refreshSignatureStats();
    byteback::shell::MediaAudioPlayer audioPlayer_;
    byteback::shell::VirtualDriveMount virtualMount_;
    QString virtualMountStatus_;
    bool virtualMountBusy_ = false;
    QFuture<QPair<bool, QString>> mountFuture_;
    QVector<QFuture<void>> pendingDriveInfoFutures_;
    bool hideKnownOs_ = false;
    int thermalLimitC_ = 0;
    QString runtimeImagePath_;
    QString errorMessage_;
};

#endif // BYTEBACK_SCAN_CONTROLLER_H
