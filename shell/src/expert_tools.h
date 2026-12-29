#ifndef BYTEBACK_EXPERT_TOOLS_H
#define BYTEBACK_EXPERT_TOOLS_H

#include <QFuture>
#include <QObject>
#include <QString>
#include <QVariantList>

#include <atomic>
#include <cstdint>
#include <memory>
#include <vector>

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

struct VssListOutcome {
    QVariantList snapshots;
    QString error;
};

struct MediaRepairOutcome {
    bool ok = false;
    QString message;
};

struct PartRepairOutcome {
    QString json;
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
    // dataOffsetSectors, algorithm, confidence, filesystemConfirmed,
    // memberOrder (1-based display indices 1..N),
    // zeroOrder (0-based comma-separated string "0,1,..."),
    // memberOrderZeroBased (0-based QVariantList 0..N-1 for previewRaidCandidate).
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
    Q_PROPERTY(QString nsrlPath READ nsrlPath NOTIFY nsrlChanged)
    Q_PROPERTY(qulonglong nsrlCount READ nsrlCount NOTIFY nsrlChanged)
    Q_PROPERTY(QString nsrlError READ nsrlError NOTIFY nsrlChanged)
    Q_PROPERTY(bool nsrlLoading READ nsrlLoading NOTIFY nsrlChanged)
    Q_PROPERTY(bool efsLoaded READ efsLoaded NOTIFY efsChanged)
    Q_PROPERTY(QString efsStatus READ efsStatus NOTIFY efsChanged)
    Q_PROPERTY(bool efsLoading READ efsLoading NOTIFY efsChanged)
    Q_PROPERTY(QVariantList vssSnapshots READ vssSnapshots NOTIFY vssChanged)
    Q_PROPERTY(bool vssLoading READ vssLoading NOTIFY vssChanged)
    Q_PROPERTY(QString vssError READ vssError NOTIFY vssChanged)
    Q_PROPERTY(bool repairRunning READ repairRunning NOTIFY mediaRepairChanged)
    Q_PROPERTY(bool repairOk READ repairOk NOTIFY mediaRepairChanged)
    Q_PROPERTY(QString repairMessage READ repairMessage NOTIFY mediaRepairChanged)
    Q_PROPERTY(bool repairBatchRunning READ repairBatchRunning NOTIFY mediaRepairBatchChanged)
    Q_PROPERTY(int repairBatchDone READ repairBatchDone NOTIFY mediaRepairBatchChanged)
    Q_PROPERTY(int repairBatchTotal READ repairBatchTotal NOTIFY mediaRepairBatchChanged)
    Q_PROPERTY(QVariantList repairBatchResults READ repairBatchResults NOTIFY mediaRepairBatchChanged)
    Q_PROPERTY(bool partRepairLoading READ partRepairLoading NOTIFY partRepairChanged)
    Q_PROPERTY(QString partRepairJson READ partRepairJson NOTIFY partRepairChanged)
    Q_PROPERTY(QString partRepairError READ partRepairError NOTIFY partRepairChanged)
    Q_PROPERTY(QString partRepairStatus READ partRepairStatus NOTIFY partRepairChanged)
    Q_PROPERTY(QString lastUndoBackupPath READ lastUndoBackupPath NOTIFY partRepairChanged)
    Q_PROPERTY(bool hexPatchBusy READ hexPatchBusy NOTIFY hexPatchChanged)
    Q_PROPERTY(QString hexPatchStatus READ hexPatchStatus NOTIFY hexPatchChanged)
    Q_PROPERTY(QString hexPatchError READ hexPatchError NOTIFY hexPatchChanged)
    Q_PROPERTY(QString lastHexUndoPath READ lastHexUndoPath NOTIFY hexPatchChanged)
    Q_PROPERTY(int hexUndoDepth READ hexUndoDepth NOTIFY hexPatchChanged)
    Q_PROPERTY(QString winPeStatus READ winPeStatus NOTIFY winPeChanged)
    Q_PROPERTY(QString vaultServiceStatus READ vaultServiceStatus NOTIFY vaultServiceChanged)
    Q_PROPERTY(bool utilityBusy READ utilityBusy NOTIFY utilityChanged)
    Q_PROPERTY(QString mobileArtifactsJson READ mobileArtifactsJson NOTIFY utilityChanged)
    Q_PROPERTY(QString duplicatesJson READ duplicatesJson NOTIFY utilityChanged)
    Q_PROPERTY(QString spaceJson READ spaceJson NOTIFY utilityChanged)
    Q_PROPERTY(QString utilityError READ utilityError NOTIFY utilityChanged)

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
    QString nsrlPath() const;
    qulonglong nsrlCount() const;
    QString nsrlError() const;
    bool nsrlLoading() const;
    bool efsLoaded() const;
    QString efsStatus() const;
    bool efsLoading() const;
    QVariantList vssSnapshots() const;
    bool vssLoading() const;
    QString vssError() const;
    bool repairRunning() const;
    bool repairOk() const;
    QString repairMessage() const;
    bool repairBatchRunning() const { return repairBatchRunning_; }
    int repairBatchDone() const { return repairBatchDone_; }
    int repairBatchTotal() const { return repairBatchTotal_; }
    QVariantList repairBatchResults() const { return repairBatchResults_; }
    bool partRepairLoading() const;
    QString partRepairJson() const;
    QString partRepairError() const;
    QString partRepairStatus() const { return partRepairStatus_; }
    QString lastUndoBackupPath() const { return lastUndoBackupPath_; }
    bool hexPatchBusy() const { return hexPatchBusy_; }
    QString hexPatchStatus() const { return hexPatchStatus_; }
    QString hexPatchError() const { return hexPatchError_; }
    QString lastHexUndoPath() const { return lastHexUndoPath_; }
    int hexUndoDepth() const { return static_cast<int>(hexUndoStack_.size()); }
    QString winPeStatus() const;
    QString vaultServiceStatus() const { return vaultServiceStatus_; }
    bool utilityBusy() const { return utilityBusy_; }
    QString mobileArtifactsJson() const { return mobileArtifactsJson_; }
    QString duplicatesJson() const { return duplicatesJson_; }
    QString spaceJson() const { return spaceJson_; }
    QString utilityError() const { return utilityError_; }

    // Reads the layout of a RAID set from its member sources (2 to 16). Detection only.
    Q_INVOKABLE void detectRaid(const QStringList& sources);
    // Live preview of a candidate RAID configuration (assembles in memory off GUI thread).
    // `order` must be empty (defaults to 0..N-1) or a 0-based permutation of 0..N-1
    // matching the engine `raid:` URI syntax. 1-based permutations are rejected explicitly.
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
                                bool allowResume = true, bool reversePass = false, int maxRetries = 0,
                                int readTimeoutMs = 0, qulonglong splitSizeBytes = 0,
                                int ewfCompression = 0, const QString& caseNumber = QString(),
                                const QString& evidenceNumber = QString(),
                                const QString& examiner = QString(),
                                const QString& notes = QString());
    // Sector-for-sector disk-to-disk clone to another physical drive.
    Q_INVOKABLE void startDiskClone(const QString& sourceId, const QString& targetDriveId,
                                    int readTimeoutMs = 0);
    // Non-destructive JSON partition table repair plan preview, verified apply, and undo restore.
    Q_INVOKABLE void previewPartitionRepair(const QString& sourceId);
    Q_INVOKABLE void applyPartitionRepair(const QString& sourceId, const QString& planJson,
                                          const QString& undoBackupPath);
    Q_INVOKABLE void restorePartitionUndo(const QString& sourceId, const QString& undoBackupPath);
    // Safe undo-backed raw hex sector patcher (writes CRC-32-verified "BBHXUNDO" backup first).
    Q_INVOKABLE void applySectorPatch(const QString& sourceId, qulonglong byteOffset,
                                      const QString& hexBytes, const QString& undoBackupPath);
    Q_INVOKABLE void patchHexTemplateField(const QString& sourceId, qulonglong structOffset,
                                           const QString& templateName, const QString& fieldName,
                                           const QString& newValue, const QString& undoBackupPath);
    Q_INVOKABLE void restoreSectorPatchUndo(const QString& sourceId, const QString& undoBackupPath);
    Q_INVOKABLE void popHexUndo(const QString& sourceId);
    // Mobile SQLite forensics, Duplicate Finder, Disk Space Analyzer, and Windows SCM Service
    Q_INVOKABLE void extractMobileArtifacts(const QString& dbPath);
    Q_INVOKABLE void findDuplicates(const QString& folderPath);
    Q_INVOKABLE void analyzeFolderSpace(const QString& folderPath);
    Q_INVOKABLE void manageWindowsVaultService(bool install);
    // NSRL known-good MD5 database filter.
    Q_INVOKABLE void loadNsrlDb(const QString& path);
    Q_INVOKABLE void clearNsrlDb();
    // NTFS EFS .PFX certificate loader.
    Q_INVOKABLE void loadEfsPfx(const QString& pfxPath, const QString& password);
    Q_INVOKABLE void clearEfsPfx();
    // Live + offline raw VSS Shadow Copy snapshot enumeration.
    Q_INVOKABLE void loadVssSnapshots(const QString& sourceId);
    // Standalone corrupt photo/video repair with optional donor reference.
    Q_INVOKABLE void repairMediaFile(const QString& corruptPath, const QString& referencePath,
                                     const QString& outputPath);
    // Batch Media Repair Studio queue with per-file structured summaries.
    Q_INVOKABLE void startMediaRepairBatch(const QStringList& corruptPaths,
                                           const QString& referencePath,
                                           const QString& outputDir);
    Q_INVOKABLE void stopMediaRepairBatch();
    Q_INVOKABLE void clearMediaRepairBatch();
    Q_INVOKABLE void openMediaPath(const QString& path);
    Q_INVOKABLE void revealMediaPath(const QString& path);
    // Launches scripts/build-winpe-usb.ps1 elevated (UAC) to build a WinPE ISO or USB.
    Q_INVOKABLE void launchWinPeBuilder(const QString& targetPath, bool isUsb = false);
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
    void nsrlChanged();
    void efsChanged();
    void vssChanged();
    void mediaRepairChanged();
    void mediaRepairBatchChanged();
    void partRepairChanged();
    void hexPatchChanged();
    void winPeChanged();
    void vaultServiceChanged();
    void utilityChanged();

private:
    static int lostContinue(uint64_t current, uint64_t total, void* user);
    static void imageProgress(uint64_t current, uint64_t total, void* user);
    static QString localizeImagePhase(const QString& rawPhase);
    void retireFuture(const QFuture<void>& future);
    void reportLostProgress(int generation, int percent);
    void finishImage(int generation);

    std::atomic<bool> shuttingDown_{false};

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
    QString nsrlPath_;
    qulonglong nsrlCount_ = 0;
    QString nsrlError_;
    bool nsrlLoading_ = false;
    int nsrlGeneration_ = 0;
    int nsrlActiveJobs_ = 0;
    bool nsrlClearPending_ = false;
    QFuture<void> nsrlFuture_;
    bool efsLoaded_ = false;
    QString efsStatus_;
    bool efsLoading_ = false;
    int efsGeneration_ = 0;
    int efsActiveJobs_ = 0;
    bool efsClearPending_ = false;
    QFuture<void> efsFuture_;
    QVariantList vssSnapshots_;
    bool vssLoading_ = false;
    QString vssError_;
    int vssGeneration_ = 0;
    QFuture<VssListOutcome> vssFuture_;
    bool repairRunning_ = false;
    bool repairOk_ = false;
    QString repairMessage_;
    int repairGeneration_ = 0;
    QFuture<MediaRepairOutcome> repairFuture_;
    bool repairBatchRunning_ = false;
    int repairBatchDone_ = 0;
    int repairBatchTotal_ = 0;
    QVariantList repairBatchResults_;
    int repairBatchGeneration_ = 0;
    std::atomic<bool> repairBatchStop_{false};
    QFuture<void> repairBatchFuture_;
    bool partRepairLoading_ = false;
    QString partRepairJson_;
    QString partRepairError_;
    QString partRepairStatus_;
    QString lastUndoBackupPath_;
    int partRepairGeneration_ = 0;
    QFuture<PartRepairOutcome> partRepairFuture_;
    QFuture<MediaRepairOutcome> partApplyFuture_;
    bool hexPatchBusy_ = false;
    QString hexPatchStatus_;
    QString hexPatchError_;
    QString lastHexUndoPath_;
    QStringList hexUndoStack_;
    int hexPatchGeneration_ = 0;
    QFuture<MediaRepairOutcome> hexPatchFuture_;
    QString winPeStatus_;
    QString vaultServiceStatus_;
    bool serviceBusy_ = false;
    int serviceGeneration_ = 0;
    QFuture<void> serviceFuture_;
    bool utilityBusy_ = false;
    QString mobileArtifactsJson_;
    QString duplicatesJson_;
    QString spaceJson_;
    QString utilityError_;
    int utilityGeneration_ = 0;
    QFuture<PartRepairOutcome> utilityFuture_;
    std::vector<QFuture<void>> retiredFutures_;
};

#endif // BYTEBACK_EXPERT_TOOLS_H
