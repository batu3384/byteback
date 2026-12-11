#ifndef BYTEBACK_SCAN_CONTROLLER_H
#define BYTEBACK_SCAN_CONTROLLER_H

#include <QObject>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "byteback_api.h"
#include "results_model.h"

class QTemporaryDir;

namespace byteback::shell {
struct PreviewGate;
}

class ScanController : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(State state READ state NOTIFY stateChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(int filesFound READ filesFound NOTIFY filesFoundChanged)
    Q_PROPERTY(ResultsModel* resultsModel READ resultsModel CONSTANT)
    Q_PROPERTY(bool scanDbOnEvidence READ scanDbOnEvidence NOTIFY scanDbOnEvidenceChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)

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
    QString errorMessage() const;

public slots:
    void startScan(const QString& driveId, bool deep = true);
    void cancel();
    void pause();
    void resume();

signals:
    void stateChanged();
    void progressChanged();
    void filesFoundChanged();
    void scanDbOnEvidenceChanged();
    void errorMessageChanged();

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

    void postFacadeMessage(FacadeMessage message);
    void destroySession();
    void setState(State state);
    void setProgress(double progress);
    void setFilesFound(int filesFound);
    void setScanDbOnEvidence(bool onEvidence);
    void setErrorMessage(const QString& errorMessage);

    static std::shared_ptr<byteback::shell::PreviewGate> previewGate_;

    ResultsModel resultsModel_;
    bb_scan_session* session_ = nullptr;
    std::unique_ptr<QTemporaryDir> scanDir_;
    State state_ = Idle;
    bool terminalEventSeen_ = false;
    bool scanDbOnEvidence_ = false;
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
