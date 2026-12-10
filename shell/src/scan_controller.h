#ifndef BYTEBACK_SCAN_CONTROLLER_H
#define BYTEBACK_SCAN_CONTROLLER_H

#include <QObject>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <memory>

#include "byteback_api.h"
#include "results_model.h"

class QTemporaryDir;

class ScanController : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(State state READ state NOTIFY stateChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(int filesFound READ filesFound NOTIFY filesFoundChanged)
    Q_PROPERTY(ResultsModel* resultsModel READ resultsModel CONSTANT)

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

    State state() const;
    double progress() const;
    int filesFound() const;
    ResultsModel* resultsModel();

public slots:
    void startScan(const QString& driveId);
    void cancel();
    void pause();
    void resume();

signals:
    void stateChanged();
    void progressChanged();
    void filesFoundChanged();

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
        QVector<ResultsModel::Row> rows;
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

    ResultsModel resultsModel_;
    bb_scan_session* session_ = nullptr;
    std::unique_ptr<QTemporaryDir> scanDir_;
    State state_ = Idle;
    bool terminalEventSeen_ = false;
    double progress_ = 0.0;
    int filesFound_ = 0;
};

#endif // BYTEBACK_SCAN_CONTROLLER_H
