#ifndef BYTEBACK_UI_SETTINGS_H
#define BYTEBACK_UI_SETTINGS_H

#include <QCoreApplication>
#include <QFileInfo>
#include <QLockFile>
#include <QObject>
#include <QProcess>
#include <QSettings>
#include <QString>
#include <QUrl>
#include <QWindow>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dwmapi.h>
#include <shellapi.h>
#endif

namespace byteback::shell {

// Single process-wide reactive settings object exposed to QML as "uiSettings".
// Replaces isolated per-page QtCore.Settings instances so theme and expert
// mode toggles sync live across every open page and never revert on pop().
class UiSettings : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString themeMode READ themeMode WRITE setThemeMode NOTIFY themeModeChanged)
    Q_PROPERTY(bool expertMode READ expertMode WRITE setExpertMode NOTIFY expertModeChanged)

public:
    explicit UiSettings(QObject* parent = nullptr)
        : QObject(parent)
        , settings_(QStringLiteral("Byteback"), QStringLiteral("Byteback"))
    {
        themeMode_ = settings_.value(QStringLiteral("themeMode"), QStringLiteral("system")).toString();
        if (themeMode_ != QStringLiteral("system") &&
            themeMode_ != QStringLiteral("light") &&
            themeMode_ != QStringLiteral("dark")) {
            themeMode_ = QStringLiteral("system");
        }
        expertMode_ = settings_.value(QStringLiteral("expertMode"), false).toBool();
    }

    QString themeMode() const { return themeMode_; }
    void setThemeMode(const QString& mode)
    {
        const QString normalized = (mode == QStringLiteral("light") || mode == QStringLiteral("dark"))
            ? mode
            : QStringLiteral("system");
        if (themeMode_ == normalized) return;
        themeMode_ = normalized;
        settings_.setValue(QStringLiteral("themeMode"), themeMode_);
        emit themeModeChanged();
    }

    bool expertMode() const { return expertMode_; }
    void setExpertMode(bool enabled)
    {
        if (expertMode_ == enabled) return;
        expertMode_ = enabled;
        settings_.setValue(QStringLiteral("expertMode"), expertMode_);
        emit expertModeChanged();
    }

    Q_INVOKABLE void syncWindowChrome(QObject* windowObj, bool isDark)
    {
#ifdef _WIN32
        auto* win = qobject_cast<QWindow*>(windowObj);
        if (!win) return;
        const HWND hwnd = reinterpret_cast<HWND>(win->winId());
        if (!hwnd) return;
        const BOOL darkVal = isDark ? TRUE : FALSE;
        // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Windows 10 2004+ / Windows 11)
        DwmSetWindowAttribute(hwnd, 20, &darkVal, sizeof(darkVal));
        // 35 = DWMWA_CAPTION_COLOR (COLORREF = 0x00BBGGRR, Windows 11 22000+)
        const COLORREF captionColor = isDark ? RGB(11, 11, 13) : RGB(239, 239, 242);
        DwmSetWindowAttribute(hwnd, 35, &captionColor, sizeof(captionColor));
        // 36 = DWMWA_TEXT_COLOR
        const COLORREF textColor = isDark ? RGB(212, 212, 220) : RGB(24, 24, 27);
        DwmSetWindowAttribute(hwnd, 36, &textColor, sizeof(textColor));
        // 34 = DWMWA_BORDER_COLOR
        const COLORREF borderColor = isDark ? RGB(36, 36, 41) : RGB(220, 220, 226);
        DwmSetWindowAttribute(hwnd, 34, &borderColor, sizeof(borderColor));
#else
        Q_UNUSED(windowObj);
        Q_UNUSED(isDark);
#endif
    }

    Q_INVOKABLE bool isLocalFile(const QUrl& url) const
    {
        if (!url.isLocalFile()) return false;
        const QFileInfo fi(url.toLocalFile());
        return fi.exists() && fi.isFile();
    }

    void setInstanceLock(QLockFile* lock) { instanceLock_ = lock; }

    Q_INVOKABLE bool relaunchAsAdministrator()
    {
#ifdef _WIN32
        const QString exe = QCoreApplication::applicationFilePath();
        const std::wstring exeW = exe.toStdWString();
        // Release single-instance lock before spawning the elevated child so
        // the elevated instance does not exit immediately seeing our lock.
        if (instanceLock_) {
            instanceLock_->unlock();
        }
        HINSTANCE h = ShellExecuteW(nullptr, L"runas", exeW.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<intptr_t>(h) > 32) {
            QCoreApplication::quit();
            return true;
        }
        if (instanceLock_) {
            instanceLock_->tryLock(100);
        }
        return false;
#elif defined(Q_OS_LINUX)
        // pkexec is the polkit privilege-elevation path present on every
        // mainstream Linux desktop; macOS deliberately has no equivalent —
        // scanning physical disks there means granting the terminal Full
        // Disk Access, which cannot be self-elevated by design.
        const QString exe = QCoreApplication::applicationFilePath();
        const bool started = QProcess::startDetached(QStringLiteral("pkexec"),
                                                     {exe});
        if (started) {
            QCoreApplication::quit();
            return true;
        }
        return false;
#else
        return false;
#endif
    }

signals:
    void themeModeChanged();
    void expertModeChanged();

private:
    QSettings settings_;
    QString themeMode_;
    bool expertMode_ = false;
    QLockFile* instanceLock_ = nullptr;
};

} // namespace byteback::shell

#endif // BYTEBACK_UI_SETTINGS_H
