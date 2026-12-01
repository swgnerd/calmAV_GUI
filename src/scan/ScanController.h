#pragma once

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QStringConverter>
#include <QTimer>
#include <QUrl>

class QProcess;
class DatabaseManager;

class ScanController final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString filePath READ filePath NOTIFY stateChanged)
    Q_PROPERTY(QString phase READ phase NOTIFY stateChanged)
    Q_PROPERTY(QString verdict READ verdict NOTIFY stateChanged)
    Q_PROPERTY(QString details READ details NOTIFY stateChanged)
    Q_PROPERTY(QString technicalLog READ technicalLog NOTIFY stateChanged)
    Q_PROPERTY(QString terminalText READ terminalText NOTIFY terminalChanged)
    Q_PROPERTY(QString resultKind READ resultKind NOTIFY stateChanged)
    Q_PROPERTY(QString enginePath READ enginePath CONSTANT)
    Q_PROPERTY(bool busy READ busy NOTIFY stateChanged)

public:
    explicit ScanController(QObject *parent = nullptr);
    ~ScanController() override;

    QString filePath() const { return m_filePath; }
    QString phase() const { return m_phase; }
    QString verdict() const { return m_verdict; }
    QString details() const { return m_details; }
    QString technicalLog() const { return m_technicalLog; }
    QString terminalText() const { return m_terminalText; }
    QString resultKind() const { return m_resultKind; }
    QString enginePath() const { return m_enginePath; }
    bool busy() const { return m_phase == QStringLiteral("scanning") || m_phase == QStringLiteral("waiting"); }

    void setDatabaseManager(DatabaseManager *manager);

    Q_INVOKABLE void scanFile(const QUrl &url);
    Q_INVOKABLE bool scanClipboardFile();
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void rescan();

signals:
    void stateChanged();
    void terminalChanged();

private:
    void startScan();
    void setState(const QString &phase, const QString &verdict, const QString &details,
                  const QString &resultKind = {});
    void readOutput(QProcess *process);
    void publishTerminal(const QString &finalLine = {});
    void complete(QProcess *process, int exitCode, bool crashed);

    QString m_filePath;
    QString m_phase = QStringLiteral("idle");
    QString m_verdict;
    QString m_details;
    QString m_technicalLog;
    QString m_scanDatabaseDescription;
    QString m_terminalPrefix;
    QString m_liveOutput;
    QString m_terminalText;
    QStringDecoder m_decoder{QStringDecoder::Utf8};
    QTimer m_terminalTimer;
    bool m_localEncoding = false;
    QString m_resultKind;
    QString m_enginePath;
    QProcess *m_process = nullptr;
    DatabaseManager *m_database = nullptr;
    QByteArray m_output;
    bool m_outputTruncated = false;
    bool m_cancelRequested = false;
};
