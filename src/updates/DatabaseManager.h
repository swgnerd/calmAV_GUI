#pragma once

#include <QObject>
#include <QString>
#include <memory>
#include <vector>

class QLockFile;
class QThread;

class DatabaseManager final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString status READ status NOTIFY changed)
    Q_PROPERTY(bool updating READ updating NOTIFY changed)
    Q_PROPERTY(bool ready READ ready NOTIFY changed)
    Q_PROPERTY(bool canRetry READ canRetry NOTIFY changed)
    Q_PROPERTY(QString databasePath READ databasePath NOTIFY changed)

public:
    explicit DatabaseManager(QString clamscanPath, QObject *parent = nullptr, QString databaseRoot = {});
    ~DatabaseManager() override;

    QString status() const { return m_status; }
    bool updating() const { return m_worker != nullptr; }
    bool ready() const { return !m_databasePath.isEmpty() && !(m_outdated && updating()); }
    bool canRetry() const { return !updating() && (!ready() || m_outdated); }
    QString databasePath() const { return ready() ? m_databasePath : QString(); }
    QString databaseDescription() const { return m_databaseDescription; }

    Q_INVOKABLE void start();
    Q_INVOKABLE void retry();

signals:
    void changed();

private:
    void check(bool retryRequested);
    void selectDatabase();

    QString m_engine;
    QString m_root;
    QString m_systemDatabase;
    QString m_databasePath;
    QString m_databaseDescription;
    bool m_outdated = false;
    QString m_status;
    QThread *m_worker = nullptr;
    // Keep databases already handed to a scanner alive until this instance exits.
    std::vector<std::unique_ptr<QLockFile>> m_leases;
};
