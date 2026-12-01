#include "DatabaseManager.h"

#include <QDateTime>
#include <QDeadlineTimer>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QProcess>
#include <QProcessEnvironment>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QStringList>
#include <QTemporaryDir>
#include <QThread>
#include <QUuid>
#include <utility>

namespace {

bool interrupted()
{
    return QThread::currentThread()->isInterruptionRequested();
}

QByteArray officialHeaders(const QDir &directory)
{
    QByteArray headers;
    for (const QString &base : {QStringLiteral("main"), QStringLiteral("daily"), QStringLiteral("bytecode")}) {
        QByteArray found;
        for (const QString &extension : {QStringLiteral(".cld"), QStringLiteral(".cvd")}) {
            QFile file(directory.filePath(base + extension));
            if (!file.open(QIODevice::ReadOnly) || file.size() <= 512)
                continue;
            const QByteArray header = file.read(512);
            if (header.size() == 512 && header.startsWith("ClamAV-VDB:")) {
                found = header;
                break;
            }
        }
        if (found.isEmpty())
            return {};
        headers += found;
    }
    return headers;
}

struct DailyVersion {
    qint64 number = 0;
    qint64 timestamp = 0;

    bool newerThan(const DailyVersion &other) const
    {
        return number == other.number ? timestamp > other.timestamp : number > other.number;
    }

    bool outdated() const
    {
        constexpr qint64 week = 7 * 24 * 60 * 60;
        return timestamp <= 0 || timestamp < QDateTime::currentSecsSinceEpoch() - week;
    }
};

DailyVersion dailyVersion(const QByteArray &headers)
{
    // officialHeaders puts the 512-byte daily CVD/CLD header after main.
    const auto fields = headers.mid(512, 512).trimmed().split(':');
    return {fields.value(2).toLongLong(), fields.value(8).toLongLong()};
}

QString currentSnapshot(const QDir &root)
{
    QFile marker(root.filePath(QStringLiteral("current")));
    if (!marker.open(QIODevice::ReadOnly))
        return {};
    const QString name = QString::fromLatin1(marker.read(64)).trimmed();
    if (!name.startsWith(QStringLiteral("db-")) || name.size() != 9)
        return {};
    for (const QChar ch : name.mid(3)) {
        if (!ch.isLetterOrNumber())
            return {};
    }
    return root.filePath(name);
}

bool copyAtomic(const QString &source, const QString &destination)
{
    QFile input(source);
    QSaveFile output(destination);
    if (!input.open(QIODevice::ReadOnly) || !output.open(QIODevice::WriteOnly))
        return false;
    while (!input.atEnd() && !interrupted()) {
        const QByteArray chunk = input.read(1024 * 1024);
        if (chunk.isEmpty() || output.write(chunk) != chunk.size())
            return false;
    }
    return !interrupted() && output.commit();
}

QStringList databaseFiles(const QDir &dir)
{
    return dir.entryList({QStringLiteral("*.cvd"), QStringLiteral("*.cld"), QStringLiteral("*.sign")},
                         QDir::Files | QDir::NoSymLinks);
}

// Only collect our own completed generations. Another running instance keeps
// a reader lock until all the scanners it could have launched have exited.
void collectSnapshots(const QDir &root, const QString &current)
{
    for (const auto &info : root.entryInfoList({QStringLiteral("db-??????")}, QDir::Dirs | QDir::NoSymLinks)) {
        if (info.absoluteFilePath() == current)
            continue;
        QDir generation(info.absoluteFilePath());
        QFile owner(generation.filePath(QStringLiteral(".inspector-snapshot")));
        if (!owner.open(QIODevice::ReadOnly) || owner.read(64) != "FileInspector-DB-v1")
            continue;
        owner.close();
        bool inUse = false;
        for (const auto &lease : generation.entryList({QStringLiteral("reader-*.lock")}, QDir::Files)) {
            QLockFile lock(generation.filePath(lease));
            lock.setStaleLockTime(0);
            if (!lock.tryLock(0)) {
                inUse = true;
                break;
            }
        }
        if (!inUse)
            generation.removeRecursively();
    }
}

bool publishSnapshot(const QDir &root, const QDir &download)
{
    const QByteArray newHeaders = officialHeaders(download);
    if (newHeaders.isEmpty())
        return false;
    const QString current = currentSnapshot(root);
    if (!current.isEmpty() && officialHeaders(QDir(current)) == newHeaders)
        return true;

    QTemporaryDir snapshot(root.filePath(QStringLiteral("db-XXXXXX")));
    if (!snapshot.isValid())
        return false;
    QFile owner(snapshot.filePath(QStringLiteral(".inspector-snapshot")));
    const QByteArray tag("FileInspector-DB-v1");
    if (!owner.open(QIODevice::WriteOnly) || owner.write(tag) != tag.size())
        return false;
    owner.close();
    for (const auto &name : databaseFiles(download)) {
        if (!copyAtomic(download.filePath(name), snapshot.filePath(name)))
            return false;
    }
    QSaveFile marker(root.filePath(QStringLiteral("current")));
    const QByteArray name = QFileInfo(snapshot.path()).fileName().toLatin1();
    if (!marker.open(QIODevice::WriteOnly) || marker.write(name) != name.size() || !marker.commit())
        return false;
    snapshot.setAutoRemove(false);
    return true;
}

QString update(const QDir &root, const QString &engine, const QString &systemDatabase, bool requested)
{
    if (!root.mkpath(QStringLiteral("download")))
        return QStringLiteral("Не удалось создать каталог баз. Проверьте права и место на диске.");

    QLockFile lock(root.filePath(QStringLiteral("freshclam.lock")));
    lock.setStaleLockTime(0);
    while (!lock.tryLock(0)) {
        if (lock.error() != QLockFile::LockFailedError)
            return QStringLiteral("Не удалось открыть блокировку обновления в каталоге баз.");
        if (interrupted())
            return {};
        requested = false;  // the other updater handles this request
        QThread::msleep(250);
    }

    QSettings schedule(root.filePath(QStringLiteral("updates.ini")), QSettings::IniFormat);
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const bool success = schedule.value(QStringLiteral("success"), false).toBool();
    const qint64 next = schedule.value(QStringLiteral("nextCheck"), 0).toLongLong();
    const bool limited = schedule.value(QStringLiteral("rateLimited"), false).toBool();
    const QString current = currentSnapshot(root);
    if (now < next && (!requested || limited) && (!success || (!current.isEmpty() && !officialHeaders(QDir(current)).isEmpty()))) {
        if (success)
            return QStringLiteral("Базы готовы. Обновления проверялись недавно.");
        const QString when = QDateTime::fromSecsSinceEpoch(next).toLocalTime().toString(QStringLiteral("dd.MM HH:mm"));
        return QStringLiteral("Проверка обновлений отложена до %1.").arg(when);
    }

    const QDir engineDirectory(QFileInfo(engine).absolutePath());
#ifdef Q_OS_WIN
    const QString updater = engineDirectory.filePath(QStringLiteral("freshclam.exe"));
#else
    const QString updater = engineDirectory.filePath(QStringLiteral("freshclam"));
#endif
    if (engine.isEmpty() || !QFileInfo(updater).isExecutable())
        return QStringLiteral("Рядом с clamscan не найден FreshClam для обновления баз.");

    collectSnapshots(root, current);
    const QDir download(root.filePath(QStringLiteral("download")));
    // Seed only an empty working database. Copies are private and writable.
    // FreshClam retains its own freshclam.dat here, including CDN cooldowns.
    if (databaseFiles(download).isEmpty() && !systemDatabase.isEmpty()) {
        const QDir seed(systemDatabase);
        for (const auto &name : databaseFiles(seed)) {
            if (!copyAtomic(seed.filePath(name), download.filePath(name)))
                return QStringLiteral("Не удалось подготовить копию базы. Проверьте место на диске.");
        }
    }

    QSaveFile configuration(root.filePath(QStringLiteral("freshclam.conf")));
    const QByteArray options("DatabaseMirror database.clamav.net\nConnectTimeout 15\nReceiveTimeout 60\n"
                             "MaxAttempts 2\nTestDatabases yes\n");
    if (!configuration.open(QIODevice::WriteOnly) || configuration.write(options) != options.size() || !configuration.commit())
        return QStringLiteral("Не удалось записать настройки обновления базы.");

    QProcess freshclam;
    freshclam.setProcessChannelMode(QProcess::MergedChannels);
    auto environment = QProcessEnvironment::systemEnvironment();
    const QString certs = engineDirectory.filePath(QStringLiteral("certs"));
    if (QFileInfo::exists(QDir(certs).filePath(QStringLiteral("clamav.crt"))))
        environment.insert(QStringLiteral("CVD_CERTS_DIR"), QDir::toNativeSeparators(certs));
    freshclam.setProcessEnvironment(environment);
    freshclam.setWorkingDirectory(download.absolutePath());
    freshclam.start(updater, {QStringLiteral("--config-file=") + QDir::toNativeSeparators(configuration.fileName()),
                              QStringLiteral("--datadir=") + QDir::toNativeSeparators(download.absolutePath())});
    if (!freshclam.waitForStarted(5000))
        return QStringLiteral("Не удалось запустить FreshClam. %1").arg(freshclam.errorString());

    QDeadlineTimer deadline(10 * 60 * 1000);
    QByteArray output;
    while (freshclam.state() != QProcess::NotRunning && !interrupted() && !deadline.hasExpired()) {
        freshclam.waitForFinished(200);
        output = (output + freshclam.readAll()).right(16384);
    }
    if (freshclam.state() != QProcess::NotRunning) {
        freshclam.kill();
        freshclam.waitForFinished(5000);
    }
    if (interrupted())
        return {};
    output = (output + freshclam.readAll()).right(16384).toLower();
    const bool cooldown = output.contains("error code 429") || output.contains("http 429")
                          || output.contains("cool-down") || output.contains("cooldown");
    const bool downloaded = !deadline.hasExpired() && !cooldown && freshclam.exitStatus() == QProcess::NormalExit
                            && freshclam.exitCode() == 0;
    const bool updated = downloaded && publishSnapshot(root, download);
    const qint64 completed = QDateTime::currentSecsSinceEpoch();
    qint64 nextCheck = completed + (updated ? 2 * 3600 : 15 * 60);
    if (cooldown) {
        const QByteArray prefix("cool-down until after: ");
        const qsizetype start = output.lastIndexOf(prefix);
        const auto until = start < 0 ? QDateTime() : QDateTime::fromString(
            QString::fromLatin1(output.mid(start + prefix.size(), 19)), QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        nextCheck = until.isValid() && until.toSecsSinceEpoch() > completed
                        ? until.toSecsSinceEpoch() : completed + 24 * 3600;
    }
    schedule.setValue(QStringLiteral("success"), updated);
    schedule.setValue(QStringLiteral("rateLimited"), cooldown);
    schedule.setValue(QStringLiteral("nextCheck"), nextCheck);
    schedule.sync();

    if (updated)
        return QStringLiteral("Обновления проверены. Базы готовы.");
    if (cooldown)
        return QStringLiteral("Сервер ClamAV ограничил запросы. Автоматический повтор отложен.");
    if (deadline.hasExpired())
        return QStringLiteral("Время ожидания FreshClam истекло. Можно повторить обновление.");
    if (downloaded)
        return QStringLiteral("Не удалось сохранить полную базу после загрузки. Проверьте место на диске.");
    return QStringLiteral("Не удалось обновить базы (FreshClam, код %1). Проверьте доступ к сети и место на диске.")
        .arg(freshclam.exitCode());
}

} // namespace

DatabaseManager::DatabaseManager(QString clamscanPath, QObject *parent, QString databaseRoot)
    : QObject(parent), m_engine(std::move(clamscanPath)),
      m_root(databaseRoot.isEmpty()
                 ? QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation)).filePath(QStringLiteral("database"))
                 : databaseRoot)
{
    if (!m_engine.isEmpty()) {
        QStringList candidates{QFileInfo(m_engine).absoluteDir().filePath(QStringLiteral("database"))};
#ifdef Q_OS_WIN
        const QString programFiles = qEnvironmentVariable("ProgramFiles");
        if (databaseRoot.isEmpty() && !programFiles.isEmpty())
            candidates.append(QDir(programFiles).filePath(QStringLiteral("ClamAV/database")));
#endif
        candidates.removeDuplicates();
        DailyVersion best;
        for (const QString &candidate : candidates) {
            const auto headers = officialHeaders(QDir(candidate));
            const auto version = dailyVersion(headers);
            if (!headers.isEmpty() && (m_systemDatabase.isEmpty() || version.newerThan(best))) {
                m_systemDatabase = candidate;
                best = version;
            }
        }
    }
}

DatabaseManager::~DatabaseManager()
{
    if (m_worker) {
        m_worker->requestInterruption();
        m_worker->wait();
        delete m_worker;
    }
}

void DatabaseManager::selectDatabase()
{
    const auto systemHeaders = m_systemDatabase.isEmpty() ? QByteArray() : officialHeaders(QDir(m_systemDatabase));
    DailyVersion selected = dailyVersion(systemHeaders);
    QString path = systemHeaders.isEmpty() ? QString() : m_systemDatabase;
    const QString snapshot = currentSnapshot(QDir(m_root));
    const auto snapshotHeaders = snapshot.isEmpty() ? QByteArray() : officialHeaders(QDir(snapshot));
    const auto published = dailyVersion(snapshotHeaders);
    bool leaseFailed = false;
    if (!snapshotHeaders.isEmpty() && !selected.newerThan(published)) {
        if (m_databasePath != snapshot) {
            const QString reader = QStringLiteral("reader-%1.lock").arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
            auto lease = std::make_unique<QLockFile>(QDir(snapshot).filePath(reader));
            lease->setStaleLockTime(0);
            if (lease->tryLock(0))
                m_leases.push_back(std::move(lease));
            else
                leaseFailed = true;
        }
        if (!leaseFailed) {
            path = snapshot;
            selected = published;
        }
    }
    m_databasePath = path;
    m_outdated = !path.isEmpty() && selected.outdated();
    m_databaseDescription.clear();
    if (!path.isEmpty()) {
        const QString date = selected.timestamp > 0
            ? QDateTime::fromSecsSinceEpoch(selected.timestamp).toString(QStringLiteral("dd.MM.yyyy"))
            : QStringLiteral("дата неизвестна");
        m_databaseDescription = QStringLiteral("База %1 (%2), %3")
            .arg(selected.number).arg(date, path == snapshot ? QStringLiteral("пользовательская копия")
                                                             : QStringLiteral("установленная копия"));
        if (m_outdated)
            m_databaseDescription += QStringLiteral(" — устарела");
    }
    if (leaseFailed)
        m_databaseDescription += QStringLiteral(" [не удалось заблокировать актуальную копию для чтения]");
}

void DatabaseManager::start() { check(false); }

void DatabaseManager::retry() { check(true); }

void DatabaseManager::check(bool retryRequested)
{
    if (m_worker)
        return;
    if (qEnvironmentVariableIsSet("INSPECT_CLAM_DB")) {
        const QString supplied = qEnvironmentVariable("INSPECT_CLAM_DB");
        const QFileInfo target(supplied);
        const QStringList extensions = {QStringLiteral("*.cvd"), QStringLiteral("*.cld"),
                                        QStringLiteral("*.ndb"), QStringLiteral("*.hdb")};
        const bool available = !supplied.trimmed().isEmpty() && target.isReadable()
            && (target.isFile() || (target.isDir() && !QDir(supplied).entryList(extensions, QDir::Files).isEmpty()));
        m_databasePath = available ? target.absoluteFilePath() : QString();
        m_outdated = false;
        m_databaseDescription.clear();
        m_status = available ? QStringLiteral("Используется база из INSPECT_CLAM_DB.")
                             : QStringLiteral("База из INSPECT_CLAM_DB отсутствует или недоступна.");
        emit changed();
        return;
    }
    selectDatabase();
    if (m_outdated)
        m_status = m_databaseDescription + QStringLiteral(". Проверяем обновления перед сканированием…");
    else if (!m_databasePath.isEmpty())
        m_status = m_databaseDescription + QStringLiteral(". Проверяем обновления…");
    else
        m_status = QStringLiteral("Подготовка первой базы ClamAV…");
    auto outcome = std::make_shared<QString>();
    m_worker = QThread::create([outcome, root = m_root, engine = m_engine, system = m_systemDatabase, retryRequested] {
        *outcome = update(QDir(root), engine, system, retryRequested);
    });
    connect(m_worker, &QThread::finished, this, [this, outcome] {
        m_worker->deleteLater();
        m_worker = nullptr;
        selectDatabase();
        m_status = *outcome;
        if (!m_databaseDescription.isEmpty())
            m_status += QLatin1Char(' ') + m_databaseDescription + QLatin1Char('.');
        emit changed();
    });
    m_worker->start();
    emit changed();
}
