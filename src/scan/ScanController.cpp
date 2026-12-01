#include "ScanController.h"
#include "../updates/DatabaseManager.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QMimeData>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QStringList>

namespace {

constexpr qsizetype maxOutputBytes = 64 * 1024;

QString executablePath(const QString &path)
{
    const QFileInfo file(path);
    if (path.isEmpty() || !file.isFile() || !file.isExecutable())
        return {};
    return file.absoluteFilePath();
}

QString findScanner()
{
    // An explicit override identifies one executable, including during integration tests.
    const QString configured = qEnvironmentVariable("INSPECT_CLAMSCAN");
    if (!configured.isEmpty())
        return QDir::isAbsolutePath(configured) ? executablePath(configured) : QString();

#ifdef Q_OS_WIN
    const QString name = QStringLiteral("clamscan.exe");
#else
    const QString name = QStringLiteral("clamscan");
#endif
    const QDir application(QCoreApplication::applicationDirPath());
    QString path = executablePath(application.filePath(QStringLiteral("clamav/") + name));
    if (!path.isEmpty())
        return path;
#ifdef Q_OS_WIN
    const QString programFiles = qEnvironmentVariable("ProgramFiles");
    if (QDir::isAbsolutePath(programFiles)) {
        path = executablePath(QDir(programFiles).filePath(QStringLiteral("ClamAV/") + name));
        if (!path.isEmpty())
            return path;
    }
#endif
    const QFileInfo currentDirectory(QDir::currentPath());
    const auto directories = qEnvironmentVariable("PATH").split(QDir::listSeparator(), Qt::SkipEmptyParts);
    for (QString entry : directories) {
        if (entry.startsWith(QLatin1Char('"')) && entry.endsWith(QLatin1Char('"')))
            entry = entry.mid(1, entry.size() - 2);
        const QFileInfo directory(entry);
        if (!directory.isAbsolute() || directory == currentDirectory)
            continue;
        path = executablePath(QDir(entry).filePath(name));
        if (!path.isEmpty())
            return path;
    }
    return {};
}

QString displayArgument(const QString &argument)
{
#ifdef Q_OS_WIN
    // Render one argv element using the Windows CRT rules for backslashes and quotes.
    if (!argument.isEmpty() && !argument.contains(QLatin1Char(' ')) && !argument.contains(QLatin1Char('\t'))
        && !argument.contains(QLatin1Char('"')))
        return argument;
    QString quoted = QStringLiteral("\"");
    qsizetype slashes = 0;
    for (QChar c : argument) {
        if (c == QLatin1Char('\\')) {
            ++slashes;
            continue;
        }
        quoted += QString(c == QLatin1Char('"') ? 2 * slashes + 1 : slashes, QLatin1Char('\\'));
        quoted += c;
        slashes = 0;
    }
    return quoted + QString(2 * slashes, QLatin1Char('\\')) + QLatin1Char('"');
#else
    QString escaped = argument;
    escaped.replace(QLatin1Char('\''), QStringLiteral("'\\''"));
    return QLatin1Char('\'') + escaped + QLatin1Char('\'');
#endif
}

QByteArray utf8Tail(const QByteArray &data, qsizetype limit)
{
    qsizetype start = qMax<qsizetype>(0, data.size() - limit);
    while (start < data.size() && (static_cast<unsigned char>(data.at(start)) & 0xC0) == 0x80)
        ++start;
    return data.mid(start);
}

struct ScanResult {
    QString phase;
    QString verdict;
    QString details;
    QString kind;
};

ScanResult interpret(int exitCode, const QString &log, bool truncated)
{
    const QString finished = QStringLiteral("finished");
    const QString error = QStringLiteral("error");
    QStringList detections;
    QStringList limits;
    bool hasErrors = false;
    bool emptyScan = false;
    bool hasVerdict = false;
    bool oldDatabase = false;
    static const QRegularExpression zeroScanned(QStringLiteral("^Scanned files:\\s*0$"));
    static const QRegularExpression positiveErrors(QStringLiteral("^Total errors:\\s*[1-9]"));
    for (const QString &raw : log.split(QLatin1Char('\n'))) {
        const QString line = raw.trimmed();
        if (line.endsWith(QStringLiteral(" FOUND"))) {
            const qsizetype separator = line.lastIndexOf(QStringLiteral(": "));
            if (separator < 0)
                continue;
            const QString signature = line.mid(separator + 2).chopped(6);
            if (signature.startsWith(QStringLiteral("Heuristics.Encrypted.")))
                limits << QStringLiteral("Зашифрованное содержимое");
            else if (signature.startsWith(QStringLiteral("Heuristics.Limits.Exceeded")))
                limits << QStringLiteral("Достигнут лимит проверки ClamAV");
            else
                detections << signature;
        }
        if (line.endsWith(QStringLiteral(": OK")))
            hasVerdict = true;
        if (zeroScanned.match(line).hasMatch() || line.endsWith(QStringLiteral(": Empty file")))
            emptyScan = true;
        if (line.endsWith(QStringLiteral(" ERROR")) || line.startsWith(QStringLiteral("LibClamAV Error:"))
            || line.startsWith(QStringLiteral("ERROR:")) || positiveErrors.match(line).hasMatch())
            hasErrors = true;
        if (line.contains(QStringLiteral("virus database is older"), Qt::CaseInsensitive))
            oldDatabase = true;
    }

    detections.removeDuplicates();
    limits.removeDuplicates();
    QStringList notes;
    if (!detections.isEmpty()) {
        QString summary = QStringLiteral("Сигнатуры: ") + detections.mid(0, 3).join(QStringLiteral(", "));
        if (detections.size() > 3)
            summary += QStringLiteral(" (ещё %1)").arg(detections.size() - 3);
        notes << summary;
    }
    notes.append(limits);
    if (emptyScan)
        notes << QStringLiteral("Сканер сообщил о пустом файле или о нуле проверенных файлов.");
    if (hasErrors)
        notes << QStringLiteral("ClamAV сообщил об ошибке. Проверка могла быть неполной.");
    if (oldDatabase)
        notes << QStringLiteral("База сигнатур устарела. ClamAV рекомендует обновить её через FreshClam.");
    if (truncated)
        notes << QStringLiteral("Показана последняя часть вывода ClamAV. Полноту результата подтвердить не удалось.");

    ScanResult result{finished, {}, {}, {}};
    if (exitCode != 0 && exitCode != 1 && exitCode != 2) {
        result.phase = error;
        result.verdict = QStringLiteral("Неожиданный код завершения ClamAV: %1").arg(exitCode);
    } else if ((exitCode == 2 || hasErrors) && limits.isEmpty()) {
        result.phase = error;
        result.verdict = detections.isEmpty() ? QStringLiteral("Ошибка проверки")
                                              : QStringLiteral("Обнаружена угроза, проверка неполная");
    } else if (!detections.isEmpty()) {
        result.verdict = QStringLiteral("Обнаружена угроза");
    } else if (!limits.isEmpty() || emptyScan || truncated) {
        result.verdict = QStringLiteral("Проверка ограничена");
    } else if (exitCode == 0 && hasVerdict) {
        result.verdict = QStringLiteral("ClamAV не обнаружил угроз");
        result.kind = QStringLiteral("clean");
    } else {
        result.phase = error;
        result.verdict = QStringLiteral("Не удалось определить результат проверки");
    }
    if (!detections.isEmpty())
        result.kind = QStringLiteral("detection");
    else if (result.phase == error)
        result.kind = QStringLiteral("error");
    else if (!limits.isEmpty() || emptyScan || truncated)
        result.kind = QStringLiteral("partial");
    if (truncated && exitCode == 1 && detections.isEmpty() && limits.isEmpty())
        result.verdict = QStringLiteral("ClamAV сообщил о срабатывании, причина не установлена");
    result.details = notes.join(QLatin1Char('\n'));
    return result;
}

} // namespace

ScanController::ScanController(QObject *parent)
    : QObject(parent), m_enginePath(findScanner())
{
    m_terminalTimer.setSingleShot(true);
    m_terminalTimer.setInterval(40);
    connect(&m_terminalTimer, &QTimer::timeout, this, [this] { publishTerminal(); });
}

ScanController::~ScanController()
{
    if (m_process) {
        m_process->disconnect(this);
        m_process->kill();
    }
}

void ScanController::setState(const QString &phase, const QString &verdict, const QString &details,
                              const QString &resultKind)
{
    m_phase = phase;
    m_verdict = verdict;
    m_details = details;
    m_resultKind = resultKind.isEmpty() && phase == QStringLiteral("error") ? QStringLiteral("error") : resultKind;
    emit stateChanged();
}

void ScanController::setDatabaseManager(DatabaseManager *manager)
{
    if (m_database)
        m_database->disconnect(this);
    m_database = manager;
    if (manager) {
        connect(manager, &DatabaseManager::changed, this, [this] {
            if (m_phase == QStringLiteral("waiting") && m_database->ready())
                startScan();
        });
        connect(manager, &QObject::destroyed, this, [this] { m_database = nullptr; });
    }
}

bool ScanController::scanClipboardFile()
{
    const QMimeData *data = QGuiApplication::clipboard()->mimeData();
    if (busy() || !data)
        return false;

    QUrl url;
    if (data->hasUrls()) {
        const QList<QUrl> urls = data->urls();
        if (urls.size() != 1)
            return false;
        url = urls.first();
    } else {
        QString path = data->text().trimmed();
        if (path.size() >= 2 && path.startsWith(QLatin1Char('"')) && path.endsWith(QLatin1Char('"')))
            path = path.mid(1, path.size() - 2);
        if (path.isEmpty() || path.contains(QLatin1Char('\n')) || path.contains(QLatin1Char('\r')))
            return false;
        if (path.startsWith(QStringLiteral("file:"), Qt::CaseInsensitive))
            url = QUrl(path);
        else if (QDir::isAbsolutePath(QDir::fromNativeSeparators(path)))
            url = QUrl::fromLocalFile(path);
    }

    if (!url.isLocalFile())
        return false;
    scanFile(url);
    return true;
}

void ScanController::scanFile(const QUrl &url)
{
    if (busy() || url.isEmpty())
        return;
    m_terminalTimer.stop();
    m_terminalPrefix.clear();
    m_output.clear();
    m_outputTruncated = false;
    m_liveOutput.clear();
    m_decoder = QStringDecoder(QStringDecoder::Utf8);
    m_localEncoding = false;
    m_technicalLog.clear();
    m_scanDatabaseDescription.clear();
    m_filePath = url.toLocalFile();
    const QFileInfo file(m_filePath);
    if (!url.isLocalFile() || m_filePath.isEmpty() || !file.isFile() || !file.isReadable()) {
        publishTerminal(QStringLiteral("[Инспектор] Файл недоступен. Процесс ClamAV не запущен."));
        setState(QStringLiteral("error"), QStringLiteral("Файл недоступен"),
                 QStringLiteral("Выберите существующий локальный файл с правом чтения."));
        return;
    }
    m_filePath = QDir::toNativeSeparators(file.absoluteFilePath());
    if (m_enginePath.isEmpty()) {
        publishTerminal(QStringLiteral("[Инспектор] Исполняемый файл ClamAV не найден."));
        setState(QStringLiteral("error"), QStringLiteral("ClamAV не найден"),
                 QStringLiteral("Установите ClamAV или укажите путь к clamscan через INSPECT_CLAMSCAN и перезапустите приложение."));
        return;
    }

    if (m_database && !m_database->ready()) {
        m_terminalPrefix = QStringLiteral("[Инспектор] Ожидание базы сигнатур.\n");
        publishTerminal();
        setState(QStringLiteral("waiting"), QStringLiteral("Ожидает базы сигнатур"),
                 QStringLiteral("Проверка выбранного файла начнётся автоматически, когда база станет доступна."));
        return;
    }
    startScan();
}

void ScanController::startScan()
{
    QStringList arguments{QStringLiteral("--verbose"), QStringLiteral("--allmatch=yes"), QStringLiteral("--alert-encrypted=yes"),
                          QStringLiteral("--alert-exceeds-max=yes")};
    const QString database = m_database ? m_database->databasePath() : qEnvironmentVariable("INSPECT_CLAM_DB");
    m_scanDatabaseDescription = m_database ? m_database->databaseDescription() : QString();
    if (!database.isEmpty())
        arguments << QStringLiteral("--database=") + QFileInfo(database).absoluteFilePath();
    arguments << QStringLiteral("--") << m_filePath;
    QStringList display{displayArgument(QDir::toNativeSeparators(m_enginePath))};
    for (const QString &argument : arguments)
        display << displayArgument(argument);
    m_terminalPrefix += QStringLiteral("> ") + display.join(QLatin1Char(' ')) + QLatin1Char('\n');
    publishTerminal();

    auto *process = new QProcess(this);
    m_process = process;
    m_cancelRequested = false;
    process->setWorkingDirectory(QFileInfo(m_enginePath).absolutePath());
    process->setProcessChannelMode(QProcess::MergedChannels);
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("LC_MESSAGES"), QStringLiteral("C"));
    const QDir certs(QFileInfo(m_enginePath).absoluteDir().filePath(QStringLiteral("certs")));
    if (certs.exists() && !environment.contains(QStringLiteral("CVD_CERTS_DIR")))
        environment.insert(QStringLiteral("CVD_CERTS_DIR"), QDir::toNativeSeparators(certs.absolutePath()));
    process->setProcessEnvironment(environment);
    connect(process, &QProcess::readyReadStandardOutput, this, [this, process] {
        if (process == m_process)
            readOutput(process);
    });
    connect(process, &QProcess::started, this, [this, process] {
        if (process == m_process && m_cancelRequested)
            process->kill();
    });
    connect(process, &QProcess::errorOccurred, this, [this, process](QProcess::ProcessError failure) {
        if (process != m_process || failure != QProcess::FailedToStart)
            return;
        m_process = nullptr;
        process->deleteLater();
        m_technicalLog = process->errorString();
        publishTerminal(QStringLiteral("[Инспектор] Ошибка запуска: ") + m_technicalLog);
        setState(QStringLiteral("error"), QStringLiteral("Не удалось запустить ClamAV"),
                 QStringLiteral("Проверьте установку сканера и права на запуск."));
    });
    connect(process, &QProcess::finished, this, [this, process](int code, QProcess::ExitStatus exit) {
        if (process == m_process)
            complete(process, code, exit == QProcess::CrashExit);
    });
    setState(QStringLiteral("scanning"), QStringLiteral("Идёт проверка"),
             QStringLiteral("ClamAV загружает базу и проверяет выбранный файл."));
    process->start(m_enginePath, arguments);
}

void ScanController::readOutput(QProcess *process)
{
    const QByteArray bytes = process->readAllStandardOutput();
    if (bytes.isEmpty())
        return;
    const bool firstOutput = m_output.isEmpty();
    m_output.append(bytes);
    if (m_output.size() > maxOutputBytes) {
        // Evict a block at once to avoid copying/decoding the whole tail on every line.
        const auto keep = maxOutputBytes * 3 / 4;
        m_output = m_localEncoding ? m_output.right(keep) : utf8Tail(m_output, keep);
        m_decoder.resetState();
        m_liveOutput = m_decoder.decode(m_output);
        m_outputTruncated = true;
    } else {
        m_liveOutput += m_decoder.decode(bytes);
    }
    if (m_decoder.hasError() && !m_localEncoding) {
        m_localEncoding = true;
        m_decoder = QStringDecoder(QStringDecoder::System);
        m_liveOutput = m_decoder.decode(m_output);
    }
    if (firstOutput)
        publishTerminal();
    else if (!m_terminalTimer.isActive())
        m_terminalTimer.start();
}

void ScanController::publishTerminal(const QString &finalLine)
{
    m_terminalTimer.stop();
    const QString ending = finalLine.isEmpty() || m_liveOutput.isEmpty() || m_liveOutput.endsWith(QLatin1Char('\n'))
                           ? finalLine : QLatin1Char('\n') + finalLine;
    QString text = m_terminalPrefix + m_liveOutput + ending;
    // In the usual case the entire transcript fits even at three UTF-8 bytes per UTF-16 unit.
    if (m_outputTruncated || (text.size() > maxOutputBytes / 3 && text.toUtf8().size() > maxOutputBytes)) {
        const auto marker = QStringLiteral("[Инспектор] Ранний вывод сокращён.\n").toUtf8();
        QByteArray head = m_terminalPrefix.toUtf8();
        if (head.size() > maxOutputBytes / 2)
            head = marker + utf8Tail(head, maxOutputBytes / 2 - marker.size());
        const auto footer = utf8Tail(ending.toUtf8(), maxOutputBytes / 4);
        const auto body = utf8Tail(m_liveOutput.toUtf8(), maxOutputBytes - head.size() - marker.size() - footer.size());
        text = QString::fromUtf8(head + marker + body + footer);
    }
    if (text != m_terminalText) {
        m_terminalText = text;
        emit terminalChanged();
    }
}

void ScanController::complete(QProcess *process, int exitCode, bool crashed)
{
    readOutput(process);
    m_process = nullptr;
    process->deleteLater();
    m_technicalLog = m_liveOutput.trimmed();
    ScanResult result = interpret(exitCode, m_technicalLog, m_outputTruncated);
    if (!m_scanDatabaseDescription.isEmpty()) {
        if (!result.details.isEmpty())
            result.details += QLatin1Char('\n');
        result.details += m_scanDatabaseDescription;
    }
    if (m_cancelRequested) {
        publishTerminal(QStringLiteral("[Инспектор] Проверка отменена. Код выхода: %1.").arg(exitCode));
        setState(QStringLiteral("finished"), QStringLiteral("Проверка отменена"), result.details,
                 result.kind == QStringLiteral("detection") ? result.kind : QStringLiteral("partial"));
    } else if (crashed) {
        if (m_technicalLog.isEmpty())
            m_technicalLog = process->errorString();
        publishTerminal(QStringLiteral("[Инспектор] Сканер аварийно завершился. Код выхода: %1.").arg(exitCode));
        setState(QStringLiteral("error"), QStringLiteral("Сканер завершился аварийно"), result.details,
                 result.kind == QStringLiteral("detection") ? result.kind : QStringLiteral("error"));
    } else {
        publishTerminal(QStringLiteral("[Инспектор] Код выхода: %1.").arg(exitCode));
        setState(result.phase, result.verdict, result.details, result.kind);
    }
}

void ScanController::cancel()
{
    if (m_phase == QStringLiteral("waiting")) {
        publishTerminal(QStringLiteral("[Инспектор] Проверка отменена до запуска сканера."));
        setState(QStringLiteral("finished"), QStringLiteral("Проверка отменена"),
                 QStringLiteral("Ожидание базы для этого файла прекращено."));
        return;
    }
    if (!m_process || m_cancelRequested)
        return;
    m_cancelRequested = true;
    m_process->kill();
}

void ScanController::rescan()
{
    if (!m_filePath.isEmpty())
        scanFile(QUrl::fromLocalFile(m_filePath));
}
