#include "scan/ScanController.h"
#include "updates/DatabaseManager.h"

#include <QClipboard>
#include <QDateTime>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QMimeData>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QScopeGuard>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QThread>
#include <cstdio>
#include <memory>

namespace {

constexpr auto fixtureGateEnv = "INSPECT_TEST_PROCESS_GATE";
constexpr int updatedDailyVersion = 40050;

auto restoreEnvironmentOnExit(const char *name)
{
    return qScopeGuard([name, value = qgetenv(name)] {
        if (value.isNull())
            qunsetenv(name);
        else
            qputenv(name, value);
    });
}

bool waitForFixtureGate(const QString &gatePath)
{
    QElapsedTimer timer;
    timer.start();
    while (!QFileInfo::exists(gatePath)) {
        if (timer.hasExpired(20000))
            return false;
        QThread::msleep(20);
    }
    return true;
}

// The parent releases this scanner only after it has seen output in the live QML.
int runTerminalFixture(const QString &gatePath, const QStringList &arguments)
{
    QFile starts(gatePath + QStringLiteral(".starts"));
    if (!starts.open(QIODevice::WriteOnly | QIODevice::Append) || starts.write("start\n") != 6)
        return 2;
    starts.close();

    for (const QString &arg : arguments) {
        if (arg.startsWith(QStringLiteral("--database=")))
            std::puts(arg.toUtf8().constData());
    }
    const QByteArray tag = QFileInfo(gatePath).fileName().toUtf8();
    std::printf("PRO-STDOUT %s\n", tag.constData());
    std::fflush(stdout);
    std::fprintf(stderr, "PRO-STDERR %s\n", tag.constData());
    std::fflush(stderr);

    if (!waitForFixtureGate(gatePath))
        return 2;
    std::puts("fixture: OK");
    return 0;
}

} // namespace

class ScanSmoke final : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();
    void chooseAndDismiss();
    void homeControls();
    void pasteFile_data();
    void pasteFile();
    void dropFile();
    void scanFromDialog_data();
    void scanFromDialog();
    void fullShowsLiveOutput();
    void waitingForDatabase_data();
    void waitingForDatabase();
    void databaseSelectionDuringUpdate_data();
    void databaseSelectionDuringUpdate();

private:
    void openDialog();

    QTemporaryDir m_temp;
    QString m_cleanFile;
    QString m_markerFile;
    QString m_fixtureDatabase;
    QByteArray m_previousDatabase;
    bool m_hadDatabaseOverride = false;
    std::unique_ptr<ScanController> m_scanner;
    std::unique_ptr<DatabaseManager> m_database;
    std::unique_ptr<QQmlApplicationEngine> m_engine;
    QQuickWindow *m_window = nullptr;
    QQuickItem *m_choose = nullptr;
    QQuickItem *m_logo = nullptr;
    QRectF m_initialLogoRect;
    QQuickItem *m_full = nullptr;
    QQuickItem *m_report = nullptr;
    QQuickItem *m_terminal = nullptr;
    QObject *m_dialog = nullptr;
    QQuickItem *m_verdict = nullptr;
};

namespace {

void clickItem(QQuickItem *item)
{
    const QPoint center = item->mapToScene(item->boundingRect().center()).toPoint();
    QTest::mouseClick(item->window(), Qt::LeftButton, Qt::NoModifier, center);
}

bool writeFile(const QString &path, const QByteArray &contents)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(contents) != contents.size())
        return false;
    return file.flush();
}

bool writeDatabaseHeaders(const QDir &directory, const QDateTime &dailyBuild, int dailyVersion)
{
    if (!directory.mkpath(QStringLiteral(".")))
        return false;
    for (const QString &name : {QStringLiteral("main"), QStringLiteral("daily"), QStringLiteral("bytecode")}) {
        const bool daily = name == QStringLiteral("daily");
        const QDateTime build = daily ? dailyBuild : dailyBuild.addYears(-2);
        const QByteArray date = build.toString(QStringLiteral("dd MMM yyyy hh-mm +0000")).toLatin1();
        const QByteArray header = "ClamAV-VDB:" + date + ':' + QByteArray::number(daily ? dailyVersion : 1)
            + ":3:90:0123456789abcdef0123456789abcdef:signature:fixture:"
            + QByteArray::number(build.toSecsSinceEpoch());
        // Only header metadata is consumed; the controlled scanner never parses the payload.
        if (!writeFile(directory.filePath(name + QStringLiteral(".cvd")), header.leftJustified(512, ' ') + 'x'))
            return false;
    }
    return true;
}

} // namespace

void ScanSmoke::initTestCase()
{
    QVERIFY2(m_temp.isValid(), qPrintable(m_temp.errorString()));
    m_fixtureDatabase = m_temp.filePath(QStringLiteral("signatures"));
    QVERIFY(QDir().mkpath(m_fixtureDatabase));

    // Both samples are ordinary text. Only this test's private signature recognises the marker.
    const QByteArray marker = "file-inspector-qt-smoke-8035a7b9";
    const QByteArray rule = QByteArray("FileInspectorSmoke:0:*:") + marker.toHex() + '\n';
    QVERIFY(writeFile(QDir(m_fixtureDatabase).filePath(QStringLiteral("prototype.ndb")), rule));
    m_cleanFile = m_temp.filePath(QStringLiteral("обычная заметка.txt"));
    m_markerFile = m_temp.filePath(QStringLiteral("заметка с маркером.txt"));
    QVERIFY(writeFile(m_cleanFile, "A plain text document for the file picker.\n"));
    QVERIFY(writeFile(m_markerFile, QByteArray("Harmless local test marker: ") + marker + '\n'));
}

void ScanSmoke::init()
{
    m_hadDatabaseOverride = qEnvironmentVariableIsSet("INSPECT_CLAM_DB");
    m_previousDatabase = qgetenv("INSPECT_CLAM_DB");
    if (QByteArray(QTest::currentTestFunction()) == "databaseSelectionDuringUpdate")
        return; // These rows construct an isolated manager and exercise its production selection path.
    QVERIFY(qputenv("INSPECT_CLAM_DB", QFile::encodeName(m_fixtureDatabase)));
    if (QByteArray(QTest::currentTestFunction()) == "fullShowsLiveOutput") {
        const auto restoreEngine = restoreEnvironmentOnExit("INSPECT_CLAMSCAN");
        QVERIFY(qputenv("INSPECT_CLAMSCAN", QFile::encodeName(QCoreApplication::applicationFilePath())));
        m_scanner = std::make_unique<ScanController>();
    } else {
        m_scanner = std::make_unique<ScanController>();
    }
    m_database = std::make_unique<DatabaseManager>(m_scanner->enginePath());
    m_scanner->setDatabaseManager(m_database.get());
    m_engine = std::make_unique<QQmlApplicationEngine>();
    m_engine->rootContext()->setContextProperty(QStringLiteral("scanner"), m_scanner.get());
    m_engine->rootContext()->setContextProperty(QStringLiteral("database"), m_database.get());
    m_engine->load(QUrl(QStringLiteral("qrc:/qt/qml/FileInspector/Main.qml")));
    QVERIFY2(!m_engine->rootObjects().isEmpty(), "Application QML could not be loaded");
    m_window = qobject_cast<QQuickWindow *>(m_engine->rootObjects().constFirst());
    QVERIFY(m_window);
    m_choose = m_window->findChild<QQuickItem *>(QStringLiteral("chooseFileButton"));
    m_logo = m_window->findChild<QQuickItem *>(QStringLiteral("brandLogo"));
    m_full = m_window->findChild<QQuickItem *>(QStringLiteral("fullButton"));
    m_report = m_window->findChild<QQuickItem *>(QStringLiteral("reportPane"));
    m_terminal = m_window->findChild<QQuickItem *>(QStringLiteral("proTerminal"));
    m_dialog = m_window->findChild<QObject *>(QStringLiteral("fileDialog"));
    m_verdict = m_window->findChild<QQuickItem *>(QStringLiteral("verdictLabel"));
    QVERIFY(m_choose && m_logo && m_full && m_report && m_terminal && m_dialog && m_verdict);
    m_database->start();
    QTRY_VERIFY(m_window->isExposed());
    QVERIFY(m_logo->isVisible());
    m_initialLogoRect = m_logo->mapRectToScene(m_logo->boundingRect());
    QVERIFY(!m_initialLogoRect.isEmpty());
}

void ScanSmoke::cleanup()
{
    m_engine.reset();
    m_scanner.reset();
    m_database.reset();
    if (m_hadDatabaseOverride)
        QVERIFY(qputenv("INSPECT_CLAM_DB", m_previousDatabase));
    else if (qEnvironmentVariableIsSet("INSPECT_CLAM_DB"))
        QVERIFY(qunsetenv("INSPECT_CLAM_DB"));
}

void ScanSmoke::openDialog()
{
    QVERIFY(m_choose->isEnabled());
    QVERIFY(m_dialog->setProperty("currentFolder", QUrl::fromLocalFile(m_temp.path())));
    clickItem(m_choose);
    QTRY_VERIFY2(m_dialog->property("visible").toBool(), "File picker button did not open the dialog");
}

void ScanSmoke::chooseAndDismiss()
{
    openDialog();
    if (QTest::currentTestFailed())
        return;
    QVERIFY(QMetaObject::invokeMethod(m_dialog, "reject"));
    QTRY_VERIFY(!m_dialog->property("visible").toBool());
    QCOMPARE(m_scanner->phase(), QStringLiteral("idle"));
    QVERIFY(m_scanner->filePath().isEmpty());
}

void ScanSmoke::homeControls()
{
    auto *about = m_window->findChild<QQuickItem *>(QStringLiteral("aboutButton"));
    auto *popup = m_window->findChild<QObject *>(QStringLiteral("aboutDialog"));
    QVERIFY(about && popup);
    QVERIFY(!popup->property("visible").toBool());
    clickItem(about);
    QTRY_VERIFY(popup->property("visible").toBool());
    QTest::keyClick(m_window, Qt::Key_Escape);
    QTRY_VERIFY(!popup->property("visible").toBool());

    const auto initialMode = m_window->visibility();
    QVERIFY(initialMode != QWindow::FullScreen);
    QVERIFY(!m_window->property("fullMode").toBool());
    QVERIFY(!m_report->isVisible());
    clickItem(m_full);
    QTRY_VERIFY(m_window->property("fullMode").toBool());
    QCOMPARE(m_window->visibility(), initialMode);
    QTRY_VERIFY(m_terminal->isVisible());
    QCOMPARE(m_logo->mapRectToScene(m_logo->boundingRect()), m_initialLogoRect);
    QVERIFY(m_choose->isVisible());
    QCOMPARE(m_scanner->phase(), QStringLiteral("idle"));
    QVERIFY(m_scanner->verdict().isEmpty());

    QTest::keyClick(m_window, Qt::Key_F11);
    QTRY_COMPARE(m_window->visibility(), QWindow::FullScreen);
    QCOMPARE(m_logo->size(), m_initialLogoRect.size());
    QVERIFY(m_window->property("fullMode").toBool());
    clickItem(m_full);
    QTRY_VERIFY(!m_window->property("fullMode").toBool());
    QCOMPARE(m_window->visibility(), QWindow::FullScreen);
    QVERIFY(!m_terminal->isVisible());
    QVERIFY(!m_report->isVisible());
    QTest::keyClick(m_window, Qt::Key_F11);
    QTRY_COMPARE(m_window->visibility(), initialMode);
    QVERIFY(!m_window->property("fullMode").toBool());
    QVERIFY(m_choose->isVisible());
    QCOMPARE(m_scanner->phase(), QStringLiteral("idle"));

    m_window->resize(m_window->minimumSize());
    const QRectF compactBounds(QPointF(0, 0), QSizeF(m_window->minimumSize()));
    QTRY_COMPARE(m_window->contentItem()->size(), compactBounds.size());
    QTRY_COMPARE(m_logo->mapToScene(m_logo->boundingRect().center()).x(), compactBounds.center().x());
    QTRY_VERIFY(compactBounds.contains(m_full->mapToScene(m_full->boundingRect().center())));
    QCOMPARE(m_logo->size(), m_initialLogoRect.size());
    const QRectF compactLogo = m_logo->mapRectToScene(m_logo->boundingRect());
    clickItem(m_full);
    QTRY_VERIFY(m_terminal->isVisible());
    QCOMPARE(m_logo->mapRectToScene(m_logo->boundingRect()), compactLogo);
}

void ScanSmoke::pasteFile_data()
{
    QTest::addColumn<bool>("asUrl");
    QTest::newRow("quoted-path-with-spaces") << false;
    QTest::newRow("copied-file-url") << true;
}

void ScanSmoke::pasteFile()
{
    if (QGuiApplication::platformName() != QStringLiteral("offscreen"))
        QSKIP("Clipboard input is tested only with the isolated offscreen clipboard");
    QFETCH(bool, asUrl);
    auto *clipboard = QGuiApplication::clipboard();
    auto *mime = new QMimeData;
    if (asUrl)
        mime->setUrls({QUrl::fromLocalFile(m_cleanFile)});
    else
        mime->setText(QLatin1Char('"') + QDir::toNativeSeparators(m_cleanFile) + QLatin1Char('"'));
    clipboard->setMimeData(mime);
    const auto clear = qScopeGuard([clipboard] { clipboard->clear(); });

    QTest::keyClick(m_window, Qt::Key_V, Qt::ControlModifier);
    QTRY_COMPARE(QDir::fromNativeSeparators(m_scanner->filePath()), m_cleanFile);
    QTRY_VERIFY(m_report->isVisible());
    QVERIFY(m_choose->isVisible());
    QTRY_VERIFY_WITH_TIMEOUT(!m_scanner->busy(), 45000);
}

void ScanSmoke::dropFile()
{
    const QPoint point = m_choose->mapToScene(m_choose->boundingRect().center()).toPoint();
    QMimeData mime;
    mime.setUrls({QUrl::fromLocalFile(m_cleanFile)});
    QDragEnterEvent enter(point, Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
    QCoreApplication::sendEvent(m_window, &enter);
    QVERIFY(enter.isAccepted());
    QDragMoveEvent move(point, Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
    QCoreApplication::sendEvent(m_window, &move);
    QVERIFY(move.isAccepted());
    QDropEvent drop(point, Qt::CopyAction, &mime, Qt::LeftButton, Qt::NoModifier);
    QCoreApplication::sendEvent(m_window, &drop);
    QVERIFY(drop.isAccepted());
    QTRY_COMPARE(QDir::fromNativeSeparators(m_scanner->filePath()), m_cleanFile);
    QTRY_VERIFY(m_report->isVisible());
    QVERIFY(m_choose->isVisible());
    QTRY_VERIFY_WITH_TIMEOUT(!m_scanner->busy(), 45000);
}

void ScanSmoke::scanFromDialog_data()
{
    QTest::addColumn<QString>("path");
    QTest::addColumn<QString>("expectedVerdict");
    QTest::addColumn<bool>("hasMarker");
    QTest::newRow("clean") << m_cleanFile << QStringLiteral("ClamAV не обнаружил угроз") << false;
    QTest::newRow("local-marker") << m_markerFile << QStringLiteral("Обнаружена угроза") << true;
}

void ScanSmoke::scanFromDialog()
{
    if (m_scanner->enginePath().isEmpty())
        QSKIP("clamscan is unavailable; the GUI interaction test runs independently");
    QVERIFY2(m_database->ready(), qPrintable(m_database->status()));
    QFETCH(QString, path);
    QFETCH(QString, expectedVerdict);
    QFETCH(bool, hasMarker);

    const qreal initialButtonY = m_choose->mapToScene(m_choose->boundingRect().center()).y();
    const QUrl selection = QUrl::fromLocalFile(path);
    // The platform dialog consumes this initial selection when it opens. accept()
    // reads the final selection back from its platform helper.
    QVERIFY(m_dialog->setProperty("selectedFile", selection));
    openDialog();
    if (QTest::currentTestFailed())
        return;
    QTRY_COMPARE(m_dialog->property("selectedFile").toUrl(), selection);
    QSignalSpy accepted(m_dialog, SIGNAL(accepted()));
    QVERIFY(accepted.isValid());
    QVERIFY(QMetaObject::invokeMethod(m_dialog, "accept"));
    QCOMPARE(accepted.count(), 1);
    QCOMPARE(QDir::fromNativeSeparators(m_scanner->filePath()), path);
    QTRY_VERIFY(m_report->isVisible());
    QVERIFY(m_choose->isVisible());
    QVERIFY(!m_terminal->isVisible());
    QTRY_VERIFY(m_choose->mapToScene(m_choose->boundingRect().center()).y() > initialButtonY);

    QTRY_VERIFY_WITH_TIMEOUT(!m_scanner->busy(), 45000);
    QVERIFY2(m_scanner->verdict() == expectedVerdict,
             qPrintable(m_scanner->verdict() + QLatin1Char('\n') + m_scanner->details()
                        + QLatin1Char('\n') + m_scanner->technicalLog()));
    QCOMPARE(m_scanner->phase(), QStringLiteral("finished"));
    QCOMPARE(m_scanner->details().contains(QStringLiteral("FileInspectorSmoke")), hasMarker);
    QTRY_VERIFY(m_verdict->isVisible());
    QVERIFY(m_logo->isVisible());
    QCOMPARE(m_logo->mapRectToScene(m_logo->boundingRect()), m_initialLogoRect);
    QTRY_COMPARE(m_verdict->property("text").toString(), expectedVerdict);
    QVERIFY(!m_terminal->isVisible());

    openDialog();
    if (QTest::currentTestFailed())
        return;
    QVERIFY(QMetaObject::invokeMethod(m_dialog, "reject"));
    QTRY_VERIFY(!m_dialog->property("visible").toBool());
    QVERIFY(m_verdict->isVisible());
    QCOMPARE(m_verdict->property("text").toString(), expectedVerdict);
}

void ScanSmoke::fullShowsLiveOutput()
{
    QTemporaryDir gates(m_temp.filePath(QStringLiteral("pro-XXXXXX")));
    QVERIFY(gates.isValid());
    const auto restoreGate = restoreEnvironmentOnExit(fixtureGateEnv);
    const QString firstGate = gates.filePath(QStringLiteral("first"));
    QVERIFY(qputenv(fixtureGateEnv, QFile::encodeName(firstGate)));
    QVERIFY2(m_database->ready(), qPrintable(m_database->status()));

    const auto visibleTerminalContains = [&](const QString &line) {
        const auto *output = m_window->findChild<QQuickItem *>(QStringLiteral("terminalOutput"));
        return output && output->isVisible() && output->property("text").toString().contains(line);
    };

    clickItem(m_full);
    QTRY_VERIFY(m_window->property("fullMode").toBool());
    QTRY_VERIFY(m_terminal->isVisible());
    QVERIFY(m_choose->isVisible());
    QCOMPARE(m_scanner->phase(), QStringLiteral("idle"));
    QVERIFY(m_scanner->verdict().isEmpty());
    QSignalSpy changes(m_scanner.get(), &ScanController::terminalChanged);
    QVERIFY(changes.isValid());
    const QUrl selection = QUrl::fromLocalFile(m_cleanFile);
    QVERIFY(m_dialog->setProperty("selectedFile", selection));
    openDialog();
    if (QTest::currentTestFailed())
        return;
    QTRY_COMPARE(m_dialog->property("selectedFile").toUrl(), selection);
    QVERIFY(QMetaObject::invokeMethod(m_dialog, "accept"));
    QTRY_VERIFY(m_report->isVisible());
    QTRY_VERIFY(m_terminal->isVisible());
    QTRY_VERIFY(m_scanner->terminalText().contains(QStringLiteral("PRO-STDOUT first")));
    QVERIFY(!changes.isEmpty());
    QCOMPARE(m_scanner->phase(), QStringLiteral("scanning"));

    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("PRO-STDOUT first")));
    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("PRO-STDERR first")));
    QVERIFY(m_logo->isVisible());
    QCOMPARE(m_logo->mapRectToScene(m_logo->boundingRect()), m_initialLogoRect);
    clickItem(m_full);
    QTRY_VERIFY(!m_terminal->isVisible());
    QVERIFY(m_report->isVisible());
    clickItem(m_full);
    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("PRO-STDOUT first")));
    QCOMPARE(m_scanner->phase(), QStringLiteral("scanning"));
    QVERIFY(!visibleTerminalContains(QStringLiteral("fixture: OK")));

    QVERIFY(writeFile(firstGate, "finish"));
    QTRY_COMPARE(m_scanner->phase(), QStringLiteral("finished"));
    QCOMPARE(m_scanner->resultKind(), QStringLiteral("clean"));
    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("fixture: OK")));
    clickItem(m_full);
    QTRY_VERIFY(!m_terminal->isVisible());
    QVERIFY(m_verdict->isVisible());
    clickItem(m_full);
    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("fixture: OK")));
    QFile starts(firstGate + QStringLiteral(".starts"));
    QVERIFY(starts.open(QIODevice::ReadOnly));
    QCOMPARE(starts.readAll(), QByteArray("start\n"));

    const QString secondGate = gates.filePath(QStringLiteral("second"));
    QVERIFY(qputenv(fixtureGateEnv, QFile::encodeName(secondGate)));
    m_scanner->rescan();
    QTRY_VERIFY(visibleTerminalContains(QStringLiteral("PRO-STDOUT second")));
    QVERIFY(!m_scanner->terminalText().contains(QStringLiteral("PRO-STDOUT first")));
    QVERIFY(!visibleTerminalContains(QStringLiteral("fixture: OK")));
    m_scanner->cancel();
    QTRY_VERIFY(!m_scanner->busy());
    QCOMPARE(m_scanner->verdict(), QStringLiteral("Проверка отменена"));
    QVERIFY(visibleTerminalContains(QStringLiteral("PRO-STDOUT second")));
}

void ScanSmoke::waitingForDatabase_data()
{
    QTest::addColumn<bool>("cancelBeforeReady");
    QTest::newRow("cancelled-job-stays-cancelled") << true;
    QTest::newRow("pending-job-starts-once") << false;
}

void ScanSmoke::waitingForDatabase()
{
    if (m_scanner->enginePath().isEmpty())
        QSKIP("clamscan is unavailable; the GUI interaction test runs independently");
    QFETCH(bool, cancelBeforeReady);
    QTemporaryDir emptyDatabase(m_temp.filePath(QStringLiteral("pending-XXXXXX")));
    QVERIFY(emptyDatabase.isValid());
    QVERIFY(qputenv("INSPECT_CLAM_DB", QFile::encodeName(emptyDatabase.path())));
    m_database->start();
    QVERIFY(!m_database->ready());
    QVERIFY(!m_database->updating());

    int scanStarts = 0;
    QObject observer;
    connect(m_scanner.get(), &ScanController::stateChanged, &observer, [&] {
        if (m_scanner->phase() == QStringLiteral("scanning"))
            ++scanStarts;
    });
    m_scanner->scanFile(QUrl::fromLocalFile(m_markerFile));
    QCOMPARE(m_scanner->phase(), QStringLiteral("waiting"));
    QVERIFY(m_scanner->busy());
    if (cancelBeforeReady) {
        m_scanner->cancel();
        QCOMPARE(m_scanner->verdict(), QStringLiteral("Проверка отменена"));
        QVERIFY(!m_scanner->busy());
    }

    const QString signature = QStringLiteral("prototype.ndb");
    QVERIFY(QFile::copy(QDir(m_fixtureDatabase).filePath(signature), emptyDatabase.filePath(signature)));
    m_database->retry();
    QVERIFY2(m_database->ready(), qPrintable(m_database->status()));
    m_database->retry();  // A repeated readiness notification must not enqueue another scan.
    QTRY_VERIFY_WITH_TIMEOUT(!m_scanner->busy(), 45000);
    QCOMPARE(scanStarts, cancelBeforeReady ? 0 : 1);
    const QString expected = cancelBeforeReady ? QStringLiteral("Проверка отменена") : QStringLiteral("Обнаружена угроза");
    QVERIFY2(m_scanner->verdict() == expected, qPrintable(m_scanner->technicalLog()));
    QTRY_COMPARE(m_verdict->property("text").toString(), expected);
}

void ScanSmoke::databaseSelectionDuringUpdate_data()
{
    QTest::addColumn<int>("systemAgeDays");
    QTest::addColumn<int>("privateAgeDays"); // Negative when there is no private generation.
    QTest::addColumn<int>("privateVersion");
    QTest::addColumn<bool>("waitsForUpdate");
    QTest::addColumn<bool>("selectsPrivate");
    QTest::addColumn<bool>("updateSucceeds");
    QTest::newRow("sole-old-system-database") << 9 << -1 << 0 << true << false << false;
    QTest::newRow("fresh-private-snapshot") << 9 << 1 << 40001 << false << true << false;
    QTest::newRow("fresher-system-database") << 1 << 9 << 39999 << false << false << false;
    QTest::newRow("higher-system-version-at-equal-age") << 1 << 1 << 39999 << false << false << false;
    QTest::newRow("old-system-updated-before-first-scan") << 9 << -1 << 0 << true << false << true;
}

void ScanSmoke::databaseSelectionDuringUpdate()
{
    QFETCH(int, systemAgeDays);
    QFETCH(int, privateAgeDays);
    QFETCH(int, privateVersion);
    QFETCH(bool, waitsForUpdate);
    QFETCH(bool, selectsPrivate);
    QFETCH(bool, updateSucceeds);
    QTemporaryDir temporary(m_temp.filePath(QStringLiteral("db-choice-XXXXXX")));
    QVERIFY(temporary.isValid());
    const QDir root(temporary.filePath(QStringLiteral("managed")));
    const QDir tools(temporary.filePath(QStringLiteral("engine")));
    QVERIFY(root.mkpath(QStringLiteral(".")));
    QVERIFY(tools.mkpath(QStringLiteral(".")));
#ifdef Q_OS_WIN
    const QString suffix = QStringLiteral(".exe");
    // Test executables can be deployed alongside their Qt runtime on Windows.
    const auto restorePath = restoreEnvironmentOnExit("PATH");
    QVERIFY(qputenv("PATH", QFile::encodeName(QCoreApplication::applicationDirPath()) + ';' + qgetenv("PATH")));
#else
    const QString suffix;
#endif
    const QString clamscan = tools.filePath(QStringLiteral("clamscan") + suffix);
    const QString freshclam = tools.filePath(QStringLiteral("freshclam") + suffix);
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), clamscan));
    QVERIFY(QFile::copy(QCoreApplication::applicationFilePath(), freshclam));

    const QDateTime now = QDateTime::currentDateTimeUtc();
    const QDateTime systemBuild = now.addDays(-systemAgeDays);
    const QDir installed(tools.filePath(QStringLiteral("database")));
    const QDir snapshot(root.filePath(QStringLiteral("db-ABC123")));
    QVERIFY(writeDatabaseHeaders(installed, systemBuild, 40000));
    if (privateAgeDays >= 0) {
        QVERIFY(writeDatabaseHeaders(snapshot, now.addDays(-privateAgeDays), privateVersion));
        QVERIFY(writeFile(root.filePath(QStringLiteral("current")), "db-ABC123"));
        QVERIFY(writeFile(snapshot.filePath(QStringLiteral(".inspector-snapshot")), "FileInspector-DB-v1"));
    }

    const QString gate = temporary.filePath(updateSucceeds ? QStringLiteral("release-success") : QStringLiteral("release"));
    const auto restoreGate = restoreEnvironmentOnExit(fixtureGateEnv);
    const auto restoreEngine = restoreEnvironmentOnExit("INSPECT_CLAMSCAN");
    QVERIFY(qputenv(fixtureGateEnv, QFile::encodeName(gate)));
    QVERIFY(qputenv("INSPECT_CLAMSCAN", QFile::encodeName(clamscan)));
    if (qEnvironmentVariableIsSet("INSPECT_CLAM_DB"))
        QVERIFY(qunsetenv("INSPECT_CLAM_DB")); // init/cleanup preserves the caller's override.
    ScanController scanner;
    QCOMPARE(scanner.enginePath(), clamscan);
    DatabaseManager database(scanner.enginePath(), nullptr, root.path());
    scanner.setDatabaseManager(&database);
    database.start();
    QTRY_VERIFY(QFileInfo::exists(gate + QStringLiteral(".updating")));
    QVERIFY(database.updating());
    QCOMPARE(database.ready(), !waitsForUpdate);
    QString chosen = selectsPrivate ? snapshot.path() : installed.path();
    scanner.scanFile(QUrl::fromLocalFile(m_cleanFile));
    if (waitsForUpdate) {
        QCOMPARE(scanner.phase(), QStringLiteral("waiting"));
        QVERIFY(database.databasePath().isEmpty());
        QVERIFY(!QFileInfo::exists(gate + QStringLiteral(".starts")));
    } else {
        QCOMPARE(database.databasePath(), chosen);
        QCOMPARE(scanner.phase(), QStringLiteral("scanning"));
        QTRY_VERIFY(QFileInfo::exists(gate + QStringLiteral(".starts")));
    }

    QVERIFY(writeFile(gate, "release the simulated update"));
    QTRY_VERIFY(!database.updating());
    if (updateSucceeds) {
        QFile current(root.filePath(QStringLiteral("current")));
        QVERIFY(current.open(QIODevice::ReadOnly));
        const QString published = QString::fromLatin1(current.readAll()).trimmed();
        QVERIFY(published.startsWith(QStringLiteral("db-")));
        QCOMPARE(QFileInfo(published).fileName(), published);
        chosen = root.filePath(published);
        QVERIFY(QFileInfo(QDir(chosen).filePath(QStringLiteral("daily.cvd"))).isFile());
    } else if (waitsForUpdate) {
        const QString status = database.status();
        QVERIFY2(status.contains(QStringLiteral("устар"), Qt::CaseInsensitive), qPrintable(status));
        const auto containsBuildDate = [&](const QDate &date) {
            return status.contains(date.toString(QStringLiteral("dd.MM.yyyy"))) || status.contains(date.toString(Qt::ISODate));
        };
        QVERIFY2(containsBuildDate(systemBuild.date()) || containsBuildDate(systemBuild.toLocalTime().date()), qPrintable(status));
    }
    QCOMPARE(database.databasePath(), chosen);
    QTRY_COMPARE(scanner.phase(), QStringLiteral("finished"));
    QCOMPARE(scanner.resultKind(), QStringLiteral("clean"));
    if (updateSucceeds)
        QVERIFY2(scanner.details().contains(QString::number(updatedDailyVersion)), qPrintable(scanner.details()));
    const QString output = QDir::fromNativeSeparators(scanner.technicalLog()).remove(QLatin1Char('\r'));
    QVERIFY2(output.split(QLatin1Char('\n')).contains(QStringLiteral("--database=") + chosen), qPrintable(output));
    QFile starts(gate + QStringLiteral(".starts"));
    QVERIFY(starts.open(QIODevice::ReadOnly));
    QCOMPARE(starts.readAll(), QByteArray("start\n"));
}

int main(int argc, char **argv)
{
    const QString gatePath = qEnvironmentVariable(fixtureGateEnv);
    if (!gatePath.isEmpty() && argc >= 3 && QByteArray(argv[argc - 2]) == "--") {
        QCoreApplication process(argc, argv);
        return runTerminalFixture(gatePath, process.arguments());
    }
    if (!gatePath.isEmpty() && argc >= 3 && QByteArray(argv[1]).startsWith("--config-file=")
        && QByteArray(argv[2]).startsWith("--datadir=")) {
        if (!writeFile(gatePath + QStringLiteral(".updating"), "started") || !waitForFixtureGate(gatePath))
            return 2;
        if (QFileInfo(gatePath).fileName() != QStringLiteral("release-success"))
            return 2;
        QCoreApplication process(argc, argv);
        const QString destination = process.arguments().at(2).sliced(QStringLiteral("--datadir=").size());
        return writeDatabaseHeaders(QDir(destination), QDateTime::currentDateTimeUtc(), updatedDailyVersion) ? 0 : 2;
    }
    qputenv("QT_QPA_PLATFORM", "offscreen");
    qputenv("QT_QUICK_BACKEND", "software");
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QGuiApplication app(argc, argv);
    QGuiApplication::setQuitOnLastWindowClosed(false);
    QQuickStyle::setStyle(QStringLiteral("Basic"));
    ScanSmoke suite;
    return QTest::qExec(&suite, argc, argv);
}

#include "ScanSmoke.moc"
