/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "syncenginetestutils.h"

#include "libsync/securewebdownloadreply.h"
#include "vfs/cfapi/cfapiwrapper.h"

#include <QCryptographicHash>
#include <QFile>
#include <QProcess>
#include <QTemporaryFile>
#include <QtTest>
#include <cstdio>

using namespace OCC;
using namespace Qt::StringLiterals;

namespace
{
// Windows prevents the registered sync provider from implicitly hydrating its
// own files. Run the read in another process, as when a user opens the file.
int hashPlaceholder(const QString &path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!file.open(QIODevice::ReadOnly) || !hash.addData(&file) || file.error() != QFileDevice::NoError || file.pos() != file.size()) {
        return 1;
    }
    const auto digest = hash.result().toHex();
    return std::fwrite(digest.constData(), 1, digest.size(), stdout) == static_cast<size_t>(digest.size()) ? 0 : 1;
}
}

class TestSecureWebCfApi : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void initTestCase()
    {
        QStandardPaths::setTestModeEnabled(true);
        qputenv("SECUREWEB_NEXTCLOUD_PROFILE", "cfapi-test");
    }

    void readsLargeOnlineOnlyFile_data()
    {
        constexpr qint64 limit = 32 * 1024 * 1024;
        // SHA-256 of a fixture whose byte i is (i + version offset) modulo 251.
        const QByteArray original = "a255b603e0fcf79cfeeae62680d32a48c662a57cd085925a18daaf4a26bd3cb2";
        const QByteArray aligned = "6f65613c872f2877852052ee939fff19a63eb58ccd27577c4aab8998f6be961b";
        const QByteArray updated = "1178ef18b3afe641a2af7ea6889e3780ffb9a74322c05628dd7ddfd433790800";
        const QByteArray first = "bytes=0-16777215\n";
        const QByteArray second = "bytes=16777216-33554431\n";
        const QByteArray tail = "bytes=33554432-33554554\n";
        const QByteArray full = first + second + tail;
        const QByteArray outage = first + second.repeated(3);
        QTest::addColumn<QStringList>("scenarios");
        QTest::addColumn<qint64>("fileSize");
        QTest::addColumn<QByteArray>("digest");
        QTest::addColumn<QByteArray>("expectedRanges");
        QTest::newRow("fresh") << QStringList{u"valid"_s} << limit + 123 << original << full;
        QTest::newRow("aligned") << QStringList{u"valid"_s} << limit + 4096 << aligned
                                 << QByteArray(first + second + "bytes=33554432-33558527\n");
        QTest::newRow("auto-retry") << QStringList{u"transient"_s} << limit + 123 << original << QByteArray(second + second + tail);
        QTest::newRow("interrupted") << QStringList{u"connection-lost"_s, u"valid"_s} << limit + 123 << original
                                     << QByteArray(outage + second + tail);
        QTest::newRow("interrupted-again") << QStringList{u"connection-lost"_s, u"tail-lost"_s, u"valid"_s} << limit + 123 << original
                                           << QByteArray(outage + second + tail.repeated(3) + tail);
        QTest::newRow("changed") << QStringList{u"changed"_s, u"updated"_s} << limit + 123 << updated << QByteArray(first + second + full);
        QTest::newRow("changed-on-reopen") << QStringList{u"connection-lost"_s, u"precondition"_s, u"updated"_s} << limit + 123 << updated
                                           << QByteArray(outage + second + full);
    }

    void readsLargeOnlineOnlyFile()
    {
        QFETCH(QStringList, scenarios);
        QFETCH(qint64, fileSize);
        QFETCH(QByteArray, digest);
        QFETCH(QByteArray, expectedRanges);
        const auto name = u"large.bin"_s;
        FakeFolder folder{FileInfo{}};
        const auto vfs = QSharedPointer<Vfs>(createVfsFromPlugin(Vfs::WindowsCfApi).release());
        QVERIFY(vfs);
        folder.switchToVfs(vfs);
        QVERIFY(CfApiWrapper::setPinState(QDir::toNativeSeparators(folder.localPath()), PinState::OnlineOnly, CfApiWrapper::NoRecurse));
        folder.remoteModifier().insert(name, fileSize);
        folder.remoteModifier().find(name)->etag = "revision";
        QVERIFY(folder.syncOnce());
        const auto path = folder.localPath() + name;
        QVERIFY(QFileInfo::exists(path));
        QVERIFY(CfApiWrapper::isSparseFile(path));
        SyncJournalFileRecord record;
        QVERIFY(folder.syncJournal().getFileRecord(name, &record));
        QVERIFY(record.isVirtualFile());
        QCOMPARE(record._etag, "revision");
        QCOMPARE(record._fileSize, fileSize);

        const auto helper = QCoreApplication::applicationDirPath() + u"/SecureWebDownloadReplyTest.exe"_s;
        QVERIFY(QFileInfo::exists(helper));
        QString scenario;
        QList<SecureWebDownloadInfo> downloads;
        qint64 verifiedBytes = 0;
        bool dataReady = false;
        int rangeRequests = 0;
        QTemporaryFile attempts;
        QVERIFY(attempts.open());
        attempts.close();
        folder.setServerOverride([&](QNetworkAccessManager::Operation op, const QNetworkRequest &request, QIODevice *) -> QNetworkReply * {
            if (op != QNetworkAccessManager::GetOperation || getFilePathFromUrl(request.url()) != name) {
                return nullptr;
            }
            const auto info = request.attribute(SecureWebDownloadInfo::RequestAttribute).value<SecureWebDownloadInfo>();
            downloads.append(info);
            if (info.size != fileSize) {
                return new FakeErrorReply(op, request, this, 413);
            }
            auto fixtureRequest = request;
            fixtureRequest.setRawHeader("Authorization", "Bearer fixture");
            fixtureRequest.setRawHeader("X-Test-Total", QByteArray::number(fileSize));
            fixtureRequest.setRawHeader("X-Test-Log", attempts.fileName().toUtf8().toBase64());
            auto *reply = new SecureWebDownloadReply(fixtureRequest, info.size, info.etag, scenario, this, helper);
            connect(reply, &QNetworkReply::requestSent, this, [&] { ++rangeRequests; });
            connect(reply, &QIODevice::readyRead, this, [&] { dataReady = true; });
            connect(reply, &QNetworkReply::downloadProgress, this, [&](qint64 received, qint64) {
                verifiedBytes = received;
            });
            return reply;
        });

        QProcess reader;
        reader.setProgram(QCoreApplication::applicationFilePath());
        reader.setArguments({u"--hash-placeholder"_s, path});
        QSignalSpy readFinished(&reader, &QProcess::finished);
        QSignalSpy failures(vfs.get(), &Vfs::failureHydrating);
        while (!scenarios.isEmpty()) {
            scenario = scenarios.takeFirst();
            downloads.clear();
            failures.clear();
            verifiedBytes = 0;
            dataReady = false;
            reader.start();
            QVERIFY(readFinished.wait(std::chrono::seconds(90)));
            QCOMPARE(reader.exitStatus(), QProcess::NormalExit);
            QTRY_VERIFY_WITH_TIMEOUT(!vfs->isHydrating(), 10000);
            QVERIFY(folder.syncJournal().getFileRecord(name, &record));
            QCOMPARE(downloads.size(), 1);
            QCOMPARE(downloads.first().size, fileSize);
            QCOMPARE(downloads.first().etag, scenario == u"updated"_s ? "revised" : "revision");
            if (scenarios.isEmpty()) {
                QCOMPARE(reader.exitCode(), 0);
                QCOMPARE(verifiedBytes, fileSize);
                QVERIFY(failures.isEmpty());
                QCOMPARE(record._type, ItemTypeFile);
                QCOMPARE(reader.readAllStandardOutput(), digest);
                continue;
            }

            QCOMPARE(reader.exitCode(), 1);
            QVERIFY(record.isVirtualFile());
            QCOMPARE(record._etag, "revision");
            QCOMPARE(failures.size(), 1);
            if (scenario == u"precondition"_s) {
                // The retry must validate the remote version before returning cached bytes.
                QVERIFY(!dataReady);
                QCOMPARE(verifiedBytes, 0);
            } else {
                QCOMPARE(verifiedBytes, scenario == u"tail-lost"_s ? 2 * SecureWebDownloadReply::MaxChunkSize : SecureWebDownloadReply::MaxChunkSize);
            }
            if (scenario == u"changed"_s || scenario == u"precondition"_s) {
                QCOMPARE(failures.first().at(1).toInt(), 412);
                folder.remoteModifier().setContents(name, 'R');
                folder.remoteModifier().find(name)->etag = "revised";
                QVERIFY(folder.syncOnce());
            }
        }
        QVERIFY(attempts.open());
        QCOMPARE(attempts.readAll(), expectedRanges);
        if (scenario == u"transient"_s) {
            QCOMPARE(rangeRequests, 4);
        }
    }
};

int main(int argc, char **argv)
{
    QCoreApplication application(argc, argv);
    if (application.arguments().size() == 3 && application.arguments().at(1) == u"--hash-placeholder"_s) {
        return hashPlaceholder(application.arguments().at(2));
    }
    TestSecureWebCfApi test;
    return QTest::qExec(&test, argc, argv);
}

#include "testsecurewebcfapi.moc"
