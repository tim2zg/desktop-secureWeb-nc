/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "libsync/securewebdownloadreply.h"
#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QTemporaryFile>
#include <QtTest>

namespace
{
using namespace Qt::StringLiterals;
using OCC::SecureWebDownloadInfo;
using OCC::SecureWebDownloadReply;

QByteArray fixtureBytes(qint64 offset, qint64 length)
{
    // The content depends on the absolute file offset, including across chunk boundaries.
    QByteArray bytes(length, Qt::Uninitialized);
    for (qint64 i = 0; i < length; ++i) {
        bytes[i] = static_cast<char>((offset + i) % 251);
    }
    return bytes;
}

int rangeHelper(const QByteArray &scenario)
{
    QFile input;
    if (!input.open(stdin, QIODevice::ReadOnly)) {
        return 1;
    }
    const auto request = QJsonDocument::fromJson(input.readAll()).object();
    QHttpHeaders requestHeaders;
    for (const auto &value : request.value(QStringLiteral("headers")).toArray()) {
        const auto pair = value.toArray();
        requestHeaders.append(pair.at(0).toString().toLatin1(), pair.at(1).toString().toLatin1());
    }
    const auto range = requestHeaders.value("range");
    const auto match = QRegularExpression(QStringLiteral("^bytes=([0-9]+)-([0-9]+)$")).match(QString::fromLatin1(range));
    const auto expectedTag = scenario == "updated" ? QByteArrayLiteral("\"revised\"") : QByteArrayLiteral("\"revision\"");
    if (request.value(QStringLiteral("method")).toString() != QStringLiteral("GET") || !match.hasMatch() || requestHeaders.value("if-match") != expectedTag
        || requestHeaders.value("authorization") != "Bearer fixture") {
        return 1;
    }
    const auto total = requestHeaders.value("x-test-total").toByteArray().toLongLong();
    const auto start = match.captured(1).toLongLong();
    const auto end = match.captured(2).toLongLong();
    if (start < 0 || end < start || end >= total || end - start + 1 > SecureWebDownloadReply::MaxChunkSize) {
        return 1;
    }

    const auto log = requestHeaders.value("x-test-log");
    if (!log.isEmpty() && (scenario != "transient" || start > 0)) {
        const auto path = QByteArray::fromBase64(log.toByteArray());
        QFile attempts(QString::fromUtf8(path));
        if (!attempts.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::ExistingOnly)) {
            return 1;
        }
        const bool firstAttempt = attempts.size() == 0;
        const auto entry = range.toByteArray() + '\n';
        if (attempts.write(entry) != entry.size() || !attempts.flush()) {
            return 1;
        }
        if (scenario == "transient" && firstAttempt) {
            return 75;
        }
    }
    if (scenario == "offline" || (scenario == "connection-lost" && start > 0)
        || (scenario == "tail-lost" && start == 2 * SecureWebDownloadReply::MaxChunkSize)) {
        return 75;
    }
    auto bytes = fixtureBytes(start + (scenario == "updated" ? 1 : 0), end - start + 1);
    const auto wrongOffset = scenario == "wrong-range" ? 1 : 0;
    const auto contentRange = QStringLiteral("bytes %1-%2/%3").arg(start + wrongOffset).arg(end).arg(total);
    const auto tag = scenario == "changed" && start > 0 ? QStringLiteral("\"revised\"") : QString::fromLatin1(expectedTag);
    const auto declaredSize = scenario == "wrong-length" ? bytes.size() + 1 : bytes.size();
    QJsonArray headers{QJsonArray{QStringLiteral("Content-Range"), contentRange},
                       QJsonArray{QStringLiteral("Content-Length"), QString::number(declaredSize)},
                       QJsonArray{QStringLiteral("Content-MD5"), QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Md5).toBase64())},
                       QJsonArray{QStringLiteral("ETag"), tag}};
    if (scenario == "short-body") {
        bytes.chop(1);
    }
    if (scenario == "duplicate-range") {
        headers.append(QJsonArray{QStringLiteral("Content-Range"), contentRange});
    }
    int status = 206;
    if (scenario == "redirect") {
        status = 307;
        headers = {};
        headers.append(QJsonArray{QStringLiteral("Location"), QStringLiteral("/relocated/file")});
    } else if (scenario == "unauthorized") {
        status = 401;
        headers = {};
        headers.append(QJsonArray{QStringLiteral("WWW-Authenticate"), QStringLiteral("Basic realm=\"fixture\"")});
    } else if (scenario == "ignored") {
        status = 200;
    } else if (scenario == "precondition") {
        status = 412;
    } else if (scenario == "rate-limited") {
        status = 429;
        headers.append(QJsonArray{QStringLiteral("Retry-After"), QStringLiteral("600")});
    } else if (scenario == "busy") {
        status = 503;
        headers.append(QJsonArray{QStringLiteral("Retry-After"), QStringLiteral("1")});
    }
    const auto output = QJsonDocument(QJsonObject{{QStringLiteral("status"), status},
                                                  {QStringLiteral("headers"), headers},
                                                  {QStringLiteral("body"), QString::fromLatin1(bytes.toBase64())}})
                            .toJson(QJsonDocument::Compact);
    QFile stream;
    if (!stream.open(stdout, QIODevice::WriteOnly) || stream.write(output) != output.size() || !stream.flush()) {
        return 1;
    }
    return 0;
}

QNetworkRequest fixtureRequest(qint64 size, qint64 resume = 0)
{
    QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example.test/remote.php/dav/files/qa/file")));
    request.setRawHeader("Authorization", "Bearer fixture");
    request.setRawHeader("X-Test-Total", QByteArray::number(size));
    if (resume > 0) {
        request.setRawHeader("Range", "bytes=" + QByteArray::number(resume) + '-');
    }
    return request;
}

class SavedRange final : public OCC::SecureWebDownloadPrefix
{
public:
    [[nodiscard]] qint64 size() const override
    {
        return _bytes.size();
    }
    [[nodiscard]] QByteArray readRange(qint64 offset) override
    {
        return readable && offset == 0 ? _bytes : QByteArray{};
    }
    void appendRange(qint64 offset, const QByteArray &data) override
    {
        if (offset == 0) {
            _bytes = data;
        }
    }
    void clear() override
    {
        _bytes.clear();
    }
    bool readable = true;

private:
    QByteArray _bytes;
};
}

class TestSecureWebDownloadReply : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void reopensWithVerifiedPrefix_data()
    {
        QTest::addColumn<QString>("scenario");
        QTest::addColumn<QByteArray>("fileId");
        QTest::addColumn<bool>("readable");
        QTest::addColumn<int>("requests");
        QTest::newRow("resume") << u"valid"_s << "original"_ba << true << 1;
        QTest::newRow("different-file-same-tag") << u"valid"_s << "different"_ba << true << 2;
        QTest::newRow("damaged-prefix") << u"valid"_s << "original"_ba << false << 3;
        QTest::newRow("access-revoked") << u"unauthorized"_s << "original"_ba << true << 1;
    }

    void reopensWithVerifiedPrefix()
    {
        QFETCH(QString, scenario);
        QFETCH(QByteArray, fileId);
        QFETCH(bool, readable);
        QFETCH(int, requests);
        constexpr auto total = SecureWebDownloadReply::MaxChunkSize + 123;
        auto request = fixtureRequest(total);
        auto saved = QSharedPointer<SavedRange>::create();
        saved->select(request.url(), "original", "\"revision\"", total);
        saved->appendRange(0, fixtureBytes(0, SecureWebDownloadReply::MaxChunkSize));
        saved->readable = readable;
        const SecureWebDownloadInfo info{total, "revision", fileId, saved.toWeakRef()};
        request.setAttribute(SecureWebDownloadInfo::RequestAttribute, QVariant::fromValue(info));
        SecureWebDownloadReply reply(request, total, info.etag, scenario, nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy sent(&reply, &QNetworkReply::requestSent);
        QSignalSpy metadata(&reply, &QNetworkReply::metaDataChanged);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QByteArray received;
        connect(&reply, &QIODevice::readyRead, this, [&] {
            received += reply.readAll();
        });
        QVERIFY(done.wait(std::chrono::seconds(90)));
        QCOMPARE(sent.size(), requests);
        QCOMPARE(metadata.size(), 1);
        QCOMPARE(saved->size(), 0);
        if (scenario == u"unauthorized"_s) {
            QCOMPARE(reply.error(), QNetworkReply::AuthenticationRequiredError);
            QVERIFY(received.isEmpty());
        } else {
            QCOMPARE(reply.error(), QNetworkReply::NoError);
            QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 200);
            QCOMPARE(reply.rawHeader("Content-Length").toLongLong(), total);
            QCOMPARE(received, fixtureBytes(0, total));
        }
    }

    void retriesOnlyTheMissingRange()
    {
        QTemporaryFile attempts;
        QVERIFY(attempts.open());
        attempts.close();
        auto request = fixtureRequest(4096, 1024);
        request.setRawHeader("X-Test-Log", attempts.fileName().toUtf8().toBase64());
        SecureWebDownloadReply reply(request, 4096, "revision", QStringLiteral("transient"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QSignalSpy metadata(&reply, &QNetworkReply::metaDataChanged);
        QSignalSpy progress(&reply, &QNetworkReply::downloadProgress);
        QVERIFY(done.wait(std::chrono::seconds(15)));
        QCOMPARE(reply.error(), QNetworkReply::NoError);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 206);
        QCOMPARE(metadata.size(), 1);
        QCOMPARE(progress.size(), 1);
        QCOMPARE(reply.readAll(), fixtureBytes(1024, 3072));
        QVERIFY(attempts.open());
        QCOMPARE(attempts.readAll(), "bytes=1024-4095\nbytes=1024-4095\n");
    }

    void boundsRecoveryAttempts_data()
    {
        QTest::addColumn<QString>("scenario");
        QTest::addColumn<int>("attempts");
        QTest::addColumn<int>("status");
        QTest::newRow("transport") << QStringLiteral("offline") << 3 << 0;
        QTest::newRow("server") << QStringLiteral("busy") << 3 << 503;
        QTest::newRow("long-delay") << QStringLiteral("rate-limited") << 1 << 429;
        QTest::newRow("permanent") << QStringLiteral("unauthorized") << 1 << 401;
        QTest::newRow("stale") << QStringLiteral("precondition") << 1 << 412;
    }

    void boundsRecoveryAttempts()
    {
        QFETCH(QString, scenario);
        QFETCH(int, attempts);
        QFETCH(int, status);
        SecureWebDownloadReply reply(fixtureRequest(128), 128, "revision", scenario, nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy sent(&reply, &QNetworkReply::requestSent);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QSignalSpy errors(&reply, &QNetworkReply::errorOccurred);
        QVERIFY(done.wait(std::chrono::seconds(15)));
        QCOMPARE(sent.size(), attempts);
        QCOMPARE(done.size(), 1);
        QCOMPARE(errors.size(), 1);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), status);
        QVERIFY(reply.readAll().isEmpty());
    }

    void cancellationStopsRecovery()
    {
        SecureWebDownloadReply reply(fixtureRequest(128), 128, "revision", QStringLiteral("offline"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy sent(&reply, &QNetworkReply::requestSent);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(sent.wait());
        QVERIFY(!done.wait(250));
        reply.abort();
        QCOMPARE(reply.error(), QNetworkReply::OperationCanceledError);
        QVERIFY(!sent.wait(1300));
        QCOMPARE(done.size(), 1);
    }

    void streamsValidatedRanges_data()
    {
        QTest::addColumn<qint64>("offset");
        QTest::newRow("fresh") << qint64(0);
        QTest::newRow("resume") << qint64(41);
    }
    void streamsValidatedRanges()
    {
        QFETCH(qint64, offset);
        const auto total = SecureWebDownloadReply::MaxChunkSize + 143;
        SecureWebDownloadReply reply(fixtureRequest(total, offset),
                                     total,
                                     "revision",
                                     QStringLiteral("valid"),
                                     nullptr,
                                     QCoreApplication::applicationFilePath());
        QCryptographicHash downloaded(QCryptographicHash::Sha256);
        qint64 count = 0;
        connect(&reply, &QIODevice::readyRead, this, [&] {
            const auto bytes = reply.readAll();
            downloaded.addData(bytes);
            count += bytes.size();
        });
        QSignalSpy metadata(&reply, &QNetworkReply::metaDataChanged);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait(std::chrono::seconds(90)));
        QCOMPARE(done.count(), 1);
        QCOMPARE(reply.error(), QNetworkReply::NoError);
        QCOMPARE(metadata.count(), 1);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), offset ? 206 : 200);
        QCOMPARE(reply.rawHeader("Content-Length").toLongLong(), total - offset);
        QVERIFY(!reply.hasRawHeader("Content-MD5"));
        QCOMPARE(reply.rawHeader("Content-Range"),
                 offset ? QByteArray("bytes ") + QByteArray::number(offset) + '-' + QByteArray::number(total - 1) + '/' + QByteArray::number(total)
                        : QByteArray());
        QCOMPARE(count, total - offset);
        QCOMPARE(downloaded.result(), QCryptographicHash::hash(fixtureBytes(offset, count), QCryptographicHash::Sha256));
    }

    void unsatisfiableResume_data()
    {
        QTest::addColumn<qint64>("offset");
        QTest::newRow("at-eof") << qint64(128);
        QTest::newRow("beyond-eof") << qint64(129);
    }
    void unsatisfiableResume()
    {
        QFETCH(qint64, offset);
        constexpr qint64 total = 128;
        SecureWebDownloadReply reply(fixtureRequest(total, offset),
                                     total,
                                     "revision",
                                     QStringLiteral("valid"),
                                     nullptr,
                                     QCoreApplication::applicationFilePath());
        QSignalSpy ready(&reply, &QIODevice::readyRead);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 416);
        QCOMPARE(reply.rawHeader("Content-Range"), QByteArray("bytes */128"));
        QCOMPARE(ready.count(), 0);
        QVERIFY(reply.readAll().isEmpty());
    }

    void preservesInitialRedirectAndChallenge_data()
    {
        QTest::addColumn<QString>("scenario");
        QTest::addColumn<int>("status");
        QTest::newRow("redirect") << QStringLiteral("redirect") << 307;
        QTest::newRow("auth-challenge") << QStringLiteral("unauthorized") << 401;
    }
    void preservesInitialRedirectAndChallenge()
    {
        QFETCH(QString, scenario);
        QFETCH(int, status);
        constexpr qint64 total = 128;
        SecureWebDownloadReply reply(fixtureRequest(total), total, "revision", scenario, nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy ready(&reply, &QIODevice::readyRead);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), status);
        if (status == 307) {
            QCOMPARE(reply.attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl(), QUrl(QStringLiteral("/relocated/file")));
            QCOMPARE(reply.rawHeader("Location"), QByteArray("/relocated/file"));
        } else {
            QCOMPARE(reply.rawHeader("WWW-Authenticate"), QByteArray("Basic realm=\"fixture\""));
        }
        QCOMPARE(ready.count(), 0);
        QVERIFY(reply.readAll().isEmpty());
    }

    void rejectsInconsistentResponse_data()
    {
        QTest::addColumn<QString>("scenario");
        for (const char *scenario : {"ignored", "wrong-range", "wrong-length", "short-body", "duplicate-range", "precondition"}) {
            QTest::newRow(scenario) << QString::fromLatin1(scenario);
        }
    }
    void rejectsInconsistentResponse()
    {
        QFETCH(QString, scenario);
        constexpr qint64 total = 128;
        SecureWebDownloadReply reply(fixtureRequest(total), total, "revision", scenario, nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy ready(&reply, &QIODevice::readyRead);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QVERIFY(reply.error() != QNetworkReply::NoError);
        QCOMPARE(ready.count(), 0);
        QVERIFY(reply.readAll().isEmpty());
        if (scenario == QStringLiteral("precondition")) {
            QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 412);
        }
    }

    void rejectsChangedRevisionMidstream()
    {
        const auto total = SecureWebDownloadReply::MaxChunkSize + 23;
        SecureWebDownloadReply reply(fixtureRequest(total), total, "revision", QStringLiteral("changed"), nullptr, QCoreApplication::applicationFilePath());
        qint64 received = 0;
        connect(&reply, &QIODevice::readyRead, this, [&] {
            received += reply.readAll().size();
        });
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait(std::chrono::seconds(90)));
        QVERIFY(reply.error() != QNetworkReply::NoError);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 412);
        QCOMPARE(received, SecureWebDownloadReply::MaxChunkSize);
        QVERIFY(reply.readAll().isEmpty());
    }

    void downstreamControlsNextRange()
    {
        const auto total = SecureWebDownloadReply::MaxChunkSize + 87;
        SecureWebDownloadReply reply(fixtureRequest(total), total, "revision", QStringLiteral("valid"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy ready(&reply, &QIODevice::readyRead);
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(ready.wait(std::chrono::seconds(90)));
        QCOMPARE(reply.bytesAvailable(), SecureWebDownloadReply::MaxChunkSize);
        QCOMPARE(reply.read(11).size(), 11);
        QTest::qWait(30);
        QCOMPARE(ready.count(), 1);
        QCOMPARE(done.count(), 0);
        reply.abort();
        QCOMPARE(done.count(), 1);
        QCOMPARE(reply.error(), QNetworkReply::OperationCanceledError);
    }

    void nativeLargeDavDownload()
    {
        const auto url = qEnvironmentVariable("SECUREWEB_TEST_LARGE_URL");
        if (url.isEmpty()) {
            QSKIP("Set SECUREWEB_TEST_LARGE_URL, _SIZE, _SHA256 and _ETAG for a seeded Nextcloud file.");
        }
        const auto size = qgetenv("SECUREWEB_TEST_LARGE_SIZE").toLongLong();
        const auto sha256 = qgetenv("SECUREWEB_TEST_LARGE_SHA256");
        const auto tag = qgetenv("SECUREWEB_TEST_LARGE_ETAG");
        QVERIFY(size > 32 * 1024 * 1024);
        QVERIFY(sha256.size() == 64 && !tag.isEmpty());
        QNetworkRequest request{QUrl(url)};
        request.setRawHeader("Authorization", qgetenv("SECUREWEB_TEST_BASIC_AUTH"));
        const auto profile = qEnvironmentVariable("SECUREWEB_TEST_PROFILE");
        const auto helper = qEnvironmentVariable("SECUREWEB_TEST_HELPER");
        SecureWebDownloadReply reply(request, size, tag, profile, nullptr, helper);
        QCryptographicHash downloaded(QCryptographicHash::Sha256);
        constexpr qint64 tailSize = 4093;
        QByteArray tail;
        qint64 count = 0;
        connect(&reply, &QIODevice::readyRead, this, [&] {
            const auto bytes = reply.readAll();
            downloaded.addData(bytes);
            count += bytes.size();
            if (count > size - tailSize) {
                tail += bytes.last(qMin<qint64>(bytes.size(), count - (size - tailSize)));
            }
        });
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait(std::chrono::minutes(5)));
        QCOMPARE(reply.error(), QNetworkReply::NoError);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 200);
        QCOMPARE(count, size);
        QCOMPARE(downloaded.result().toHex(), sha256);
        request.setRawHeader("Range", "bytes=" + QByteArray::number(size - tailSize) + '-');
        SecureWebDownloadReply resumed(request, size, tag, profile, nullptr, helper);
        QSignalSpy resumedDone(&resumed, &QNetworkReply::finished);
        QVERIFY(resumedDone.wait(std::chrono::seconds(60)));
        QCOMPARE(resumed.error(), QNetworkReply::NoError);
        QCOMPARE(resumed.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 206);
        QCOMPARE(tail.size(), tailSize);
        QCOMPARE(resumed.readAll(), tail);

        SecureWebDownloadReply stale(request, size, tag.toHex() + "-stale", profile, nullptr, helper);
        QSignalSpy staleDone(&stale, &QNetworkReply::finished);
        QVERIFY(staleDone.wait(std::chrono::seconds(60)));
        QCOMPARE(stale.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 412);
        QVERIFY(stale.error() != QNetworkReply::NoError);
        QVERIFY(stale.readAll().isEmpty());
    }
};

int main(int argc, char **argv)
{
    if (argc == 3 && QByteArray(argv[1]) == "--profile") {
        return rangeHelper(argv[2]);
    }
    QCoreApplication application(argc, argv);
    TestSecureWebDownloadReply test;
    return QTest::qExec(&test, argc, argv);
}
#include "testsecurewebdownloadreply.moc"
