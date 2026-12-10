/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <QtTest>
#include <QBuffer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QTemporaryFile>
#include <QUuid>
#include <QXmlStreamReader>
#include <cstdio>
#include "libsync/securewebreply.h"

class TestSecureWebReply : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void davRoundTrip()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/remote.php/dav/a%20b")));
        request.setAttribute(QNetworkRequest::CustomVerbAttribute, "PROPFIND");
        request.setRawHeader("Depth", "1");
        QBuffer body;
        body.setData("xml");
        body.open(QIODevice::ReadOnly);
        OCC::SecureWebReply reply(QNetworkAccessManager::CustomOperation, request, &body,
            QStringLiteral("success"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::NoError);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), 207);
        const auto captured = QJsonDocument::fromJson(reply.readAll()).object();
        QCOMPARE(captured.value(QStringLiteral("method")).toString(), QStringLiteral("PROPFIND"));
        QCOMPARE(captured.value(QStringLiteral("url")).toString(), request.url().toString(QUrl::FullyEncoded));
        QCOMPARE(captured.value(QStringLiteral("body")).toString(), QStringLiteral("eG1s"));
    }
    void malformedResponseFails()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/")));
        OCC::SecureWebReply reply(QNetworkAccessManager::GetOperation, request, nullptr,
            QStringLiteral("malformed"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::ProtocolFailure);
    }
    void responseHeadersAndRedirect_data()
    {
        QTest::addColumn<int>("status");
        QTest::addColumn<bool>("redirect");
        QTest::newRow("created") << 201 << false;
        QTest::newRow("temporary-redirect") << 307 << true;
    }
    void responseHeadersAndRedirect()
    {
        QFETCH(int, status);
        QFETCH(bool, redirect);
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/remote.php/dav/")));
        OCC::SecureWebReply reply(QNetworkAccessManager::GetOperation, request, nullptr,
            QString::number(status), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::NoError);
        QCOMPARE(reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt(), status);
        QCOMPARE(reply.rawHeader("Location"), QByteArray("folder/"));
        QCOMPARE(reply.headers().values("Set-Cookie"), QList<QByteArray>({"a=1; Path=/", "b=2; Path=/"}));
        QCOMPARE(reply.attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl(),
            redirect ? QUrl(QStringLiteral("folder/")) : QUrl());
    }
    void invalidHeadersDoNotPublishResponse()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/")));
        OCC::SecureWebReply reply(QNetworkAccessManager::GetOperation, request, nullptr,
            QStringLiteral("invalid-headers"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QSignalSpy metadata(&reply, &QNetworkReply::metaDataChanged);
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::ProtocolFailure);
        QCOMPARE(metadata.count(), 0);
        QVERIFY(!reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).isValid());
        QVERIFY(reply.rawHeaderPairs().isEmpty());
        QVERIFY(reply.readAll().isEmpty());
    }
    void destroyedUploadDeviceFails()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/")));
        auto body = std::make_unique<QBuffer>();
        body->setData("body");
        body->open(QIODevice::ReadOnly);
        OCC::SecureWebReply reply(QNetworkAccessManager::PutOperation, request, body.get(),
            QStringLiteral("success"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        body.reset();
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::OperationCanceledError);
    }
    void oversizedUploadDoesNotStartHelper()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/")));
        QTemporaryFile body;
        QVERIFY(body.open());
        QVERIFY(body.resize(OCC::SecureWebReply::MaxBodySize + 1));
        OCC::SecureWebReply reply(QNetworkAccessManager::PutOperation, request, &body,
            QStringLiteral("success"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        QSignalSpy sent(&reply, &QNetworkReply::requestSent);
        QVERIFY(done.wait());
        QCOMPARE(reply.error(), QNetworkReply::ContentOperationNotPermittedError);
        QCOMPARE(sent.count(), 0);
    }
    void cancellationFinishesOnce()
    {
        QNetworkRequest request(QUrl(QStringLiteral("https://cloud.example/")));
        OCC::SecureWebReply reply(QNetworkAccessManager::GetOperation, request, nullptr,
            QStringLiteral("success"), nullptr, QCoreApplication::applicationFilePath());
        QSignalSpy done(&reply, &QNetworkReply::finished);
        reply.abort();
        QTest::qWait(20);
        QCOMPARE(done.count(), 1);
        QCOMPARE(reply.error(), QNetworkReply::OperationCanceledError);
    }
    void nativeDavRoundTrip()
    {
        const auto helper = qEnvironmentVariable("SECUREWEB_TEST_HELPER");
        if (helper.isEmpty()) {
            QSKIP("Set SECUREWEB_TEST_HELPER to run the native SecureWeb DAV test.");
        }
        const auto profile = qEnvironmentVariable("SECUREWEB_TEST_PROFILE");
        const QUrl directory(qEnvironmentVariable("SECUREWEB_TEST_DAV_URL"));
        const auto authorization = qgetenv("SECUREWEB_TEST_BASIC_AUTH");
        QVERIFY(!profile.isEmpty());
        QVERIFY(directory.isValid() && !directory.host().isEmpty() && directory.path().endsWith('/'));
        QVERIFY(!authorization.isEmpty());

        const auto request = [&](const QUrl &url) {
            QNetworkRequest result(url);
            result.setRawHeader("Authorization", authorization);
            return result;
        };
        const auto waitForReply = [](OCC::SecureWebReply &reply) {
            QSignalSpy done(&reply, &QNetworkReply::finished);
            return done.wait(std::chrono::seconds(90));
        };
        const auto httpStatus = [](const OCC::SecureWebReply &reply) {
            return reply.attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        };

        const auto statusUrl = qEnvironmentVariable("SECUREWEB_TEST_STATUS_URL");
        if (!statusUrl.isEmpty()) {
            OCC::SecureWebReply status(QNetworkAccessManager::GetOperation, QNetworkRequest(QUrl(statusUrl)), nullptr,
                profile, nullptr, helper);
            QVERIFY(waitForReply(status));
            QCOMPARE(httpStatus(status), 200);
            QVERIFY(QJsonDocument::fromJson(status.readAll()).object().value(QStringLiteral("installed")).toBool());
        }

        auto listingRequest = request(directory);
        listingRequest.setAttribute(QNetworkRequest::CustomVerbAttribute, "PROPFIND");
        listingRequest.setRawHeader("Depth", "1");
        listingRequest.setRawHeader("Content-Type", "application/xml; charset=utf-8");
        QBuffer listingBody;
        listingBody.setData("<?xml version=\"1.0\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:getetag/></d:prop></d:propfind>");
        QVERIFY(listingBody.open(QIODevice::ReadOnly));
        OCC::SecureWebReply listing(QNetworkAccessManager::CustomOperation, listingRequest, &listingBody,
            profile, nullptr, helper);
        QVERIFY(waitForReply(listing));
        QCOMPARE(httpStatus(listing), 207);
        QXmlStreamReader multistatus(listing.readAll());
        QVERIFY(multistatus.readNextStartElement());
        QCOMPARE(multistatus.name(), QStringLiteral("multistatus"));
        QCOMPARE(multistatus.namespaceUri(), QStringLiteral("DAV:"));

        const auto unique = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto fileRequest = request(directory.resolved(QUrl(QStringLiteral("secureweb-test-%1.txt").arg(unique))));
        const auto renamedRequest = request(directory.resolved(QUrl(QStringLiteral("secureweb moved-%1.txt").arg(unique))));
        const QByteArray content("Nextcloud SecureWeb DAV test\n");
        QBuffer uploadBody;
        uploadBody.setData(content);
        QVERIFY(uploadBody.open(QIODevice::ReadOnly));
        OCC::SecureWebReply upload(QNetworkAccessManager::PutOperation, fileRequest, &uploadBody, profile, nullptr, helper);
        QVERIFY(waitForReply(upload));
        const auto uploadStatus = httpStatus(upload);
        QVERIFY(uploadStatus == 200 || uploadStatus == 201 || uploadStatus == 204);

        OCC::SecureWebReply download(QNetworkAccessManager::GetOperation, fileRequest, nullptr, profile, nullptr, helper);
        const auto downloaded = waitForReply(download);

        OCC::SecureWebReply head(QNetworkAccessManager::HeadOperation, fileRequest, nullptr, profile, nullptr, helper);
        const auto gotHead = waitForReply(head);

        auto moveRequest = fileRequest;
        moveRequest.setAttribute(QNetworkRequest::CustomVerbAttribute, "MOVE");
        moveRequest.setRawHeader("Destination", renamedRequest.url().toEncoded());
        moveRequest.setRawHeader("Overwrite", "F");
        OCC::SecureWebReply move(QNetworkAccessManager::CustomOperation, moveRequest, nullptr, profile, nullptr, helper);
        const auto moved = waitForReply(move) && (httpStatus(move) == 201 || httpStatus(move) == 204);

        auto rangeRequest = renamedRequest;
        rangeRequest.setRawHeader("Range", "bytes=0-8");
        OCC::SecureWebReply range(QNetworkAccessManager::GetOperation, rangeRequest, nullptr, profile, nullptr, helper);
        const auto gotRange = waitForReply(range);

        OCC::SecureWebReply remove(QNetworkAccessManager::DeleteOperation, moved ? renamedRequest : fileRequest, nullptr,
            profile, nullptr, helper);
        QVERIFY(waitForReply(remove));
        const auto removeStatus = httpStatus(remove);
        QVERIFY(removeStatus == 200 || removeStatus == 204);
        QVERIFY(downloaded);
        QCOMPARE(httpStatus(download), 200);
        QCOMPARE(download.readAll(), content);
        QVERIFY(!download.rawHeader("ETag").isEmpty());
        QVERIFY(gotHead);
        QCOMPARE(httpStatus(head), 200);
        QCOMPARE(head.header(QNetworkRequest::ContentLengthHeader).toLongLong(), content.size());
        QVERIFY(head.readAll().isEmpty());
        QVERIFY2(moved, qPrintable(QStringLiteral("DAV MOVE returned HTTP %1").arg(httpStatus(move))));
        QVERIFY(gotRange);
        QCOMPARE(httpStatus(range), 206);
        QCOMPARE(range.rawHeader("Content-Range"), QByteArray("bytes 0-8/") + QByteArray::number(content.size()));
        QCOMPARE(range.readAll(), content.left(9));
        QVERIFY(!range.rawHeader("ETag").isEmpty());

        OCC::SecureWebReply missing(QNetworkAccessManager::GetOperation, renamedRequest, nullptr, profile, nullptr, helper);
        QVERIFY(waitForReply(missing));
        QCOMPARE(httpStatus(missing), 404);
        QCOMPARE(missing.error(), QNetworkReply::ContentNotFoundError);
    }
};

int main(int argc, char **argv)
{
    if (argc == 3 && QByteArray(argv[1]) == "--profile") {
        QByteArray input;
        for (int value = std::getchar(); value != EOF; value = std::getchar()) { input.append(static_cast<char>(value)); }
        const auto scenario = QByteArray(argv[2]);
        int status = 207;
        QJsonArray headers;
        if (scenario == "201" || scenario == "307" || scenario == "invalid-headers") {
            status = scenario == "307" ? 307 : 201;
            headers.append(QJsonArray{QStringLiteral("Location"), QStringLiteral("folder/")});
            headers.append(QJsonArray{QStringLiteral("Set-Cookie"), QStringLiteral("a=1; Path=/")});
            headers.append(QJsonArray{QStringLiteral("Set-Cookie"), QStringLiteral("b=2; Path=/")});
            if (scenario == "invalid-headers") {
                headers.append(QJsonArray{QStringLiteral("X-Invalid"), QStringLiteral("broken\r\nheader")});
            }
        }
        const auto output = scenario == "malformed" ? QByteArray("not json")
            : QJsonDocument(QJsonObject{{QStringLiteral("status"), status}, {QStringLiteral("headers"), headers},
                {QStringLiteral("body"), QString::fromLatin1(input.toBase64())}}).toJson(QJsonDocument::Compact);
        std::fwrite(output.constData(), 1, static_cast<size_t>(output.size()), stdout);
        return 0;
    }
    QCoreApplication application(argc, argv);
    TestSecureWebReply test;
    return QTest::qExec(&test, argc, argv);
}
#include "testsecurewebreply.moc"
