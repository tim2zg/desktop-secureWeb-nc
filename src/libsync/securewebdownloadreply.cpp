/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "securewebdownloadreply.h"

#include <QTimer>

#include <algorithm>
#include <utility>

namespace OCC
{
namespace
{

QByteArray quotedEtag(QByteArray etag)
{
    if (etag.startsWith('"') && etag.endsWith('"')) {
        etag = etag.mid(1, etag.size() - 2);
    }
    // DAV discovery stores the tag without quotes. Only use valid opaque
    // tag bytes as the single strong validator for all subsequent requests.
    if (etag.isEmpty() || !std::all_of(etag.cbegin(), etag.cend(), [](unsigned char byte) {
            return byte == 0x21 || (byte >= 0x23 && byte <= 0x7e) || byte >= 0x80;
        })) {
        return {};
    }
    return '"' + etag + '"';
}

QByteArray contentRange(qint64 start, qint64 end, qint64 size)
{
    return "bytes " + QByteArray::number(start) + '-' + QByteArray::number(end) + '/' + QByteArray::number(size);
}

}

SecureWebDownloadReply::SecureWebDownloadReply(const QNetworkRequest &request,
                                               qint64 size,
                                               const QByteArray &etag,
                                               const QString &profile,
                                               QObject *parent,
                                               const QString &program)
    : QNetworkReply(parent)
    , _size(size)
    , _etag(quotedEtag(etag))
    , _profile(profile)
    , _program(program)
{
    setRequest(request);
    setUrl(request.url());
    setOperation(QNetworkAccessManager::GetOperation);
    open(QIODevice::ReadOnly | QIODevice::Unbuffered);
    QTimer::singleShot(0, this, &SecureWebDownloadReply::start);
}

void SecureWebDownloadReply::start()
{
    if (isFinished()) {
        return;
    }
    if (_size <= 0 || _etag.isEmpty()) {
        fail(ProtocolFailure, tr("A SecureWeb range download requires a known file size and a strong ETag."));
        return;
    }

    const auto ranges = request().headers().values(QHttpHeaders::WellKnownHeader::Range);
    if (!ranges.isEmpty()) {
        const auto &range = ranges.front();
        const auto offsetText = range.mid(6, range.size() - 7);
        bool ok = false;
        _start = offsetText.toLongLong(&ok);
        if (ranges.size() != 1 || !range.startsWith("bytes=") || !range.endsWith('-') || !ok || _start < 0 || offsetText != QByteArray::number(_start)) {
            fail(ProtocolFailure, tr("Invalid SecureWeb download resume range."));
            return;
        }
        if (_start >= _size) {
            // Use the sync engine's existing stale-partial-file recovery.
            setAttribute(QNetworkRequest::HttpStatusCodeAttribute, 416);
            setRawHeader("Content-Range", "bytes */" + QByteArray::number(_size));
            fail(ProtocolFailure, tr("The saved download offset is outside the current file."));
            return;
        }
    }
    _offset = _start;
    requestChunk();
}

void SecureWebDownloadReply::requestChunk()
{
    if (isFinished()) {
        return;
    }
    const auto length = qMin(MaxChunkSize, _size - _offset);
    QNetworkRequest chunkRequest(request());
    chunkRequest.setRawHeader("Range", "bytes=" + QByteArray::number(_offset) + '-' + QByteArray::number(_offset + length - 1));
    chunkRequest.setRawHeader("If-Match", _etag);
    chunkRequest.setRawHeader("If-Range", {});
    chunkRequest.setRawHeader("Accept-Encoding", "identity");
    _chunk = new SecureWebReply(QNetworkAccessManager::GetOperation, chunkRequest, nullptr, _profile, this, _program);
    connect(_chunk, &QNetworkReply::requestSent, this, &QNetworkReply::requestSent);
    connect(_chunk, &QNetworkReply::finished, this, &SecureWebDownloadReply::chunkFinished);
}

bool SecureWebDownloadReply::scheduleRetry()
{
    constexpr int maxRetries = 2;
    if (_retries >= maxRetries) {
        return false;
    }
    const int status = _chunk->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool unavailable = status == 408 || status == 429 || status == 502 || status == 503 || status == 504;
    if (!unavailable && _chunk->error() != TemporaryNetworkFailureError && _chunk->error() != TimeoutError) {
        return false;
    }

    int delaySeconds = _retries + 1;
    const auto retryAfter = _chunk->headers().values(QHttpHeaders::WellKnownHeader::RetryAfter);
    if (!retryAfter.isEmpty()) {
        // Leave longer or ambiguous waits to the sync engine instead of
        // tying up an open file or retrying ahead of the server's deadline.
        bool ok = false;
        const int seconds = retryAfter.front().toInt(&ok);
        if (retryAfter.size() != 1 || !ok || seconds < 0 || seconds > 10) {
            return false;
        }
        delaySeconds = qMax(delaySeconds, seconds);
    }

    // Only validated ranges advance _offset. Each new helper invocation
    // seals a fresh request for the same bytes and strong ETag.
    ++_retries;
    discardChunk();
    QTimer::singleShot(std::chrono::seconds(delaySeconds), Qt::PreciseTimer, this, &SecureWebDownloadReply::requestChunk);
    return true;
}

void SecureWebDownloadReply::chunkFinished()
{
    const auto status = _chunk->attribute(QNetworkRequest::HttpStatusCodeAttribute);
    const bool first = _offset == _start;
    if (_chunk->error() != NoError) {
        if (scheduleRetry()) {
            return;
        }
        const auto error = _chunk->error();
        const auto message = _chunk->errorString();
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
        if (first && status.isValid()) {
            setHeaders(_chunk->headers());
            Q_EMIT metaDataChanged();
        }
        fail(error, message);
        return;
    }
    const auto redirection = _chunk->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
    if (first && !redirection.isEmpty()) {
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, status);
        setAttribute(QNetworkRequest::RedirectionTargetAttribute, redirection);
        setHeaders(_chunk->headers());
        Q_EMIT metaDataChanged();
        // AbstractNetworkJob can follow this before any bytes were delivered.
        // If it declines the redirect this reply must still fail.
        fail(ProtocolFailure, tr("The server redirected the SecureWeb range request."));
        return;
    }

    const auto length = qMin(MaxChunkSize, _size - _offset);
    auto headers = _chunk->headers();
    const auto ranges = headers.values(QHttpHeaders::WellKnownHeader::ContentRange);
    const auto tags = headers.values(QHttpHeaders::WellKnownHeader::ETag);
    const auto lengths = headers.values(QHttpHeaders::WellKnownHeader::ContentLength);
    const auto encoding = headers.value(QHttpHeaders::WellKnownHeader::ContentEncoding);
    if (status.toInt() != 206 || ranges.size() != 1 || ranges.front() != contentRange(_offset, _offset + length - 1, _size) || tags.size() != 1
        || lengths.size() > 1 || (!lengths.isEmpty() && lengths.front() != QByteArray::number(length))
        || (!encoding.isEmpty() && encoding.compare("identity", Qt::CaseInsensitive) != 0) || _chunk->bytesAvailable() != length) {
        fail(ProtocolFailure, tr("The SecureWeb download no longer matches the expected file or byte range."));
        return;
    }
    if (tags.front() != _etag) {
        if (quotedEtag(tags.front()) == tags.front()) {
            setAttribute(QNetworkRequest::HttpStatusCodeAttribute, 412);
        }
        fail(ProtocolFailure, tr("The file changed during the SecureWeb download."));
        return;
    }

    _retries = 0;
    _chunkReady = true;
    _offset += length;
    if (first) {
        // Present a single logical response to the sync engine. Keep the
        // validated HTTP ETag, including when an OC-ETag is also present.
        headers.removeAll("OC-ETag");
        // An HTTP message checksum can cover just the first range's bytes.
        headers.removeAll("Content-MD5");
        headers.removeAll(QHttpHeaders::WellKnownHeader::ContentRange);
        headers.replaceOrAppend(QHttpHeaders::WellKnownHeader::ContentLength, QByteArray::number(_size - _start));
        const bool resumed = request().hasRawHeader("Range");
        if (resumed) {
            headers.append(QHttpHeaders::WellKnownHeader::ContentRange, contentRange(_start, _size - 1, _size));
        }
        setHeaders(std::move(headers));
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, resumed ? 206 : 200);
        Q_EMIT metaDataChanged();
    }
    if (isFinished()) {
        return;
    }
    Q_EMIT downloadProgress(_offset - _start, _size - _start);
    if (isFinished()) {
        return;
    }
    Q_EMIT readyRead();
    if (!isFinished() && _offset == _size) {
        setFinished(true);
        Q_EMIT finished();
    }
}

qint64 SecureWebDownloadReply::bytesAvailable() const
{
    return (_chunkReady ? _chunk->bytesAvailable() : 0) + QNetworkReply::bytesAvailable();
}

qint64 SecureWebDownloadReply::readData(char *data, qint64 maxSize)
{
    if (!_chunkReady) {
        return isFinished() ? -1 : 0;
    }
    const auto count = _chunk->read(data, maxSize);
    if (_chunk->bytesAvailable() == 0) {
        discardChunk();
        // Start a new request only when the reader has consumed the current
        // range, including when the reader is throttled by the sync engine.
        if (_offset < _size) {
            QTimer::singleShot(0, this, &SecureWebDownloadReply::requestChunk);
        }
    }
    return count;
}

void SecureWebDownloadReply::discardChunk()
{
    _chunkReady = false;
    if (auto *chunk = std::exchange(_chunk, nullptr)) {
        disconnect(chunk, nullptr, this, nullptr);
        if (chunk->isRunning()) {
            chunk->abort();
        }
        chunk->deleteLater();
    }
}

void SecureWebDownloadReply::fail(NetworkError error, const QString &message)
{
    if (isFinished()) {
        return;
    }
    setFinished(true);
    discardChunk();
    setError(error, message);
    Q_EMIT errorOccurred(error);
    Q_EMIT finished();
}

void SecureWebDownloadReply::abort()
{
    fail(OperationCanceledError, tr("SecureWeb download cancelled."));
}

}
