/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "securewebreply.h"

namespace OCC
{

struct SecureWebDownloadInfo {
    static constexpr auto RequestAttribute = static_cast<QNetworkRequest::Attribute>(QNetworkRequest::User + 2);

    static bool shouldUseRanges(qint64 size, bool encrypted)
    {
        return size > SecureWebReply::MaxBodySize && !encrypted && !SecureWebReply::profilePath().isEmpty();
    }

    qint64 size = -1;
    QByteArray etag;
};

/** Exposes a series of validated SecureWeb range responses as one download. */
class OWNCLOUDSYNC_EXPORT SecureWebDownloadReply : public QNetworkReply
{
    Q_OBJECT
public:
    static constexpr qint64 MaxChunkSize = SecureWebReply::MaxBodySize / 2;

    SecureWebDownloadReply(const QNetworkRequest &request,
                           qint64 size,
                           const QByteArray &etag,
                           const QString &profile,
                           QObject *parent,
                           const QString &program = {});

    void abort() override;
    qint64 bytesAvailable() const override;
    bool isSequential() const override
    {
        return true;
    }

protected:
    qint64 readData(char *data, qint64 maxSize) override;

private:
    void start();
    void requestChunk();
    [[nodiscard]] bool scheduleRetry();
    void chunkFinished();
    void discardChunk();
    void fail(NetworkError error, const QString &message);

    const qint64 _size;
    const QByteArray _etag;
    const QString _profile;
    const QString _program;
    qint64 _start = 0;
    qint64 _offset = 0;
    int _retries = 0;
    SecureWebReply *_chunk = nullptr;
    bool _chunkReady = false;
};

}

Q_DECLARE_METATYPE(OCC::SecureWebDownloadInfo)
