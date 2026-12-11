/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#pragma once

#include "securewebdownloadreply.h"

#include <QFile>
#include <QList>

namespace OCC
{

/** Stores verified full ranges as temporary ciphertext. The key and tags live only in memory. */
class HydrationPrefix final : public SecureWebDownloadPrefix
{
public:
    ~HydrationPrefix() override;

    void reserveDestinationSpace(const QString &folder, qint64 fileSize);
    [[nodiscard]] qint64 size() const override;
    [[nodiscard]] QByteArray readRange(qint64 offset) override;
    void appendRange(qint64 offset, const QByteArray &data) override;
    void clear() override;

private:
    [[nodiscard]] bool openTemporaryFile();
    [[nodiscard]] static QByteArray rangeIv(qint64 offset);

    QFile _file;
    qint64 _destinationBytes = 0;
    QByteArray _key;
    QList<QByteArray> _tags;
    bool _appendDisabled = false;
};

}
