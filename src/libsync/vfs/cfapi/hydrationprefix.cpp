/*
 * SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "hydrationprefix.h"

#include "clientsideencryption.h"
#include "common/constants.h"

#include <QDir>
#include <QStorageInfo>
#include <QUuid>
#include <QtEndian>

#include <fcntl.h>
#include <io.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <share.h>
#include <sys/stat.h>

namespace OCC
{
namespace
{
constexpr auto rangeSize = SecureWebDownloadReply::MaxChunkSize;
constexpr qint64 maxPrefixSize = 1024LL * 1024 * 1024;
constexpr qint64 freeSpaceReserve = 512LL * 1024 * 1024;
constexpr int keySize = 16; // EncryptionHelper uses AES-128-GCM.
constexpr int ivSize = 12;
}

HydrationPrefix::~HydrationPrefix()
{
    clear();
}

bool HydrationPrefix::openTemporaryFile()
{
    // Exclusive creation and OS delete-on-close also cover a client crash.
    const auto path = QDir::temp().filePath(QUuid::createUuid().toString(QUuid::Id128)).toStdWString();
    constexpr auto flags = _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY | _O_TEMPORARY | _O_NOINHERIT;
    auto fd = -1;
    if (_wsopen_s(&fd, path.c_str(), flags, _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0) {
        return false;
    }
    if (!_file.open(fd, QIODevice::ReadWrite, QFile::AutoCloseHandle)) {
        _close(fd);
        return false;
    }
    return true;
}

void HydrationPrefix::reserveDestinationSpace(const QString &folder, qint64 fileSize)
{
    const QStorageInfo temporaryVolume(QDir::tempPath());
    const QStorageInfo destination(folder);
    _destinationBytes = !destination.isValid() || temporaryVolume == destination ? fileSize : 0;
    // A cache left from an earlier attempt must not crowd out the file itself.
    if (temporaryVolume.bytesAvailable() - freeSpaceReserve < _destinationBytes) {
        clear();
    }
}

qint64 HydrationPrefix::size() const
{
    return _tags.size() * rangeSize;
}

QByteArray HydrationPrefix::rangeIv(qint64 offset)
{
    QByteArray iv(ivSize, '\0');
    qToBigEndian<quint64>(offset / rangeSize, iv.end() - sizeof(quint64));
    return iv;
}

void HydrationPrefix::appendRange(qint64 offset, const QByteArray &data)
{
    if (_appendDisabled || offset != size() || data.size() != rangeSize || offset > maxPrefixSize - rangeSize) {
        return;
    }
    if (!_file.isOpen()) {
        _key.resize(keySize);
        if (RAND_bytes(reinterpret_cast<unsigned char *>(_key.data()), keySize) != 1 || !openTemporaryFile()) {
            clear();
            return;
        }
    }
    if (QStorageInfo(QDir::tempPath()).bytesAvailable() - freeSpaceReserve - rangeSize < _destinationBytes || !_file.seek(offset)) {
        return;
    }

    QByteArray encrypted;
    encrypted.reserve(rangeSize + Constants::e2EeTagSize);
    QByteArray tag;
    if (!EncryptionHelper::dataEncryption(_key, rangeIv(offset), data, encrypted, tag) || encrypted.size() != rangeSize + Constants::e2EeTagSize
        || tag.size() != Constants::e2EeTagSize || _file.write(encrypted.constData(), rangeSize) != rangeSize || !_file.flush()) {
        // A failed write may already have used this IV. Preserve the existing
        // prefix for reads and never encrypt this offset again with this key.
        _appendDisabled = true;
        return;
    }
    _tags.append(tag);
}

QByteArray HydrationPrefix::readRange(qint64 offset)
{
    if (offset < 0 || offset >= size() || offset % rangeSize != 0) {
        return {};
    }
    auto encrypted = _file.seek(offset) ? _file.read(rangeSize) : QByteArray{};
    if (encrypted.size() != rangeSize) {
        clear();
        return {};
    }
    encrypted.append(_tags.at(offset / rangeSize));
    QByteArray plaintext;
    plaintext.reserve(rangeSize);
    if (!EncryptionHelper::dataDecryption(_key, rangeIv(offset), encrypted, plaintext) || plaintext.size() != rangeSize) {
        clear();
        return {};
    }
    return plaintext;
}

void HydrationPrefix::clear()
{
    OPENSSL_cleanse(_key.data(), _key.size());
    _key.clear();
    _tags.clear();
    _appendDisabled = false;
    _file.close();
}

}
