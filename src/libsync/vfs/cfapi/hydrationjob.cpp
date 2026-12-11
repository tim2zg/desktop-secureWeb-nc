/*
 * SPDX-FileCopyrightText: 2020 Nextcloud GmbH and Nextcloud contributors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "hydrationjob.h"

#include "common/syncjournaldb.h"
#include "propagatedownload.h"
#include "vfs/cfapi/vfs_cfapi.h"
#include <clientsideencryptionjobs.h>
#include "encryptedfoldermetadatahandler.h"
#include "foldermetadata.h"

#include "filesystem.h"

#include <QLocalServer>
#include <QLocalSocket>

Q_LOGGING_CATEGORY(lcHydration, "nextcloud.sync.vfs.hydrationjob", QtInfoMsg)

OCC::HydrationJob::HydrationJob(QObject *parent)
    : QObject(parent)
{
}

OCC::HydrationJob::~HydrationJob() = default;

OCC::AccountPtr OCC::HydrationJob::account() const
{
    return _account;
}

void OCC::HydrationJob::setAccount(const AccountPtr &account)
{
    _account = account;
}

QString OCC::HydrationJob::remoteSyncRootPath() const
{
    return _remoteSyncRootPath;
}

void OCC::HydrationJob::setRemoteSyncRootPath(const QString &path)
{
    _remoteSyncRootPath = Utility::noLeadingSlashPath(path);
}

QString OCC::HydrationJob::localPath() const
{
    return _localPath;
}

void OCC::HydrationJob::setLocalPath(const QString &localPath)
{
    _localPath = localPath;
}

OCC::SyncJournalDb *OCC::HydrationJob::journal() const
{
    return _journal;
}

void OCC::HydrationJob::setJournal(SyncJournalDb *journal)
{
    _journal = journal;
}

QString OCC::HydrationJob::requestId() const
{
    return _requestId;
}

void OCC::HydrationJob::setRequestId(const QString &requestId)
{
    _requestId = requestId;
}

QString OCC::HydrationJob::folderPath() const
{
    return _folderPath;
}

void OCC::HydrationJob::setFolderPath(const QString &folderPath)
{
    _folderPath = folderPath;
}

bool OCC::HydrationJob::isEncryptedFile() const
{
    return _isEncryptedFile;
}

void OCC::HydrationJob::setIsEncryptedFile(bool isEncrypted)
{
    _isEncryptedFile = isEncrypted;
}

QString OCC::HydrationJob::e2eMangledName() const
{
    return _e2eMangledName;
}

void OCC::HydrationJob::setE2eMangledName(const QString &e2eMangledName)
{
    _e2eMangledName = e2eMangledName;
}

void OCC::HydrationJob::setFileMetadata(const SyncJournalFileRecord &record)
{
    _fileTotalSize = record._fileSize;
    _etag = record._etag;
    _fileId = record._fileId;
}

void OCC::HydrationJob::setDownloadPrefix(const QWeakPointer<SecureWebDownloadPrefix> &prefix)
{
    _prefix = prefix;
}

bool OCC::HydrationJob::matchesPlaceholder(const SyncJournalFileRecord &record) const
{
    return record.isValid() && record.isVirtualFile() && record._fileId == _fileId && record._etag == _etag && record._fileSize == _fileTotalSize;
}

bool OCC::HydrationJob::usesSecureWebRanges() const
{
    return SecureWebDownloadInfo::shouldUseRanges(_fileTotalSize, _isEncryptedFile);
}

OCC::HydrationJob::Status OCC::HydrationJob::status() const
{
    return _status;
}

int OCC::HydrationJob::errorCode() const
{
    return _errorCode;
}

int OCC::HydrationJob::statusCode() const
{
    return _statusCode;
}

QString OCC::HydrationJob::errorString() const
{
    return _errorString;
}

bool OCC::HydrationJob::start()
{
    Q_ASSERT(_account);
    Q_ASSERT(_journal);
    Q_ASSERT(!_remoteSyncRootPath.isEmpty() && !_localPath.isEmpty());
    Q_ASSERT(!_requestId.isEmpty() && !_folderPath.isEmpty());

    Q_ASSERT(_remoteSyncRootPath.endsWith('/'));
    Q_ASSERT(_localPath.endsWith('/'));
    Q_ASSERT(!_folderPath.startsWith('/'));

    _transferDataServer = new QLocalServer(this);
    if (!_transferDataServer->listen(_requestId)) {
        qCWarning(lcHydration) << "Could not listen on hydration pipe" << _requestId << _transferDataServer->errorString();
        return false;
    }
    connect(_transferDataServer, &QLocalServer::newConnection, this, &HydrationJob::onNewConnection);
    return true;
}

void OCC::HydrationJob::cancel()
{
    if (_isCancelled) {
        return;
    }
    _isCancelled = true;
    emitFinished(Cancelled);
}

void OCC::HydrationJob::emitFinished(Status status)
{
    if (status == Success && usesSecureWebRanges()) {
        SyncJournalFileRecord record;
        if (!_journal->getFileRecord(_folderPath, &record) || !matchesPlaceholder(record)) {
            status = Error;
            _errorCode = QNetworkReply::ProtocolFailure;
            _errorString = tr("The local placeholder changed during the download.");
        }
    }
    _status = status;
    const bool notify = !_producerFinished;
    _producerFinished = true;
    if (status != Success && _job) {
        disconnect(_job, nullptr, this, nullptr);
        _job->cancel();
        _job = nullptr;
    }
    if (_transferDataSocket) {
        if (status == Success) {
            _transferDataSocket->disconnectFromServer();
        } else {
            _transferDataSocket->abort();
        }
    }
    if (notify) {
        Q_EMIT finished(this);
    }
}

void OCC::HydrationJob::onNewConnection()
{
    Q_ASSERT(!_transferDataSocket);
    Q_ASSERT(!_job);

    if (_producerFinished) {
        return;
    }
    _transferDataSocket = _transferDataServer->nextPendingConnection();
    _transferDataServer->close();
    connect(_transferDataSocket, &QLocalSocket::disconnected, this, [this] {
        if (!_producerFinished) {
            emitFinished(Error);
        }
    });
    if (isEncryptedFile()) {
        handleNewConnectionForEncryptedFile();
    } else {
        handleNewConnection();
    }
}

void OCC::HydrationJob::finalize(OCC::VfsCfApi *vfs, bool dataTransferSucceeded)
{
    if (!dataTransferSucceeded && !_isCancelled) {
        emitFinished(Error);
    }
    SyncJournalFileRecord record;
    if (!_journal->getFileRecord(_folderPath, &record)) {
        _status = Error;
        qCWarning(lcHydration) << "could not get file from local DB" << _folderPath;
        return;
    }
    if (!record.isValid()) {
        _status = Error;
        qCWarning(lcHydration) << "Couldn't find record to update after hydration" << _requestId << _folderPath;
        return;
    }

    if (_isCancelled && !usesSecureWebRanges()) {
        // Remove placeholder file because there might be already pumped
        // some data into it
        QFile::remove(_localPath + _folderPath);
        // Create a new placeholder file
        const auto item = SyncFileItem::fromSyncJournalFileRecord(record);
        vfs->createPlaceholder(*item);
        return;
    }

    if (usesSecureWebRanges() && !matchesPlaceholder(record)) {
        _status = Error;
        return;
    }
    if (_status == Success) {
        record._type = ItemTypeFile;
        if (!usesSecureWebRanges()) {
            // Keep the size delivered to Windows, including after native decryption.
            record._fileSize = FileSystem::getSize(localPath() + folderPath());
        }
    } else {
        record._type = CSyncEnums::ItemTypeVirtualFile;
    }

    const auto result = _journal->setFileRecord(record);
    if (!result) {
        _status = Error;
        qCWarning(lcHydration) << "Error when setting the file record to the database" << record._path << result.error();
    }
}

void OCC::HydrationJob::slotFetchMetadataJobFinished(int statusCode, const QString &message)
{
    if (_producerFinished) {
        return;
    }
    if (statusCode != 200) {
        qCCritical(lcHydration) << "Failed to find encrypted metadata information of remote file" << e2eMangledName() << message;
        emitFinished(Error);
        return;
    }

    // TODO: the following code is borrowed from PropagateDownloadEncrypted (see HydrationJob::onNewConnection() for explanation of next steps)
    qCDebug(lcHydration) << "Metadata Received reading" << e2eMangledName();
    const auto metadata = _encryptedFolderMetadataHandler->folderMetadata();
    if (!metadata->isValid()) {
        qCCritical(lcHydration) << "Failed to find encrypted metadata information of a remote file" << e2eMangledName();
        emitFinished(Error);
        return;
    }

    const auto files = metadata->files();
    const QString encryptedFileExactName = e2eMangledName().section(QLatin1Char('/'), -1);
    for (const FolderMetadata::EncryptedFile &file : files) {
        if (encryptedFileExactName == file.encryptedFilename) {
            qCDebug(lcHydration) << "Found matching encrypted metadata for file, starting download" << _requestId << _folderPath;
            _job = new GETEncryptedFileJob(_account, Utility::trailingSlashPath(_remoteSyncRootPath) + e2eMangledName(), _transferDataSocket, {}, {}, 0, file, this);
            if (_fileTotalSize >= 0) {
                _job->setDecompressionThresholdBase(_fileTotalSize);
            }

            connect(qobject_cast<GETEncryptedFileJob *>(_job), &GETEncryptedFileJob::finishedSignal, this, &HydrationJob::onGetFinished);
            _job->start();
            return;
        }
    }
    emitFinished(Error);
}

void OCC::HydrationJob::onGetFinished()
{
    _errorCode = _job->reply()->error();
    _statusCode = _job->reply()->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool failed = _errorCode != 0 || (_statusCode != 200 && _statusCode != 204) || _job->errorStatus() != SyncFileItem::NoStatus;
    if (failed) {
        _errorString = _job->errorString();
    }
    
    if (!_errorString.isEmpty()) {
        qCInfo(lcHydration) << "GETFileJob finished" << _requestId << _folderPath << _errorCode << _statusCode << _errorString;
    } else {
        qCInfo(lcHydration) << "GETFileJob finished" << _requestId << _folderPath;
    }
    // GETFileJob deletes itself after this signal was handled
    _job = nullptr;
    if (_isCancelled) {
        _errorCode = 0;
        _statusCode = 0;
        _errorString.clear();
        return;
    }

    if (failed) {
        emitFinished(Error);
        return;
    }
    emitFinished(Success);
}

void OCC::HydrationJob::handleNewConnection()
{
    qCInfo(lcHydration) << "Got new connection starting GETFileJob" << _requestId << _folderPath;
    _job = new GETFileJob(_account, Utility::trailingSlashPath(_remoteSyncRootPath) + _folderPath, _transferDataSocket, {}, {}, 0, this);
    if (usesSecureWebRanges()) {
        _job->setSecureWebDownloadInfo(_fileTotalSize, _etag, _fileId, _prefix);
        _job->setExpectedContentLength(_fileTotalSize);
        _job->setPendingWriteLimit(SecureWebDownloadReply::MaxChunkSize);
    }
    if (_fileTotalSize >= 0) {
        _job->setDecompressionThresholdBase(_fileTotalSize);
    }
    connect(_job, &GETFileJob::finishedSignal, this, &HydrationJob::onGetFinished);
    _job->start();
}

void OCC::HydrationJob::handleNewConnectionForEncryptedFile()
{
    // TODO: the following code is borrowed from PropagateDownloadEncrypted (should we factor it out and reuse? YES! Should we do it now? Probably not, as, this would imply modifying PropagateDownloadEncrypted, so we need a separate PR)
    qCInfo(lcHydration) << "Got new connection for encrypted file. Getting required info for decryption...";
    const auto remoteFilename = e2eMangledName();
    const QString fullRemotePath = Utility::trailingSlashPath(_remoteSyncRootPath) + remoteFilename;
    const auto containingFolderFullRemotePath = fullRemotePath.left(fullRemotePath.lastIndexOf('/'));

    SyncJournalFileRecord rec;
    if (!_journal->getRootE2eFolderRecord(Utility::fullRemotePathToRemoteSyncRootRelative(containingFolderFullRemotePath, _remoteSyncRootPath), &rec) || !rec.isValid()) {
        emitFinished(Error);
        return;
    }
    _encryptedFolderMetadataHandler.reset(
        new EncryptedFolderMetadataHandler(_account, containingFolderFullRemotePath, _remoteSyncRootPath, _journal, rec.path()));
    connect(_encryptedFolderMetadataHandler.data(),
            &EncryptedFolderMetadataHandler::fetchFinished,
            this,
            &HydrationJob::slotFetchMetadataJobFinished);
    _encryptedFolderMetadataHandler->fetchMetadata();
}
