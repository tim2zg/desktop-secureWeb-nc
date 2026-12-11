<!--
SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
SPDX-License-Identifier: GPL-2.0-or-later
-->
# Nextcloud Desktop with SecureWeb

Last updated: 2026-12-11

The Windows and Linux packages include the SecureWeb transport helper.
If you already use the current connector, quit Nextcloud, install the new
build and reopen the app. Your device profile and sync folders carry over.

## Install a build from GitHub

Choose a **SecureWeb Desktop** prerelease with an installer or AppImage for
your platform. Each release includes `SHA256SUMS.txt`.
[Download a desktop build](https://github.com/tim2zg/desktop-secureWeb-nc/releases)

For a first installation, get your device's private `secureweb.json` from
the gateway administrator. If you run the gateway, use the SecureWeb commit
listed in `secureweb-core-revision.txt` to generate the profile.
[Configure the connector](https://github.com/tim2zg/secureWeb/blob/release/nextcloud-desktop/docs/NEXTCLOUD-DESKTOP.md#configure-the-connector-and-client)

1. Quit Nextcloud, including the tray app. Keep the profile outside your
   synced folders and restrict it to your user account.
2. Install the client and select the profile for your device.

   - **Windows** — Run the installer. Open **Edit environment variables for
     your account** from Start and create the user variable
     `SECUREWEB_NEXTCLOUD_PROFILE` with the full path to `secureweb.json`.
     Start Nextcloud from the Start menu.
   - **Linux** — Save the profile as `~/.config/Nextcloud/secureweb.json`
     (under `$XDG_CONFIG_HOME` if set), set its permissions to `600`, then run
     `chmod +x nextcloud-secureweb-linux-x86_64.AppImage` and launch the AppImage.

3. Enter the **Nextcloud account URL** from the profile's `upstream_origin`
   field. Sign in with your Nextcloud username and an app password generated
   in **Personal settings → Security**. If the wizard opens a browser, quit
   the client and check the profile location before signing in.

## Sync large files

With a SecureWeb profile active, the desktop client can download files larger
than 32 MiB in fully synced folders and when opening Windows online-only files.
It requests up to 16 MiB from WebDAV at a time and checks each range against
the discovered file size and ETag.

On a brief outage the client automatically retries the missing range up to
twice, normally after one second and then two seconds. Already verified ranges
stay in place during those attempts. The client stops if the server file
changes. In fully synced folders, a later sync can resume from its saved
offset while the file version still matches.

On Windows, use your existing SecureWeb device profile and select **Virtual
files** when setting up the sync folder.
Double-click an online-only file in File Explorer to download and open it.
For a file already on disk, use **Free up local space** in its context menu
to make it online-only again.

**After a longer outage on Windows**, keep Nextcloud running, reconnect and
reopen the same file within 15 minutes. The client requests the first missing
range. It checks your access, the file size and the server's ETag before
returning any saved bytes to Windows. If the file changed, let Nextcloud
refresh its metadata, then reopen it to download the new version.

Each sync folder can keep the first 1 GiB of one interrupted download in
complete, encrypted 16 MiB ranges. The key stays in memory. Opening a different
large online-only file can replace that saved copy. Completion, cancellation,
expiry or quitting Nextcloud clears it. With limited disk space the client
can save fewer ranges. If the saved data is missing or damaged, the client
fetches the required bytes from the server.

The server must return HTTP 206 with the requested byte range and a strong
ETag. Files of unknown size and files in Nextcloud end-to-end encrypted folders
retain the 32 MiB per-response limit.
Uploads use the desktop client's existing DAV chunking.

## Build the current Nextcloud connector

For a source build paired with the current `tim2zg/secureWeb` checkout, follow
[Nextcloud Desktop through SecureWeb](https://github.com/tim2zg/secureWeb/blob/release/nextcloud-desktop/docs/NEXTCLOUD-DESKTOP.md).
In a shared development workspace the guide is at
`../secureWeb/docs/NEXTCLOUD-DESKTOP.md`. Build and run the matching
`secureweb-desktop-transport` beside the Desktop executable. The configuration
tool creates a gateway file and the matching client profile with a scoped
desktop session. Use that profile with `SECUREWEB_NEXTCLOUD_PROFILE` and the
Nextcloud username and app password.

The CMake install step also accepts a matching helper staged at
`secureweb-bin/secureweb-desktop-transport` in the source tree before
configuration. On Windows stage the `.exe` variant there. This install mode
uses the fork's release process for updates.

The standalone Qt target validates the adapter in a small build.

```sh
cmake -S secureweb-tests -B build/secureweb-tests
cmake --build build/secureweb-tests
ctest --test-dir build/secureweb-tests --output-on-failure
```

The full Windows build also has a `SecureWebCfApiTest` suite. From its build
directory, run `ctest -R '^SecureWebCfApiTest$' --output-on-failure` to check
opening large NTFS placeholders, automatic retries, repeated interruptions
and a file replacement between opens.

For an end-to-end run against a test Nextcloud account, give the test the
matching helper and profile paths via `SECUREWEB_TEST_HELPER` and
`SECUREWEB_TEST_PROFILE`. Set `SECUREWEB_TEST_DAV_URL` to a writable DAV
directory ending in a slash. Supply the test account's Basic authorization
header value in `SECUREWEB_TEST_BASIC_AUTH` and optionally set
`SECUREWEB_TEST_STATUS_URL` for the account origin's `status.php`. The test
creates, reads, moves and deletes a temporary file in that directory.

To check a multi-range download, seed a file larger than 32 MiB on the test
server. Set `SECUREWEB_TEST_LARGE_URL` to its full DAV URL,
`SECUREWEB_TEST_LARGE_SIZE` to its byte length, `SECUREWEB_TEST_LARGE_ETAG`
to its strong DAV ETag and `SECUREWEB_TEST_LARGE_SHA256` to the lowercase
SHA-256 of the original file. Run the same Qt tests with the helper, profile
and authorization settings above. The download test checks the received bytes
against the supplied size and hash.

<details>
<summary>Historical setup for Windows v0.1.0 with JWT provisioning</summary>

## Pinned Windows prerelease

Windows x64 previews:
[Nextcloud Desktop](https://github.com/tim2zg/desktop-secureWeb-nc/releases/tag/secureweb-desktop-v0.1.0)
and [Element Desktop](https://github.com/tim2zg/element-desktop/releases/tag/secureweb-desktop-v0.1.0).
Each release includes checksums and source/build verification records.

## Gateway setup

Build the matching SecureWeb connector revision. Register each backend as a
service with its own UUID, capabilities `desktop:read` and `desktop:write`, and
explicit device/token routing grants. A service session needs the exact service
audience and current grants; registering a service alone grants no access.
The native session verifier requires the authoritative relay database. Backend
credentials do not substitute for a SecureWeb service session.

Add fixed loopback backends to `config.toml`, using your registered service UUIDs:

```toml
[[desktop_connectors]]
service_id = "123e4567-e89b-42d3-a456-426614174000"
upstream_url = "http://127.0.0.1:8081"
public_origin = "https://cloud.example.com"

[[desktop_connectors]]
service_id = "123e4567-e89b-42d3-a456-426614174002"
upstream_url = "http://127.0.0.1:8008"
public_origin = "https://matrix.example.com"
```

Nextcloud must trust the configured public hostname and the loopback proxy;
Synapse needs its normal proxy configuration. Keep both backends private.
The connector opens service envelopes in the gateway process, verifies the
native session/current routing authority, then forwards to the fixed backend.
This separates gateway/service keys, but does not provide process isolation.

## Client profile

Create a private JSON file for each client. Use a newly issued native service
JWT and public key pins obtained from an independently trusted administrator.
Keys use standard base64. Never include private keys. Example placeholders must
be replaced; the client rejects malformed UUIDs, keys and sessions.

```json
{
  "gateway_origin": "https://secure.example.com",
  "upstream_origin": "https://cloud.example.com",
  "service_id": "123e4567-e89b-42d3-a456-426614174000",
  "device_id": "123e4567-e89b-42d3-a456-426614174001",
  "gateway_public_key": "BASE64_XWING_GATEWAY_PUBLIC_KEY",
  "service_public_key": "BASE64_XWING_SERVICE_PUBLIC_KEY",
  "service_session": "NATIVE_SERVICE_JWT"
}
```

For Element use its Matrix service UUID/key and Matrix public origin. Point the
client's homeserver at that origin. In SecureWeb mode Nextcloud's account wizard
uses its existing username/app-password form. Use a Nextcloud application password,
not the browser login flow. Those credentials travel inside the service
envelope, separately from the native session.

Set `SECUREWEB_NEXTCLOUD_PROFILE` or `SECUREWEB_ELEMENT_PROFILE` to the absolute
profile path before starting that app. Alternatively place `secureweb.json` in
Nextcloud's application configuration directory or Element's user-data directory.
Quit an already-running client first. With no selected profile, the app retains
its ordinary upstream networking mode. Once selected, transport failure never
falls back to ordinary HTTPS. Nextcloud latches its selected path at startup.

Profiles contain bearer sessions: restrict file access to your OS user, exclude
them from repositories and replace expired sessions explicitly. This version
does not renew sessions or automatically accept changed key pins. Revocation
denies later service operations; it does not remove local files or message keys.

## Initial scope and verification

The first transport buffers a maximum of 32 MiB per application request/response.
Nextcloud upload chunks must fit that limit; larger downloads and Matrix media
are refused. Leave Nextcloud upload speed unlimited: the buffered adapter does
not support bandwidth-throttled upload devices in this preview.
Large-file streaming, automatic enrollment/session renewal,
browser-based SSO, Nextcloud push sockets and Element voice/video are outside
this prerelease's supported scope. Matrix's existing room encryption is retained;
its algorithm is not changed to PQ by the outer envelope transport.

Each client bundles `secureweb-desktop-transport`, invoked through private stdin
and stdout pipes, without a listening local proxy or credentials in arguments.
The shared helper uses the existing Rust X-Wing/HPKE and bincode implementation.
Client tests and a synthetic gateway test exercise routing, sealed response
opening, tampering, unsealed replies, credential separation and error handling.
These tests do not establish live Nextcloud sync, Matrix account login,
revocation on a deployed database, installer execution or a homelab deployment.

Run the [build commands](https://github.com/00ong/secureWeb/blob/codex/desktop-clients/docs/BUILD.md) and the client forks' release workflows;
publish artifacts only after their test/build jobs succeed. Check release notes
for the exact source revision, executed validation and outstanding live tests.

</details>
