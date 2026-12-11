#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Nextcloud GmbH and Nextcloud contributors
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

[[ "$GITHUB_REF" == refs/heads/master ]]
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]

helper_revision=$(jq -er '.source | select(test("^[0-9a-f]{40}$"))' .secureweb-desktop-helper)
linux_asset=nextcloud-secureweb-linux-x86_64.AppImage
windows_asset=nextcloud-secureweb-windows-x86_64.exe
test -s "release/linux/$linux_asset"
test -s "release/windows/$windows_asset"
tag="secureweb-build-${GITHUB_SHA:0:12}"
title="SecureWeb Desktop ${GITHUB_SHA:0:12}"
bundle=$(mktemp -d)
cp "release/linux/$linux_asset" "release/windows/$windows_asset" SECUREWEB.md "$bundle/"
printf '%s\n' "$helper_revision" > "$bundle/secureweb-core-revision.txt"

(
    cd "$bundle"
    sha256sum "$linux_asset" "$windows_asset" > SHA256SUMS.txt
)
assets=(
    "$bundle/$linux_asset"
    "$bundle/$windows_asset"
    "$bundle/SHA256SUMS.txt"
    "$bundle/secureweb-core-revision.txt"
    "$bundle/SECUREWEB.md"
)
notes="$bundle/notes.md"
cat > "$notes" <<EOF
Both desktop packages include the matching SecureWeb helper. Large downloads
automatically retry a missing range after a brief network interruption.
On Windows, keep Nextcloud running and reopen an interrupted online-only file
within 15 minutes to reuse up to 1 GiB of verified data.

[Windows installer](https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$windows_asset) · [Linux AppImage](https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/$linux_asset) · [SHA-256 checksums](https://github.com/$GITHUB_REPOSITORY/releases/download/$tag/SHA256SUMS.txt)

[Set up your device](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/SECUREWEB.md#install-a-build-from-github) · [Open large Windows online-only files](https://github.com/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/SECUREWEB.md#sync-large-files)

- Desktop commit: $GITHUB_SHA
- SecureWeb helper source commit: $helper_revision
- Build and test run: https://github.com/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID
EOF

tag_commit() {
    local ref="refs/tags/$tag"
    local refs
    refs=$(git ls-remote --tags origin "$ref" "$ref^{}") || return
    awk -v ref="$ref" '$2 == ref { commit = $1 } $2 == ref "^{}" { peeled = $1 }
        END { print (peeled ? peeled : commit) }' <<< "$refs"
}

tag_target=$(tag_commit)
tag_options=(--target "$GITHUB_SHA")
if [[ -n "$tag_target" ]]; then
    [[ "$tag_target" == "$GITHUB_SHA" ]]
    tag_options=(--verify-tag)
fi

# Reuse a draft left by an interrupted asset upload. Never replace a published build.
if existing=$(gh release view "$tag" --repo "$GITHUB_REPOSITORY" --json isDraft,targetCommitish,assets); then
    if jq -e '.isDraft' <<< "$existing" > /dev/null; then
        if [[ -z "$tag_target" ]]; then
            jq -e --arg commit "$GITHUB_SHA" '.targetCommitish == $commit' <<< "$existing" > /dev/null
        fi
        gh release upload "$tag" "${assets[@]}" --clobber --repo "$GITHUB_REPOSITORY"
        gh release edit "$tag" --draft=false --prerelease --latest=false --repo "$GITHUB_REPOSITORY"
    else
        [[ "$tag_target" == "$GITHUB_SHA" ]]
        jq -e --arg linux "$linux_asset" --arg windows "$windows_asset" \
            '.assets as $assets | [$linux, $windows, "SHA256SUMS.txt", "secureweb-core-revision.txt", "SECUREWEB.md"] |
             all(.[]; . as $expected | any($assets[]; .name == $expected and .state == "uploaded"))' \
            <<< "$existing" > /dev/null
        printf 'Already published %s for %s\n' "$tag" "$GITHUB_SHA"
    fi
else
    gh release create "$tag" "${assets[@]}" --repo "$GITHUB_REPOSITORY" \
        "${tag_options[@]}" --title "$title" --notes-file "$notes" \
        --prerelease --latest=false
fi

[[ "$(tag_commit)" == "$GITHUB_SHA" ]]
