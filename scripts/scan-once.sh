#!/usr/bin/env bash
set -euo pipefail
# Download a named GitHub release, verify its checksum and provenance, then scan.
version="${RADAR_CVE_VERSION:-v0.2.4}"
case "$version" in *[!a-zA-Z0-9.-]*|'') echo 'Invalid version' >&2; exit 3;; esac
case "$(uname -m)" in x86_64) arch=x86_64;; aarch64|arm64) arch=aarch64;; *) echo 'Unsupported Linux architecture' >&2; exit 3;; esac
command -v gh >/dev/null || { echo 'Install and authenticate GitHub CLI first.' >&2; exit 3; }
if ! gh auth status >/dev/null 2>&1; then
    echo "This helper requires an authenticated GitHub CLI to download and verify release $version." >&2
    echo "Run gh auth login or set GH_TOKEN. Public release assets can also be downloaded directly from GitHub Releases." >&2
    exit 3
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
file="radar-cve-${version}-${arch}-unknown-linux-musl"
gh release download "$version" -R dongsinhho/radar-cve -D "$tmp" -p "$file" -p SHA256SUMS
(cd "$tmp" && awk -v expected="$file" '$2 == expected { print; count++ } END { if (count != 1) exit 1 }' SHA256SUMS | sha256sum -c -)
gh attestation verify "$tmp/$file" -R dongsinhho/radar-cve
chmod +x "$tmp/$file"
"$tmp/$file" scan "$@"
