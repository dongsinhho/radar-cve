#!/usr/bin/env bash
set -euo pipefail
# Public releases only. Verify both the checksum and GitHub provenance.
version="${RADAR_CVE_VERSION:-v0.2.4}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || { echo 'Invalid version' >&2; exit 3; }
case "$(uname -m)" in x86_64) arch=x86_64;; aarch64|arm64) arch=aarch64;; *) echo 'Unsupported Linux architecture' >&2; exit 3;; esac
for cmd in curl gh python3 sha256sum; do command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 3; }; done
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
file="radar-cve-${version}-${arch}-unknown-linux-musl"
base="https://github.com/dongsinhho/radar-cve/releases/download/$version"
curl -fsSL "$base/$file" -o "$tmp/$file"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
(cd "$tmp" && awk -v expected="$file" '$2 == expected { print; count++ } END { if (count != 1) exit 1 }' SHA256SUMS | sha256sum -c -)
digest=$(sha256sum "$tmp/$file" | awk '{print $1}')
curl -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/dongsinhho/radar-cve/attestations/sha256:$digest" -o "$tmp/attestations.json"
python3 - "$tmp/attestations.json" "$tmp/bundles.jsonl" <<'PY'
import json,sys
with open(sys.argv[1], encoding='utf8') as source:
    attestations=json.load(source)['attestations']
if not attestations:
    raise SystemExit('No provenance attestations found')
with open(sys.argv[2], 'w', encoding='utf8') as out:
    for item in attestations:
        out.write(json.dumps(item['bundle'])+'\n')
PY
gh attestation verify "$tmp/$file" --bundle "$tmp/bundles.jsonl" -R dongsinhho/radar-cve --signer-workflow dongsinhho/radar-cve/.github/workflows/release.yml --deny-self-hosted-runners
chmod +x "$tmp/$file"
"$tmp/$file" scan "$@"
