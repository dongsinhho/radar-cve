#!/usr/bin/env bash
set -euo pipefail
# Download a public release and verify its checksum and GitHub provenance.
version="${RADAR_CVE_VERSION:-v0.2.10}"
[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || { echo 'Invalid version' >&2; exit 3; }
case "$(uname -m)" in x86_64) arch=x86_64;; aarch64|arm64) arch=aarch64;; *) echo 'Unsupported Linux architecture' >&2; exit 3;; esac
for cmd in curl python3 sha256sum tar timeout; do command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 3; }; done
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
gh_bin=gh
if ! command -v gh >/dev/null 2>&1 || ! gh attestation verify --help 2>/dev/null | grep -q -- '--deny-self-hosted-runners'; then
    # Pin the official GitHub CLI release and archive hashes; do not trust a mutable checksum file.
    case "$arch" in
        x86_64) gh_arch=amd64; gh_sha=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e ;;
        aarch64) gh_arch=arm64; gh_sha=46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02 ;;
    esac
    gh_file="gh_2.108.0_linux_${gh_arch}.tar.gz"
    echo 'GitHub CLI is missing or too old; downloading a verified temporary copy.' >&2
    curl --connect-timeout 15 --max-time 120 -fsSL "https://github.com/cli/cli/releases/download/v2.108.0/$gh_file" -o "$tmp/$gh_file"
    (cd "$tmp" && printf '%s  %s\n' "$gh_sha" "$gh_file" | sha256sum -c -)
    tar -xzf "$tmp/$gh_file" -C "$tmp" "gh_2.108.0_linux_${gh_arch}/bin/gh"
    gh_bin="$tmp/gh_2.108.0_linux_${gh_arch}/bin/gh"
fi
file="radar-cve-${version}-${arch}-unknown-linux-musl"
base="https://github.com/dongsinhho/radar-cve/releases/download/$version"
curl --connect-timeout 15 --max-time 120 -fsSL "$base/$file" -o "$tmp/$file"
curl --connect-timeout 15 --max-time 30 -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
(cd "$tmp" && awk -v expected="$file" '$2 == expected { print; count++ } END { if (count != 1) exit 1 }' SHA256SUMS | sha256sum -c -)
digest=$(sha256sum "$tmp/$file" | awk '{print $1}')
curl --connect-timeout 15 --max-time 30 -fsSL -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/dongsinhho/radar-cve/attestations/sha256:$digest" -o "$tmp/attestations.json" || { echo "Could not fetch public attestations. Check your connection or wait for GitHub API rate limits to reset." >&2; exit 1; }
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
echo 'Verifying release provenance (timeout: 90 seconds)...' >&2
if timeout --kill-after=5s 90 "$gh_bin" attestation verify "$tmp/$file" --bundle "$tmp/bundles.jsonl" -R dongsinhho/radar-cve --signer-workflow dongsinhho/radar-cve/.github/workflows/release.yml --deny-self-hosted-runners; then
    :
else
    code=$?
    if [[ "$code" = 124 || "$code" = 137 ]]; then echo 'Provenance verification timed out. Check your connection and try again.' >&2; fi
    if [[ "$code" != 124 && "$code" != 137 ]]; then echo "Provenance verification failed. Do not run the artifact; see docs/releases.md." >&2; fi
    exit "$code"
fi
chmod +x "$tmp/$file"
# A pipe created by cmd.exe can be the input of the entire WSL session.
# In that case /dev/tty opens but receives no keystrokes. A pipe created
# inside WSL has a different input from its session leader.
if [[ -n ${WSL_DISTRO_NAME:-} && -t 1 && -p /dev/stdin ]] &&
    read -r _ _ _ _ _ session _ < /proc/self/stat &&
    [[ /proc/$session/fd/0 -ef /dev/stdin ]]; then
    for arg in "$@"; do
        case "$arg" in
            --) break ;;
            -i|--interactive)
                echo 'WSL received a Windows pipe instead of keyboard input. For interactive scans in CMD, run the pipeline inside WSL:' >&2
                echo '  wsl.exe -e bash -c "curl -fsSL https://raw.githubusercontent.com/dongsinhho/radar-cve/main/scripts/scan-once.sh | bash -s -- . -i"' >&2
                # Use the CLI's non-interactive fallback without rewriting arguments.
                export TERM=dumb
                break ;;
        esac
    done
fi
"$tmp/$file" scan "$@"
