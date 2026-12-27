#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
binary="$repo/bin/tam"
release_repo="https://github.com/levmv/tam"
release_mode=""
release_tag=""
download_dir=""
declare -A ssh_targets=()
declare -A mesh_targets=()

cleanup() {
    if [[ -n $download_dir ]]; then
        rm -rf -- "$download_dir"
    fi
}
trap cleanup EXIT

usage() {
    printf 'Usage: %s [--latest | --release TAG] [USER@NODE ...] [NODE=SSH_TARGET ...]\n' "$0"
    printf 'Updates every remote in "tam node list", then this machine, even with SSH overrides.\n'
    printf 'USER@NODE sets the mesh SSH login. NODE=SSH_TARGET uses regular SSH for that node.\n'
    printf 'Without --latest or --release, uses the local build at bin/tam.\n'
}

while (($#)); do
    arg=$1
    shift
    case "$arg" in
        --help)
            usage
            exit 0
            ;;
        --latest)
            if [[ -n $release_mode ]]; then
                printf 'Use at most one of --latest and --release.\n' >&2
                exit 2
            fi
            release_mode=latest
            ;;
        --release)
            if [[ -n $release_mode || $# -eq 0 ]]; then
                printf 'Expected --release TAG (without --latest).\n' >&2
                exit 2
            fi
            release_mode=tag
            release_tag=$1
            shift
            ;;
        --release=*)
            if [[ -n $release_mode ]]; then
                printf 'Use at most one of --latest and --release.\n' >&2
                exit 2
            fi
            release_mode=tag
            release_tag=${arg#--release=}
            ;;
        ?*=*)
            name=${arg%%=*}
            target=${arg#*=}
            if [[ ! $name =~ ^[a-z][a-z0-9-]*$ || -z $target || $target == -* || $target == *[[:space:]]* ]]; then
                printf 'Expected NODE=SSH_TARGET.\n' >&2
                exit 2
            fi
            ssh_targets[$name]=$target
            ;;
        ?*@?*)
            user=${arg%@*}
            name=${arg##*@}
            if [[ ! $name =~ ^[a-z][a-z0-9-]*$ || $user == -* || $user == *[[:space:]@]* ]]; then
                printf 'Expected USER@NODE.\n' >&2
                exit 2
            fi
            mesh_targets[$name]=$arg
            ;;
        *) usage >&2; exit 2 ;;
    esac
done

if [[ $release_mode == tag && ! $release_tag =~ ^[A-Za-z0-9._-]+$ ]]; then
    printf 'Invalid release tag %q.\n' "$release_tag" >&2
    exit 2
fi

if [[ -n $release_mode ]]; then
    case "$(uname -m)" in
        x86_64) arch=amd64 ;;
        aarch64) arch=arm64 ;;
        *)
            printf 'Unsupported local architecture %s for release downloads.\n' "$(uname -m)" >&2
            exit 1
            ;;
    esac
    if [[ $release_mode == latest ]]; then
        if ! effective=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$release_repo/releases/latest"); then
            printf 'Could not resolve the latest release from %s.\n' "$release_repo" >&2
            exit 1
        fi
        release_tag=${effective##*/}
        if [[ $effective != "$release_repo/releases/tag/$release_tag" || ! $release_tag =~ ^[A-Za-z0-9._-]+$ ]]; then
            printf 'Unexpected latest release URL: %s\n' "$effective" >&2
            exit 1
        fi
    fi
    asset="tam-linux-$arch"
    base_url="$release_repo/releases/download/$release_tag"
    download_dir=$(mktemp -d "${TMPDIR:-/tmp}/tam-release.XXXXXXXX")
    printf 'Downloading %s (%s)\n' "$release_tag" "$asset"
    curl -fsSL -o "$download_dir/SHA256SUMS" "$base_url/SHA256SUMS"
    curl -fsSL -o "$download_dir/$asset" "$base_url/$asset"
    expected_sum=$(awk -v f="$asset" '$2 == f { print $1 }' "$download_dir/SHA256SUMS")
    if [[ ! $expected_sum =~ ^[0-9a-f]{64}$ ]]; then
        printf 'Could not find a valid checksum for %s in SHA256SUMS.\n' "$asset" >&2
        exit 1
    fi
    actual_sum=$(sha256sum < "$download_dir/$asset")
    actual_sum=${actual_sum%% *}
    if [[ $actual_sum != "$expected_sum" ]]; then
        printf 'Downloaded %s failed its checksum.\n' "$asset" >&2
        exit 1
    fi
    chmod 755 "$download_dir/$asset"
    binary="$download_dir/$asset"
fi

if [[ ! -x $binary ]]; then
    printf 'Missing %s. Run make build first or pass --latest.\n' "$binary" >&2
    exit 1
fi
if ! roster=$("$binary" node list --json); then
    printf 'Could not list local tam nodes.\n%s\n' "$roster" >&2
    exit 1
fi
nodes=$(jq -r '.nodes[] | select(.local != true) | .name' <<< "$roster")
checksum=$(sha256sum < "$binary")
checksum=${checksum%% *}
"$binary" --version
if [[ -n $nodes ]]; then
    printf 'Will update %s, then this machine.\n' "${nodes//$'\n'/, }"
fi

remote_install=$(cat <<'REMOTE'
set -eu
if [ ! -x /usr/local/bin/tam ]; then
    printf 'tam is not installed on this host.\n' >&2
    exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/tam-update.XXXXXXXX")
trap 'rm -f -- "$stage/tam"; rmdir -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$stage/tam"
if ! printf '%s  %s\n' "$expected" "$stage/tam" | sha256sum -c >/dev/null 2>&1; then
    printf 'The uploaded binary failed its checksum.\n' >&2
    exit 1
fi
chmod 700 "$stage/tam"
if ! "$stage/tam" --version >/dev/null; then
    printf 'Cannot run the uploaded binary on %s.\n' "$(uname -m)" >&2
    exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
    "$stage/tam" install
else
    sudo -n -- "$stage/tam" install
fi
REMOTE
)

failed=()
while IFS= read -r node; do
    [[ -n $node ]] || continue
    if [[ -n ${ssh_targets[$node]:-} ]]; then
        target=${ssh_targets[$node]}
        connect=(ssh -T -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -- "$target")
        printf '\nUpdating %s via ssh to %s\n' "$node" "$target"
    else
        target=${mesh_targets[$node]:-$node}
        connect=("$binary" ssh --batch "$target")
        printf '\nUpdating %s via tam ssh to %s\n' "$node" "$target"
    fi
    if ! "${connect[@]}" "expected=$checksum; $remote_install" < "$binary"; then
        failed+=("$node")
    fi
done <<< "$nodes"

printf '\nUpdating this machine\n'
if ! sudo -- "$binary" install; then
    failed+=(local)
fi

if ((${#failed[@]})); then
    printf '\nUpdate failed for %s\n' "${failed[*]}" >&2
    exit 1
fi
