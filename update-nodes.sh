#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
binary="$repo/bin/tam"
declare -A ssh_targets=()
declare -A mesh_targets=()

usage() {
    printf 'Usage: %s [USER@NODE ...] [NODE=SSH_TARGET ...]\n' "$0"
    printf 'Updates remote nodes over mesh SSH, then updates this machine from bin/tam.\n'
    printf 'USER@NODE sets the SSH login for a mesh node. NODE=SSH_TARGET selects a regular SSH destination.\n'
}

for arg in "$@"; do
    case "$arg" in
        --help)
            usage
            exit 0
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

if [[ ! -x $binary ]]; then
    printf 'Missing %s. Run make build first.\n' "$binary" >&2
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
