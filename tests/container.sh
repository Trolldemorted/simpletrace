#!/bin/bash
# Run e2e.sh inside a locked-down container: only CAP_SYS_PTRACE, the engine's
# default seccomp and AppArmor profiles. The container uses the host's root file
# system (as a throw-away overlay), so it needs no image, only podman as root.
#
# --nnp adds no-new-privileges and drops the AppArmor profile: on Ubuntu, podman
# otherwise stacks the crun profile on top, which denies all ptrace use.
#
#   tests/container.sh [--no-caps] [--nnp] [--user UID] [e2e.sh arguments]
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
caps=(--cap-add SYS_PTRACE)
security=()
user=0
while :; do
    case ${1:-} in
        --no-caps) caps=(); shift ;;
        --nnp) security=(--security-opt no-new-privileges --security-opt apparmor=unconfined); shift ;;
        --user) user=$2; shift 2 ;;
        *) break ;;
    esac
done
exec podman run --rm --cap-drop ALL "${caps[@]}" "${security[@]}" --user "$user" \
    --network none --tmpfs /tmp:exec,mode=1777 --env HOME=/tmp --env SEVENZIP \
    -v "$repo:/repo:ro" --rootfs /:O \
    /bin/bash -c 'grep -E "^(CapEff|Seccomp|NoNewPrivs):" /proc/self/status
        echo "AppArmor: $(cat /proc/self/attr/current)"; id -u; exec /repo/tests/e2e.sh "$@"' e2e "$@"
