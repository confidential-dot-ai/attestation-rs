#!/usr/bin/env bash
# Run a command as the caller, with only its PATH and HOME, in a new network
# namespace holding only loopback. Hosted runners restrict unprivileged user
# namespaces, so making it takes sudo.
set -euo pipefail
exec sudo unshare --net -- sh -euc 'ip link set lo up; exec "$@"' sh \
  setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups -- \
  env -i PATH="$PATH" HOME="$HOME" "$@"
