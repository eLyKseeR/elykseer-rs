# Sourced by the shell tests: a throwaway GnuPG home with a signer and a
# recovery key without passphrase. The path is short because of the length
# limit of the gpg-agent socket.

# sets GNUPGHOME, SIGNER, RECOVERY and LXR_SIGNER
setup_gpg() {
  GNUPGHOME="$(mktemp -d /tmp/lxrgpg.XXXXXX)" || return 1
  export GNUPGHOME
  SIGNER=$(new_gpg_key lxr-signer) || return 1
  RECOVERY=$(new_gpg_key lxr-recovery) || return 1
  export LXR_SIGNER="${SIGNER}"
}

# prints the fingerprint of the new key
new_gpg_key() {
  gpg --batch --quiet --no-auto-check-trustdb --passphrase '' --quick-generate-key "$1" default default never >&2 || return 1
  gpg --batch --with-colons --list-secret-keys "$1" | awk -F: '/^fpr/{print $10; exit}'
}

stop_gpg() {
  gpgconf --kill all > /dev/null 2>&1
  rm -rf "${GNUPGHOME}"
}
