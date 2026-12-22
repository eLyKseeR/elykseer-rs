# eLyKseeR in _Rust_

[![CI](https://github.com/eLyKseeR/elykseer-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/eLyKseeR/elykseer-rs/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

_eLyKseeR_ is a cryptographic data archive: it keeps backups confidential and tamper-evident on storage you do not trust.

This repository is the Rust implementation. It follows the formal specification in Rocq (former Coq), [elykseer-ml](https://github.com/eLyKseeR/elykseer-ml) **v0.12.0**, and the [model](https://github.com/eLyKseeR/modelling) of its data and processes. It provides

- the library `elykseer-lib`
- `lxr_backup`: encrypt and back up files
- `lxr_restore`: decrypt and restore files
- `lxr_keyring`: manage the keys that encrypt the meta data

The version number is the version of the specification it follows. The project is pre-1.0: the archive format may still change between minor versions, see the [changelog](CHANGELOG.md).

## Quickstart

### Run programs from pre-built images

The image [ghcr.io/elykseer/elykseer-rs](https://github.com/eLyKseeR/elykseer-rs/pkgs/container/elykseer-rs) contains `lxr_backup` (the entrypoint), `lxr_restore` and `lxr_keyring`. It sees only the directories you mount; here one working directory is mounted at `/work`. The container runs as your user, so that the files it writes belong to you. The working directory must be one that Docker can share (on macOS below your home directory, not `$TMPDIR`).

preparations:
```sh
WORKDIR=$(mktemp -d "${HOME}/lxr_demo_XXXXXX")
mkdir -p "${WORKDIR}/meta" "${WORKDIR}/chunks" "${WORKDIR}/data" "${WORKDIR}/output" "${WORKDIR}/gnupg"
chmod 700 "${WORKDIR}/gnupg"
head -c 8388608 /dev/urandom > "${WORKDIR}/data/file001.dat"
head -c 3145728 /dev/urandom > "${WORKDIR}/data/file002.dat"
MYID=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
lxr() { docker run --rm --user "$(id -u):$(id -g)" --tmpfs "/run/user/$(id -u):mode=700,uid=$(id -u),gid=$(id -g)" -e HOME=/tmp -e GNUPGHOME=/work/gnupg -e LXR_SIGNER="${SIGNER:-}" -v "${WORKDIR}:/work" --entrypoint "$1" ghcr.io/elykseer/elykseer-rs:latest "${@:2}"; }
```

two keys, one to sign and read, one for recovery, and the keyring of the meta data. The demo keys have no passphrase; use your own, protected keys for real data and keep the recovery key offline:
```sh
for NAME in lxr-signer lxr-recovery; do lxr gpg --batch --passphrase '' --quick-generate-key "${NAME}" default default never; done
SIGNER=$(lxr gpg --batch --with-colons --list-secret-keys lxr-signer | awk -F: '/^fpr/{print $10; exit}')
RECOVERY=$(lxr gpg --batch --with-colons --list-secret-keys lxr-recovery | awk -F: '/^fpr/{print $10; exit}')
lxr lxr_keyring init -d /work/meta -i "${MYID}" --recipient "${SIGNER}" --recipient "${RECOVERY}"
```

backup of the files in the directory `data`:
```sh
lxr lxr_backup -v -i "${MYID}" -x /work/chunks -d /work/meta -D /work/data
```

restore of one file into the directory `output`; the file is named as it was backed up:
```sh
lxr lxr_restore -v -i "${MYID}" -x /work/chunks -d /work/meta -o /work/output /work/data/file001.dat
```

compare with the original (the restored file is below `output` under its full name):
```sh
cmp "${WORKDIR}/data/file001.dat" "${WORKDIR}/output/work/data/file001.dat" && echo EQUAL
```

### Building the programs from source
```sh
cargo build --release
PATH=$PWD/target/release:$PATH

MYID=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
export LXR_SIGNER=FINGERPRINT_OF_YOUR_KEY
lxr_keyring init -d ~/lxr.db -i $MYID --recipient $LXR_SIGNER --recipient FINGERPRINT_OF_THE_RECOVERY_KEY
lxr_backup  -x ~/lxr.chunks -d ~/lxr.db -i $MYID myfile
mkdir -p /tmp/restored
lxr_restore -x ~/lxr.chunks -d ~/lxr.db -i $MYID -o /tmp/restored myfile
cmp myfile /tmp/restored/myfile
```

Keep the identifier (`-i`): without it neither the meta data nor the chunks are found.
The meta data is encrypted to the recipients of the keyring: without the private key of one of them it cannot be read, and the backup is lost. The programs run `gpg`, which finds the keys in `GNUPGHOME`.
The chunks (`-x`) can be stored anywhere; keep a copy of the database (`-d`), without it the chunks cannot be read.

## What it protects against

- file data is split into blocks of at most 32 KiB, collected in assemblies of 16–256 chunks of 256 KiB, and each assembly is encrypted with AES-256-GCM under its own random key; the assembly id is authenticated, so chunks cannot be swapped or modified unnoticed
- the bytes of a file are striped over the chunks of an assembly, adjacent bytes end up in different chunk files
- chunk file names are hashes; they reveal neither file names nor sizes, only the total amount of data
- blocks are deduplicated, so unchanged data is not stored twice

- the meta data database (`-d`) is encrypted as well: keys, file names, sizes and directory contents can only be read with the private key of a recipient of the keyring. The keyring must be signed by the signer you name, so that nobody can plant keys of their own

It does **not** protect:

- against the loss of all private keys of the recipients, of the database, or of chunks: the affected files are unrecoverable
- against someone who can write to the database: entries cannot be altered or moved unnoticed, but they can be deleted or replaced by older ones
- the machine running the backup, and data before it is encrypted

## Building

Rust 1.99 or later; `gpg` (GnuPG 2) to run the programs:

```sh
cargo build --release
```

`shell.nix` provides the same toolchain as the CI (`nix-shell`).

## Usage

### lxr_keyring

```
lxr_keyring init|show|recipients -i <id> --signer <fpr> [options]
  -d <path>          database path (default as for lxr_backup)
  --signer <fpr>     full fingerprint of the key that signs the keyring: the only
                     one that is trusted (or environment variable LXR_SIGNER)
  --recipient <fpr>  full fingerprint of a key that can read the keyring (init,
                     recipients: at least two, one for recovery)
```

A recipient that is removed with `recipients` can still read what it has seen: the data keys stay the same.

### lxr_backup

```
lxr_backup -i <id> [options] [-D <dir> [-R]] [<file> ...]
  -i <id>       own identifier (required)
  -x <path>     output path for encrypted chunks (default: lxr)
  -d <path>     database path (default: $XDG_DATA_HOME/elykseer or ~/.local/share/elykseer)
  -n <int>      number of chunks 16-256 per assembly (default: 16)
  -m <octal>    permissions of chunk files (default: 600)
  -D <dir>      directory to backup
  -R            recursively backup directory
  -y            dry run: print the metadata instead of writing it
  --signer <fpr> signer of the keyring (or environment variable LXR_SIGNER)
  --repair      replace directory listings that cannot be read
  -v            verbose output
```

- a file is identified by its name exactly as given on the command line (`./a` and `a` are different files); restore uses the same name
- a file whose content is unchanged since its last backup is skipped; of a changed file only the changed blocks are stored again
- symbolic links in directories are skipped
- the meta data is written at the end of a run; after an interrupted run, run the backup again

### lxr_restore

```
lxr_restore -i <id> [options] <file> ...
lxr_restore -i <id> --verify [options] [<file> ...]
  -i <id>       own identifier (required)
  -x <path>     path for encrypted chunks (default: lxr)
  -d <path>     database path (default: $XDG_DATA_HOME/elykseer or ~/.local/share/elykseer)
  -o <path>     output path for restored files (default: $TMPDIR)
  --verify      restore into a temporary directory, compare each file with its
                checksum from the metadata, and remove it; without file names:
                all files of the identifier
  --signer <fpr> signer of the keyring (or environment variable LXR_SIGNER)
  -v            verbose output
```

- files are restored below the output directory under the name they were backed up with: a leading `/` is dropped (like tar), names containing `..` and paths that leave the output directory through symbolic links are refused
- an existing file is never overwritten
- a file that cannot be restored completely is removed again and reported
- the number of chunks per assembly is read from the key information; `-n` is accepted for compatibility and ignored
- owner, permissions and modification time are recorded in the meta data but not applied to restored files

### Exit codes

| tool | 0 | 1 | 2 |
|---|---|---|---|
| `lxr_keyring` | done | the keyring could not be made, read or changed | usage error |
| `lxr_backup` | all files backed up | a file could not be read or backed up, meta data could not be written, or a block refers to an assembly without key | usage error |
| `lxr_restore` | all files restored (or verified) completely | a file has no meta data, already exists, leaves `-o`, could not be restored completely (it is removed), or fails `--verify`; the output directory is missing | usage error, no database |

## What is written to disk

| item | path | content |
|---|---|---|
| chunk | `<chunks>/<c63c64>/<c61c62>/<chunk id>.lxr` | 262144 bytes of an encrypted assembly; the chunk id is the SHA3-256 of `my_id ^ cid ^ aid`, the subdirectories are its last four hex characters |
| keyring | `<db>/<my_id>/keyring/keys.json` | the data key and the name key, as an OpenPGP message signed by the signer and encrypted to the recipients |
| key information | `<db>/<my_id>/relkeys/<h[4..6]>/<h>.json` | `ivec`, `pkey`, `localnchunks` of an assembly |
| file information | `<db>/<my_id>/relfiles/<h[4..6]>/<h>.json` | attributes, checksum and blocks of a file |
| directory listing | `<db>/<my_id>/dirs/<h[4..6]>/<h>.json` | name, kind, attributes and checksum of each entry of a directory |

`<h>` is the HMAC-SHA3-256 of the kind and the identifier under the name key. The entries are `{ "kid", "nonce", "data" }`: AES-256-GCM with a random nonce, the path of the entry as additional authenticated data. Directories below `<db>/<my_id>` are created with mode 0700, the files in them with mode 0600. Chunk files are 0600 unless `-m` says otherwise.

The assembly layout, the encryption parameters and the identifiers are those of elykseer-ml and are described in its [format documentation](https://github.com/eLyKseeR/elykseer-ml/blob/main/doc/08_Format.md) and in [keys and nonces](https://github.com/eLyKseeR/elykseer-ml/blob/main/doc/07_Keys_and_Nonces.md).

## Compatibility with elykseer-ml

Meta data and chunks are interchangeable with elykseer-ml 0.12.0: what one implementation backs up, the other restores. This is checked in both directions against the elykseer-ml binaries. Chunks alone are interchangeable with 0.10.1 and later.

The same in both implementations:

- assembly layout (striping, the rows reserved for the GCM tag), AES-256-GCM with the assembly id as additional authenticated data, nonce = first 96 bits of `ivec`
- `aid`, chunk id, chunk path, `fhash`, `bchecksum`, `fchecksum`
- the keyring, the encryption of the meta data, the names and content of its entries

Different:

| | elykseer-ml | elykseer-rs |
|---|---|---|
| meta data database | [irmin](https://irmin.org) git store, one commit per run | files at the same paths with the suffix `.json`, written one by one |
| snapshots | a branch per run | none |
| `-i` | optional, default with a warning | required |
| `-x`, `-d` | required | optional, defaults see above |
| file permissions | umask | private (0600/0700), `-m` for chunks |
| key files readable by others | accepted | refused |
| file names that are not UTF-8 | backed up | not backed up |

To read an elykseer-ml database, export its values into files (and make them private):

```sh
git --git-dir=$MLDB/.git ls-tree -r --name-only main | while read -r p; do
  mkdir -p "$RSDB/$(dirname "$p")"
  git --git-dir=$MLDB/.git show "main:$p" > "$RSDB/$p.json"
done
chmod -R go-rwx "$RSDB"
```

Not implemented:

- distribution of chunks to sinks, challenges and audit (`lxr_distribute`, `lxr_audit`, `lxr_respond`, `lxr_probe`)
- the tools `lxr_relfiles`, `lxr_relkeys`, `lxr_chunks` and `lxr_mount`, the Kubernetes CSI plugin
- the options `--cipher`, `--threads` and `--no-seal` of `lxr_restore`
- snapshots of the meta data

## Library

The modules follow the specification, bottom-up:

| module | specification (`theories/`) | |
|---|---|---|
| `common::nchunks` | `Nchunks.v` | number of chunks per assembly, 16–256 |
| `common::configuration` | `Configuration.v` | |
| `common::conversion`, `common::utilities` | `Conversion.v`, `Utilities.v` | random identifiers, SHA3-256 |
| `common::cstdio` | `Cstdio.v` | file access, plain and encrypted buffers, AES-256-GCM |
| `common::filesupport` | `Filesupport.v` | file information |
| `common::tracer` | `Tracer.v` | |
| `common::store` | `Store.v` | stores for keys, blocks and file information |
| `common::keyring` | `KeyringRules.v` | keys of the meta data, GnuPG |
| `common::metacrypt` | (OCaml code of elykseer-ml) | encryption of the meta data |
| `common::reldirs` | `Listing.v`, `Paths.v` | directory listings |
| `common::slot` | (C++ code of elykseer-ml) | sealed assemblies of the restore cache |
| `assembly` | `Assembly.v` | assembly states: plain writable, plain full, encrypted |
| `environment` | `Environment.v` | writable and readable environment of an assembly |
| `assemblycache` | `AssemblyCache.v` | cache of readable assemblies, read and write queues |
| `processor` | `Processor.v` | backup and restore of files |
| `common::metadata`, `common::keys`, `common::fsutils` | (OCaml code of elykseer-ml) | JSON meta data, key types, file permissions |

Types: Coq `N` is `u64`, `nat` is `usize`, `string` is `String`; `positive` is `u32` for block ids and chunk counts and `NonZeroU64` in the conversion functions.

## Testing

```sh
cargo test
tests/test_cli.sh
tests/roundtrip.sh
tests/test_golden.sh
```

- `cargo test`: unit tests of all modules
- `tests/test_cli.sh`: keyring, directories, exit codes, corrupted and missing chunks, containment below the output directory, incremental backup, `--verify`
- `tests/roundtrip.sh`: backup and restore of files of different sizes of random data, with different numbers of chunks per assembly
- `tests/test_golden.sh`: interoperability with elykseer-ml, run from its Docker image (`LXR_ML_TAG`, default `v0.12.0`; needs Docker): ml backup → `lxr_restore` and `--verify` here, and `lxr_backup` here → ml restore and `--verify`, checked by SHA-256

Coverage: `cargo llvm-cov --html` writes the report to `target/llvm-cov/html/index.html`.

The shell tests need `gpg`; they make throwaway keys in their own `GNUPGHOME`.

The same checks run in CI on GitHub (`.github/workflows/`) and on Forgejo (`.forgejo/workflows/`, in a prebuilt image with the pinned toolchain, see `.forgejo/images/ci/`). Dependencies are audited with `cargo deny check` ([deny.toml](deny.toml)).

## License

[GNU General Public License v3 or later](LICENSE)

## Contributing

Contributions are welcome! Before submitting your first pull request, please review our
[Contributor License Agreement](CLA.md) (CLA). The CLA allows us to maintain _eLyKseeR_ under a
dual-licensing model (GPLv3 for open source use, with commercial licenses available for proprietary
applications). It is the same for all eLyKseeR repositories. See [CONTRIBUTING.md](CONTRIBUTING.md) for how to sign.
