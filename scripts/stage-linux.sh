#!/bin/sh
set -eu

static=false
lite=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --static) static=true ;;
        --lite) lite=true ;;
        *) break ;;
    esac
    shift
done
if [ "$#" -ne 1 ] || [ -z "$1" ] || [ "${1#-}" != "$1" ]; then
    printf 'Usage: %s [--static] [--lite] <new-bundle-directory>\n' "$0" >&2
    exit 2
fi

case $1 in
    /*) bundle=$1 ;;
    *)  bundle=$PWD/$1 ;;
esac
if [ -e "$bundle" ] || [ -L "$bundle" ]; then
    printf 'Bundle destination already exists: %s\n' "$bundle" >&2
    exit 1
fi

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$repo"
host=$(rustc -vV | awk '$1 == "host:" { print $2 }')
case $host in
    *-linux-*) ;;
    *) printf 'A native Linux Rust toolchain is required.\n' >&2; exit 1 ;;
esac
target=$host
if "$static"; then
    target=${MQX_STATIC_TARGET:-x86_64-unknown-linux-musl}
    case "$target" in
        x86_64-unknown-linux-musl) prefix=x86_64-linux-musl ;;
        aarch64-unknown-linux-musl) prefix=aarch64-linux-musl ;;
        armv7-unknown-linux-musleabihf)
            prefix=arm-linux-musleabihf
            # musl 1.2 uses 64-bit time_t even on ARMv7. Use the same ABI
            # for Rust libc and the C compiler building vendored OpenSSL.
            export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--cfg=libc_unstable_musl_v1_2"
            ;;
        *) printf 'Unsupported static target: %s\n' "$target" >&2; exit 1 ;;
    esac
    if [ "$host" != "$target" ]; then
        arch=${target%%-*}
        key=$(printf '%s' "$target" | tr '-' '_')
        linker=CARGO_TARGET_$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')_LINKER
        case "$host" in
            "$arch"-*) cc=musl-gcc ;;
            *) cc=$prefix-gcc
               export "AR_$key=$(printenv "AR_$key" || printf '%s-ar' "$prefix")"
               export "CXX_$key=$(printenv "CXX_$key" || printf '%s-g++' "$prefix")" ;;
        esac
        cc=$(printenv "CC_$key" || printf '%s' "$cc")
        export "CC_$key=$cc" "$linker=$(printenv "$linker" || printf '%s' "$cc")"
    fi
fi

target_dir=${CARGO_TARGET_DIR:-target}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
set -- --locked --release --target "$target" --target-dir "$target_dir" -p mqx-server --bin mqextended
if "$lite"; then
    set -- "$@" --no-default-features
fi
# Strip the shipped executable, not the developer's libraries or test binaries.
set -- "$@" --message-format=json-render-diagnostics -- -C strip=symbols
if [ "$target" = armv7-unknown-linux-musleabihf ]; then
    # The 32-bit jemalloc build uses GCC's 64-bit bit-scan helper (__ffsdi2).
    set -- "$@" -C link-arg=-lgcc
fi
cargo rustc "$@" > "$work/artifacts"
python3 scripts/bundle-notices.py "$target" < "$work/artifacts" > "$work/THIRD-PARTY-NOTICES"
binary=$target_dir/$target/release/mqextended
if "$static"; then
    headers=$(LC_ALL=C readelf -lWd -- "$binary")
    case $headers in
        *INTERP*|*'(NEEDED)'*) printf 'Not a static executable: %s\n' "$binary" >&2; exit 1 ;;
    esac
fi

umask 022
mkdir -- "$bundle"
install -Dm 0755 -- "$binary" "$bundle/bin/mqextended"
install -m 0644 -- LICENSE "$work/THIRD-PARTY-NOTICES" "$bundle/"
install -m 0644 -- "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$bundle/RUST-COPYRIGHT.html"
install -Dm 0644 -- packaging/linux/mqextended.json "$bundle/etc/mqextended.json"
install -Dm 0644 -- packaging/linux/mqextended.service "$bundle/lib/systemd/system/mqextended.service"
for sql in crates/mqx-broker/sql/*/*.sql; do
    install -Dm 0644 -- "$sql" "$bundle/share/mqextended/${sql#crates/mqx-broker/}"
done
cd "$bundle"
sha256sum bin/mqextended etc/mqextended.json lib/systemd/system/mqextended.service \
    share/mqextended/sql/*/*.sql LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html > SHA256SUMS
printf 'Staged %s in %s\n' "$target" "$bundle"
