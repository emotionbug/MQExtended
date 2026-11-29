#!/bin/sh
set -eu

static=false
if [ "${1:-}" = --static ]; then
    static=true
    shift
fi
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    printf 'Usage: %s [--static] <new-bundle-directory>\n' "$0" >&2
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
    case $host in
        x86_64-*) ;;
        *) printf 'The static bundle requires an x86_64 Linux builder.\n' >&2; exit 1 ;;
    esac
    target=x86_64-unknown-linux-musl
    if [ "$host" != "$target" ]; then
        export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER:-$CC_x86_64_unknown_linux_musl}"
    fi
fi

target_dir=${CARGO_TARGET_DIR:-target}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cargo build --locked --release --target "$target" --target-dir "$target_dir" -p mqx-server --bin mqextended \
    --message-format=json-render-diagnostics > "$work/artifacts"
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
cd "$bundle"
sha256sum bin/mqextended etc/mqextended.json lib/systemd/system/mqextended.service \
    LICENSE THIRD-PARTY-NOTICES RUST-COPYRIGHT.html > SHA256SUMS
printf 'Staged %s in %s\n' "$target" "$bundle"
