#!/usr/bin/env bash
# The files of a cmqt release, made by the release run (`ccid release build`; the tests ran on the commit): the two
# binaries of this repository as static x86_64 Linux executables (musl, linked by the toolchain's own rust-lld),
# named <binary>-v<version>-x86_64-unknown-linux-musl, and the status board's web client as one archive,
# cmqt-web-v<version>.tar.gz. The crates' TLS and compression libraries (aws-lc, zstd) compile a little C, which needs a
# C compiler for the musl target: the release job's runtime names it (`x86_64-unknown-linux-musl-gcc`, .ci/ccid.toml
# [runtime]); the machine's glibc compiler cannot do it (its headers redirect strtol to a glibc-only symbol). The version
# and the output directory come from the release run; promotion adds SHA256SUMS.
set -euo pipefail
: "${CCID_RELEASE_DIR:?run by ccid release build}"
: "${CCID_RELEASE_VERSION:?run by ccid release build}"
target=x86_64-unknown-linux-musl
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$root" archive HEAD | tar -x -C "$work"
cd "$work"
export CARGO_TARGET_DIR="$work/target"

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
cargo_home=${CARGO_HOME:-$HOME/.cargo}
# Build paths end up in panic messages and C objects: map every local prefix to a neutral one, so the binaries name no machine.
remap=(--remap-path-prefix="$work=/src" --remap-path-prefix="$sysroot=/rustc")
for src in "$cargo_home"/registry/src/*/ "$cargo_home"/git/checkouts/; do
  [ -d "$src" ] && remap+=(--remap-path-prefix="${src%/}=/cargo")
done
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$sysroot/lib/rustlib/$host/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C strip=symbols ${remap[*]}"
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-x86_64-unknown-linux-musl-gcc}"
export CFLAGS_x86_64_unknown_linux_musl="-ffile-prefix-map=$work=/src -ffile-prefix-map=${cargo_home}=/cargo"
cargo build --locked --release --target "$target" -p cmqt-relay -p cmqt-server

# The relay's binary is `cmqt` (crates/cmqt-relay), the status board's server is `cmqt-server`.
for bin in cmqt cmqt-server; do
  out="$CCID_RELEASE_DIR/$bin-v${CCID_RELEASE_VERSION}-$target"
  install -m 0755 "$CARGO_TARGET_DIR/$target/release/$bin" "$out"
  # Each release file must be a static binary that runs anywhere, and it must answer with the released version.
  file -b "$out" | grep -q 'static' || { echo "$bin is not statically linked: $(file -b "$out")" >&2; exit 1; }
  [ "$(env -i "$out" --version)" = "$bin $CCID_RELEASE_VERSION" ] || { echo "$bin --version does not name $CCID_RELEASE_VERSION" >&2; exit 1; }
  if grep -a -q -E "$work|$cargo_home|$sysroot" "$out"; then echo "a build path is left in $bin" >&2; exit 1; fi
done

# The web client: the bundle of the committed package-lock.json (esbuild with mqtt.js), as one archive of dist/ with fixed
# modification times, owner and group, and gzip without a timestamp, so the same commit gives the same archive.
(
  cd "$work/web"
  export npm_config_cache="$work/npm-cache"
  npm ci --ignore-scripts --no-audit --no-fund
  node build.mjs
)
web="$CCID_RELEASE_DIR/cmqt-web-v${CCID_RELEASE_VERSION}.tar.gz"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$work/web/dist" -cf - . | gzip -9 -n > "$web"
listing=$(tar -tzf "$web")
for f in app.js index.html style.css manifest.webmanifest icon-192.png icon-512.png apple-touch-icon.png; do
  grep -qx "./$f" <<< "$listing" || { echo "the web archive holds no $f" >&2; exit 1; }
done
unpacked="$work/unpacked-web"
mkdir "$unpacked"
tar -xzf "$web" -C "$unpacked"
if grep -r -a -q -E "$work|$cargo_home" "$unpacked"; then echo "a build path is left in the web archive" >&2; exit 1; fi
