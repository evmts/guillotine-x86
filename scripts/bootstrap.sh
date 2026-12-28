#!/usr/bin/env bash
# Adapted from evmts/guillotine-c scripts/bootstrap.sh at 4d628608.
# Runs inside the Cloudflare container. Bootstrap only on a missing object.
# Other HTTP errors, truncated archives and checksum failures are fatal.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

case "$1" in
  deps) url=$DEPS_URL; dest=/opt ;;
  zig) url=$ZIG_URL; dest=/ ;;
  *) exit 2 ;;
esac
status=$(curl -sS -w "%{http_code}" "$url" -o bundle.tzst)
case "$status" in
  200) tar --zstd -xf bundle.tzst -C "$dest"; exit 0 ;;
  404) echo "Missing $1 bundle. Building from pinned upstream inputs." >&2 ;;
  *) echo "Cannot fetch $1 bundle (HTTP $status)" >&2; exit 1 ;;
esac

if [[ $1 == zig ]]; then
  archive=zig-x86_64-linux-0.17.1.tar.xz
  curl -fsSL --retry 3 "https://ziglang.org/download/0.17.1/$archive" -o "$archive"
  echo "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a  $archive" | sha256sum -c -
  mkdir -p /opt/zig
  tar -xJf "$archive" --strip-components=1 -C /opt/zig
  exit 0
fi

apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential libsecp256k1-dev >/dev/null
prefix=/opt/evm-deps
mkdir -p "$prefix"/{include,lib}

fetch() {
  local name=${1##*/}
  curl -fsSL "https://codeload.github.com/$1/tar.gz/$2" -o "$name.tgz"
  echo "$3  $name.tgz" | sha256sum -c -
  mkdir "$name"
  tar -xzf "$name.tgz" --strip-components=1 -C "$name"
}

fetch ethereum/c-kzg-4844 v2.1.5 cbe24492cadd51ab0b602856dbfe48b727dbe2cf82be3ca376bbb8a557064636
# Match the blst submodule of c-kzg-4844 v2.1.5.
fetch supranational/blst 6d960cd05d6fe2b5bc9ba161edf0c1a131b87c4c ddf13e55b004aa3a353234983b85968279f9faf0f9d0c59302bd4c1e39a2d5e7
fetch herumi/mcl v4.50 d26eff133749a155e7d61c3664ad57850a55dfc7c538c7e681c18d4ad426856a

cp "$(cc -print-file-name=libsecp256k1.a)" "$prefix/lib/"
cp /usr/include/secp256k1*.h "$prefix/include/"
(cd blst && ./build.sh -D__BLST_PORTABLE__)
cp blst/bindings/*.h "$prefix/include/"
cp blst/libblst.a "$prefix/lib/"
cc -O2 -Iblst/bindings -Ic-kzg-4844/src -c c-kzg-4844/src/ckzg.c -o ckzg.o
ar rcs "$prefix/lib/libckzg.a" ckzg.o
cp c-kzg-4844/src/trusted_setup.txt "$prefix/"
make -s -C mcl -j4 lib/libmcl.a MCL_FP_BIT=384 MCL_FR_BIT=256 MCL_MSM=0
cp mcl/lib/libmcl.a "$prefix/lib/"
cp -R mcl/include/{mcl,cybozu} "$prefix/include/"
