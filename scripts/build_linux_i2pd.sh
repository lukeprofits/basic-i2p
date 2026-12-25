#!/bin/sh
# One self-contained i2pd for Linux: no library of the system's is needed, so
# it runs on any distribution. The i2pd project hands out packages for each of
# them and no such build, which is why this one travels inside the wheel.
#
#     scripts/build_linux_i2pd.sh x86_64 | aarch64   [work dir]
#
# Everything is built from the projects' own sources, each checked against the
# hash below, with one compiler that is itself a pinned package (`pip install
# ziglang==0.17.1`). The same script gives the same bytes: compare yours with
# the hash in src/basic_i2p/i2pd_checksums.py. Needs perl, make, curl and python3.
set -eu

ARCH=${1:?x86_64 or aarch64}
WORK=${2:-"${TMPDIR:-/tmp}/i2pd-linux"}
HERE=$(cd "$(dirname "$0")/.." && pwd)

I2PD=3.0.0
I2PD_SHA=3bebc9567658944d388c382fbec61b7bc583dfa9982028b42b96eeb354f79bd3
OPENSSL=3.5.10
OPENSSL_SHA=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ZLIB=1.3.1
ZLIB_SHA=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
BOOST=1.88.0
BOOST_SHA=3621533e820dcab1e8012afd583c0c73cf0f77694952b81352bf38c1488f9cb4
ZIG=0.17.1

export SOURCE_DATE_EPOCH=1761000000 LC_ALL=C TZ=UTC ZERO_AR_DATE=1
PYTHON=${PYTHON:-python3}
"$PYTHON" -c "import ziglang" 2>/dev/null || {
    echo "needs the compiler: pip install ziglang==$ZIG"; exit 1; }
test "$("$PYTHON" -m ziglang version)" = "$ZIG" || { echo "needs ziglang $ZIG"; exit 1; }

mkdir -p "$WORK/dl" "$WORK/bin"
DL=$WORK/dl
fetch() { # name url sha256
    [ -f "$DL/$1" ] || curl -fsSL -o "$DL/$1" "$2"
    echo "$3  $DL/$1" | sha256sum -c --quiet - || { echo "wrong hash: $1"; exit 1; }
}
fetch i2pd.tgz "https://github.com/PurpleI2P/i2pd/archive/refs/tags/$I2PD.tar.gz" $I2PD_SHA
fetch openssl.tgz "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz" $OPENSSL_SHA
fetch zlib.tgz "https://github.com/madler/zlib/releases/download/v$ZLIB/zlib-$ZLIB.tar.gz" $ZLIB_SHA
b=$(echo $BOOST | tr . _)
fetch boost.tgz "https://archives.boost.io/release/$BOOST/source/boost_$b.tar.gz" $BOOST_SHA

B=$WORK/$ARCH
rm -rf "$B"; mkdir -p "$B"
FLAGS="-Os -fno-sanitize=all"
# Where this is built must not be in the program. OpenSSL keeps the command it was
# compiled with, so the compiler goes by its bare name, and the folder is hidden by
# the wrapper rather than by a flag anybody would see there.
MAP="-ffile-prefix-map=$WORK=/build"
# (named clang, which it is: i2pd's Makefile asks the name)
printf '#!/bin/sh\nexec "%s" -m ziglang cc -target %s-linux-musl "%s" "$@"\n' \
    "$PYTHON" "$ARCH" "$MAP" > "$WORK/bin/$ARCH-clang"
printf '#!/bin/sh\nexec "%s" -m ziglang c++ -target %s-linux-musl "%s" "$@"\n' \
    "$PYTHON" "$ARCH" "$MAP" > "$WORK/bin/$ARCH-clang++"
for tool in ar ranlib; do
    printf '#!/bin/sh\nexec "%s" -m ziglang %s "$@"\n' "$PYTHON" $tool > "$WORK/bin/zig-$tool"
done
chmod +x "$WORK"/bin/*
export PATH="$WORK/bin:$PATH" CC="$ARCH-clang" CXX="$ARCH-clang++" AR=zig-ar RANLIB=zig-ranlib
JOBS=${JOBS:-$(nproc)}

cd "$B"
tar xzf "$DL/zlib.tgz"
(cd "zlib-$ZLIB" && CFLAGS="$FLAGS" ./configure --static --prefix="$B/out" >/dev/null &&
    make -j"$JOBS" libz.a >/dev/null && mkdir -p "$B/out/lib" "$B/out/include" &&
    cp libz.a "$B/out/lib" && cp zlib.h zconf.h "$B/out/include")
echo "zlib built"

tar xzf "$DL/openssl.tgz"
(cd "openssl-$OPENSSL" &&
    ./Configure "linux-$ARCH" no-shared no-tests no-apps no-docs no-module no-engine \
        no-legacy --prefix=/usr --openssldir=/etc/ssl --libdir=lib "$FLAGS" >/dev/null &&
    make -j"$JOBS" build_libs >/dev/null 2>&1 &&
    cp libssl.a libcrypto.a "$B/out/lib" && cp -r include/openssl "$B/out/include")
echo "openssl built"

tar xzf "$DL/boost.tgz" "boost_$b/boost" "boost_$b/libs/program_options/src"
(cd "boost_$b/libs/program_options/src" && for f in *.cpp; do
    "$CXX" $FLAGS -std=c++20 -I"$B/boost_$b" -c "$f" -o "${f%.cpp}.o" || exit 1
done && "$AR" rcs "$B/out/lib/libboost_program_options.a" ./*.o)
echo "boost built"

tar xzf "$DL/i2pd.tgz"
(cd "i2pd-$I2PD" &&
    make -j"$JOBS" SYS="$ARCH-linux-musl" DEBUG=no TORRENTS=no USE_UPNP=no \
        CXX="$CXX" AR="$AR" \
        CXXFLAGS="$FLAGS -std=c++20 -DNO_TORRENTS -isystem $B/boost_$b -I$B/out/include" \
        LDFLAGS="-static -s" \
        LDLIBS="$B/out/lib/libboost_program_options.a $B/out/lib/libssl.a $B/out/lib/libcrypto.a $B/out/lib/libz.a" \
        i2pd >"$B/i2pd.log" 2>&1 || { tail -30 "$B/i2pd.log"; exit 1; })
mkdir -p "$HERE/dist-i2pd/linux-$ARCH"
if strings "i2pd-$I2PD/i2pd" 2>/dev/null | grep -F "$WORK"; then
    echo "the build folder's name is in the program"; exit 1
fi
cp "i2pd-$I2PD/i2pd" "$HERE/dist-i2pd/linux-$ARCH/i2pd"
sha256sum "$HERE/dist-i2pd/linux-$ARCH/i2pd"
