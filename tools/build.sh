#!/bin/bash
# Build the channel app (channelapp.elf and channelapp-channel.dol) in devkitPro's devkitPPC
# containers, which have every library it needs (mxml, freetype, libpng, zlib, bzip2, libfat).
#
# The Wii code is built in the January 2025 image, with libogc 2.10.0: libogc 3.x changed the
# startup code and linker scripts that channelapp/newrvl.ld is made for. That image has no
# host C compiler or gettext, so the host tools (wiipax, with its stubs embedded, and the save
# banner's twintig) are built first in the current image, statically linked so they run in
# the older one, and the translations compiled there too. tools/xxd stands in for xxd.
# Usage: [APPS_IOS=n] tools/build.sh [make target in channel/channelapp, default: channel]
#   APPS_IOS: the IOS apps are started on (default: libogc's preferred IOS, as upstream)
set -e
cd "$(dirname "$0")/.."
docker run --rm -v "$PWD":/src -w /src devkitpro/devkitppc:latest bash -c "
  set -e
  export PATH=/src/tools:\$PATH
  make -s -C wiipax/stub release >/dev/null 2>&1
  make -s -C wiipax/client LDFLAGS=-static >/dev/null 2>&1
  # always from clean: config.h (title ID) and APPS_IOS aren't dependencies of the stub
  make -s -C channel/channelapp clean >/dev/null 2>&1
  gcc -O2 -static channel/channelapp/banner/twintig.c -o channel/channelapp/banner/twintig
  mkdir -p channel/channelapp/build
  make -s -C channel/channelapp \$(cd channel/channelapp && for f in i18n/*.po; do b=\${f#i18n/}; echo build/\${b%.po}.mo; done) >/dev/null
"
docker run --rm -v "$PWD":/src -w /src devkitpro/devkitppc:20250102 bash -c "
  set -e
  export PATH=/src/tools:\$PATH
  make -C channel/channelapp ${1:-channel} ${APPS_IOS:+APPS_IOS=$APPS_IOS}
"
