#!/usr/bin/env bash
# Build exploit_gl_v66 for aarch64 Android (static, bionic).
# Verified with NDK r25c clang 14.0.7:
#   /home/user/android-build/ndk/r25c/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang
set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-aarch64-linux-android31-clang}"
"$CC" -static -O2 -pthread -Wall -o exploit_gl_v66 exploit_gl_v66.c
ls -l exploit_gl_v66
sha256sum exploit_gl_v66