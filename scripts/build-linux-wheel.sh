#!/usr/bin/env bash
# Builds the ja4ke wheel for Linux servers (manylinux_2_28: glibc 2.28+, so
# Ubuntu 20.04+, Debian 11+, RHEL/Alma/Rocky 8+, Amazon Linux 2023).
#
# Run it on AlmaLinux/Rocky/RHEL 8 (for example the AlmaLinux-8 WSL distro or
# the quay.io/pypa/manylinux_2_28 container), as root:
#
#     bash scripts/build-linux-wheel.sh
#
# The wheel lands in dist/. It is abi3, so one file serves Python 3.9 and newer.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v cmake >/dev/null || ! command -v clang >/dev/null || [ ! -d /opt/rh/gcc-toolset-13 ]; then
    # BoringSSL needs C++17 and a newer GCC than RHEL 8's own; gcc-toolset links
    # the newer C++ runtime parts statically, which keeps the wheel portable.
    dnf install -y -q gcc-toolset-13 cmake git clang clang-libs perl python3.11 python3.11-pip
fi
# shellcheck disable=SC1091
source /opt/rh/gcc-toolset-13/enable

if ! command -v cargo >/dev/null; then
    [ -x "$HOME/.cargo/bin/cargo" ] || curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
fi

python3.11 -m pip install -q --user "maturin>=1.16,<2"
# Build in Linux's own folder: building on a Windows drive (/mnt/...) is slow.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/ja4ke-target}"
python3.11 -m maturin build --release --compatibility manylinux_2_28 \
    -m bindings/python/Cargo.toml --out dist
ls -l dist/*manylinux*.whl
