#!/bin/sh
# Build the standalone mrsentry bundle (a folder with the `mrsentry` launcher, like the AWS CLI v2) for this
# OS/arch into dist-bin/mrsentry-<version>-<os>-<arch>.tar.gz plus a .sha256 file. Needs uv; nothing else.
# Run on the oldest glibc you support: built on Amazon Linux 2 (2.26) it also runs on newer distros.
#   sh packaging/build-binary.sh
#   docker run --rm -v "$PWD:/src" -w /src amazonlinux:2 sh packaging/build-binary.sh
#   arch -x86_64 sh packaging/build-binary.sh       # Intel Mac build, from an Apple Silicon Mac (Rosetta)
set -eu
cd "$(dirname "$0")/.."
have() { command -v "$1" >/dev/null 2>&1; }
have yum && yum -q -y install tar gzip binutils >/dev/null 2>&1   # tar for uv, objdump for PyInstaller
if ! have uv; then
  curl -fsSL https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh >/dev/null
fi
os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) arch="$(uname -m)";; esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
uv build -q --wheel -o "$work/wheel" .
version="$(ls "$work"/wheel/*.whl | sed -E 's#.*/mrsentry-([^-]+)-.*#\1#')"
# uv's portable Python, never the host's (a Homebrew/distro build would raise the minimum OS version), and for
# this exact OS/CPU: a bare "3.12" can resolve to an installed Python of the other architecture under Rosetta
case "$os-$arch" in
  darwin-arm64) py=cpython-3.12-macos-aarch64-none;;
  darwin-amd64) py=cpython-3.12-macos-x86_64-none;;
  linux-arm64)  py=cpython-3.12-linux-aarch64-gnu;;
  linux-amd64)  py=cpython-3.12-linux-x86_64-gnu;;
  *)            py=3.12;;
esac
UV_PYTHON_PREFERENCE=only-managed uv venv -q --python "${MRSENTRY_BUILD_PYTHON:-$py}" "$work/venv"
# --no-build: only prebuilt wheels, so old-glibc hosts get dependency versions that ship compatible binaries
VIRTUAL_ENV="$work/venv" uv pip install -q --no-build "$work"/wheel/*.whl pyinstaller
"$work/venv/bin/pyinstaller" --onedir --name mrsentry --noconfirm --log-level ERROR \
  --distpath "$work/dist" --workpath "$work/build" --specpath "$work" \
  --collect-data mrsentry --collect-data litellm --collect-submodules litellm.llms \
  --hidden-import tiktoken_ext --hidden-import tiktoken_ext.openai_public \
  packaging/entry.py
launcher="$work/dist/mrsentry/mrsentry"
"$launcher" version >/dev/null
case "$os" in   # the file name promises an architecture: check the launcher really is that one
  darwin) got="$(file -b "$launcher")"
          case "$arch:$got" in arm64:*arm64*|amd64:*x86_64*) ;; *) echo "error: built '$got', expected $arch" >&2; exit 1;; esac;;
  linux)  got="$(od -An -tx1 -j18 -N1 "$launcher" | tr -d ' \n')"   # ELF e_machine
          case "$arch:$got" in amd64:3e|arm64:b7) ;; *) echo "error: built ELF machine 0x$got, expected $arch" >&2; exit 1;; esac;;
esac
name="mrsentry-$version-$os-$arch"
mkdir -p dist-bin
tar -C "$work/dist" -czf "dist-bin/$name.tar.gz" mrsentry
(cd dist-bin && { sha256sum "$name.tar.gz" 2>/dev/null || shasum -a 256 "$name.tar.gz"; } > "$name.tar.gz.sha256")
echo "built dist-bin/$name.tar.gz"
