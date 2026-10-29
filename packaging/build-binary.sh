#!/bin/sh
# Build the standalone mrsentry bundle (a folder with the `mrsentry` launcher, like the AWS CLI v2) for this
# OS/arch into dist-bin/mrsentry-<version>-<os>-<arch>.tar.gz plus a .sha256 file. Needs uv; nothing else.
# Run on the oldest glibc you support: built on Amazon Linux 2 (2.26) it also runs on newer distros.
#   sh packaging/build-binary.sh
#   docker run --rm -v "$PWD:/src" -w /src amazonlinux:2 sh packaging/build-binary.sh
#   arch -x86_64 env MRSENTRY_BUILD_PYTHON=cpython-3.12-macos-x86_64-none sh packaging/build-binary.sh   # Intel Mac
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
# uv's portable Python, never the host's: a Homebrew/distro build would raise the minimum OS version
UV_PYTHON_PREFERENCE=only-managed uv venv -q --python "${MRSENTRY_BUILD_PYTHON:-3.12}" "$work/venv"
# --no-build: only prebuilt wheels, so old-glibc hosts get dependency versions that ship compatible binaries
VIRTUAL_ENV="$work/venv" uv pip install -q --no-build "$work"/wheel/*.whl pyinstaller
"$work/venv/bin/pyinstaller" --onedir --name mrsentry --noconfirm --log-level ERROR \
  --distpath "$work/dist" --workpath "$work/build" --specpath "$work" \
  --collect-data mrsentry --collect-data litellm --collect-submodules litellm.llms \
  --hidden-import tiktoken_ext --hidden-import tiktoken_ext.openai_public \
  packaging/entry.py
"$work/dist/mrsentry/mrsentry" version >/dev/null
name="mrsentry-$version-$os-$arch"
mkdir -p dist-bin
tar -C "$work/dist" -czf "dist-bin/$name.tar.gz" mrsentry
(cd dist-bin && { sha256sum "$name.tar.gz" 2>/dev/null || shasum -a 256 "$name.tar.gz"; } > "$name.tar.gz.sha256")
echo "built dist-bin/$name.tar.gz"
