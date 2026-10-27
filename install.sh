#!/bin/sh
# mrsentry installer for Debian/Ubuntu, Amazon Linux 2 / 2023, RHEL-likes and macOS.
#
#   curl -fsSL https://raw.githubusercontent.com/devops-monk/mrsentry/main/install.sh | sh
#
# Environment:
#   MRSENTRY_VERSION      git ref / package version to install (default: main for git source)
#   MRSENTRY_SOURCE       pip requirement to install. Default: git+https://github.com/devops-monk/mrsentry.git@$VERSION
#                         e.g. "mrsentry==0.1.0" with MRSENTRY_INDEX_URL for an internal PyPI / GitLab registry,
#                         or a wheel URL/path.
#   MRSENTRY_INDEX_URL    extra package index (Nexus/Artifactory/GitLab PyPI registry)
#   MRSENTRY_SHA256       expected sha256 when MRSENTRY_SOURCE is a wheel URL/path (verified before install)
#   MRSENTRY_EXTRAS       pip extras, e.g. "treesitter"
#   MRSENTRY_PYTHON       Python version uv should use/provision (default 3.12; AL2 ships 3.7, AL2023 3.9)
#   MRSENTRY_INSTALL_DIR  where the `mrsentry` command is linked (default /usr/local/bin as root, else ~/.local/bin)
set -eu

VERSION="${MRSENTRY_VERSION:-main}"
PY="${MRSENTRY_PYTHON:-3.12}"
EXTRAS="${MRSENTRY_EXTRAS:-}"
if [ "$(id -u)" = "0" ]; then BIN_DIR="${MRSENTRY_INSTALL_DIR:-/usr/local/bin}"; else BIN_DIR="${MRSENTRY_INSTALL_DIR:-$HOME/.local/bin}"; fi
SOURCE="${MRSENTRY_SOURCE:-git+https://github.com/devops-monk/mrsentry.git@${VERSION}}"

say() { printf '\033[1;34m[mrsentry]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[mrsentry] error:\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

pkg_install() {
  [ "$(id -u)" = "0" ] || { say "not root: please install $* manually"; return 0; }
  if have apt-get; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif have dnf; then dnf install -y -q "$@"
  elif have yum; then yum install -y -q "$@"
  elif have apk; then apk add --no-cache "$@"
  else say "unknown package manager; install $* manually"; fi
}

# 1. prerequisites
need=""
have git || need="$need git"
have curl || have wget || need="$need curl"
have tar || need="$need tar"
case "$SOURCE" in *.whl|*.tar.gz) ;; *) have gzip || need="$need gzip";; esac
[ -n "$need" ] && { say "installing prerequisites:$need"; pkg_install $need; }
have git || die "git is required"

# 2. uv (manages an isolated Python, so the distro Python version does not matter)
if ! have uv; then
  say "installing uv"
  export UV_INSTALL_DIR="${UV_INSTALL_DIR:-$BIN_DIR}" UV_NO_MODIFY_PATH=1
  mkdir -p "$UV_INSTALL_DIR"
  if have curl; then curl -fsSL https://astral.sh/uv/install.sh | sh >/dev/null
  else wget -qO- https://astral.sh/uv/install.sh | sh >/dev/null; fi
  PATH="$UV_INSTALL_DIR:$PATH"; export PATH
fi
have uv || die "uv installation failed"

# 3. optional integrity check for wheel sources
if [ -n "${MRSENTRY_SHA256:-}" ]; then
  case "$SOURCE" in
    http*://*) tmp="$(mktemp -d)"; whl="$tmp/$(basename "$SOURCE")"; curl -fsSL -o "$whl" "$SOURCE"; SOURCE="$whl";;
  esac
  [ -f "$SOURCE" ] || die "MRSENTRY_SHA256 set but $SOURCE is not a file/URL"
  actual="$( (sha256sum "$SOURCE" 2>/dev/null || shasum -a 256 "$SOURCE") | awk '{print $1}')"
  [ "$actual" = "$MRSENTRY_SHA256" ] || die "checksum mismatch for $SOURCE: $actual"
  say "checksum verified"
fi

# 4. install as an isolated tool
spec="$SOURCE"
if [ -n "$EXTRAS" ]; then
  case "$SOURCE" in git+*|http*|/*|./*) spec="mrsentry[$EXTRAS] @ $SOURCE";; *) spec="$(echo "$SOURCE" | sed "s/^mrsentry/mrsentry[$EXTRAS]/")";; esac
fi
say "installing $spec (python $PY)"
export UV_TOOL_BIN_DIR="$BIN_DIR"
mkdir -p "$BIN_DIR"
set -- --force --python "$PY"
[ -n "${MRSENTRY_INDEX_URL:-}" ] && set -- "$@" --extra-index-url "$MRSENTRY_INDEX_URL"
# Old glibc (Amazon Linux 2 = 2.26): the newest wheels of some native deps (tiktoken, hf-xet, ...) need glibc 2.28.
# Build only mrsentry's own wheel, then resolve dependencies with --no-build so uv picks the newest versions that
# ship compatible (manylinux2014) wheels instead of trying to compile Rust/C from source.
glibc="$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+$' || true)"
if [ -n "$glibc" ] && [ "$(printf '%s\n2.28\n' "$glibc" | sort -V | head -1)" != "2.28" ]; then
  say "glibc $glibc detected: installing binary wheels only"
  case "$SOURCE" in
    *.whl) wheel="$SOURCE";;
    git+*|/*|./*|http*://*.tar.gz)
      wdir="$(mktemp -d)"
      src="$SOURCE"
      case "$src" in git+*) src="${src#git+}"; git clone -q --depth 1 --branch "${src##*@}" "${src%@*}" "$wdir/src" \
                              || git clone -q "${src%@*}" "$wdir/src"; src="$wdir/src";; esac
      uv build -q --wheel --python "$PY" -o "$wdir/dist" "$src"
      wheel="$(ls "$wdir"/dist/*.whl | head -1)";;
    *) wheel="";;
  esac
  if [ -n "$wheel" ]; then
    spec="$wheel"
    [ -n "$EXTRAS" ] && spec="mrsentry[$EXTRAS] @ file://$wheel"
  fi
  set -- "$@" --no-build
fi
uv tool install "$@" "$spec"

"$BIN_DIR/mrsentry" version >/dev/null 2>&1 || die "mrsentry did not install correctly"
say "installed $("$BIN_DIR/mrsentry" version) -> $BIN_DIR/mrsentry"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) say "add $BIN_DIR to PATH";; esac
say "next: mrsentry doctor"
