#!/bin/sh
# mrsentry installer for Debian/Ubuntu, Amazon Linux 2 / 2023, RHEL-likes and macOS.
#
#   git clone <your mrsentry repo> && sh mrsentry/install.sh          # installs that checkout
#   curl -fsSL https://mrsentry.devops-monk.com/install.sh | MRSENTRY_REPO=<git url> sh
#   MRSENTRY_BINARY=<url or path of mrsentry-<v>-linux-amd64.tar.gz> sh install.sh   # prebuilt, no Python
#
# Environment:
#   MRSENTRY_BINARY       prebuilt bundle (.tar.gz from packaging/build-binary.sh) to install instead of building:
#                         a URL or path; {os} and {arch} are replaced, e.g. ...-{os}-{arch}.tar.gz. Its checksum
#                         comes from MRSENTRY_SHA256 or <url>.sha256 when that exists.
#   MRSENTRY_BINARY_HEADER  HTTP header for a private download, e.g. "PRIVATE-TOKEN: $TOKEN" or
#                         "JOB-TOKEN: $CI_JOB_TOKEN" for the GitLab package registry (never printed)
#   MRSENTRY_LIB_DIR      where the bundle is unpacked (default /opt/mrsentry as root, else ~/.local/share/mrsentry)
#   MRSENTRY_REPO         git repository to install from when not run from a clone
#                         (https or ssh://git@host/group/mrsentry.git; uses your normal git credentials)
#   MRSENTRY_VERSION      tag or branch to install from MRSENTRY_REPO, e.g. v0.1.0 (default: its default branch)
#   MRSENTRY_SOURCE       anything uv can install instead: a source directory, a wheel URL/path, or a
#                         requirement such as "mrsentry==0.1.0" with MRSENTRY_INDEX_URL.
#   MRSENTRY_INDEX_URL    extra package index (Nexus/Artifactory/GitLab PyPI registry)
#   MRSENTRY_SHA256       expected sha256 when MRSENTRY_SOURCE is a wheel URL/path (verified before install)
#   MRSENTRY_EXTRAS       pip extras, e.g. "treesitter"
#   MRSENTRY_PYTHON       Python version uv should use/provision (default 3.12; AL2 ships 3.7, AL2023 3.9)
#   MRSENTRY_INSTALL_DIR  where the `mrsentry` command is linked (default /usr/local/bin as root, else ~/.local/bin)
set -eu

VERSION="${MRSENTRY_VERSION:-}"
REPO="${MRSENTRY_REPO:-https://github.com/devops-monk/mrsentry.git}"
PY="${MRSENTRY_PYTHON:-3.12}"
EXTRAS="${MRSENTRY_EXTRAS:-}"
if [ "$(id -u)" = "0" ]; then BIN_DIR="${MRSENTRY_INSTALL_DIR:-/usr/local/bin}"; else BIN_DIR="${MRSENTRY_INSTALL_DIR:-$HOME/.local/bin}"; fi
here="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
case "$0" in
  *install.sh) [ -z "${MRSENTRY_SOURCE:-}" ] && [ -f "$here/pyproject.toml" ] \
               && grep -q '^name = "mrsentry"' "$here/pyproject.toml" && MRSENTRY_SOURCE="$here";;   # run from a clone
esac
SOURCE="${MRSENTRY_SOURCE:-git+$REPO${VERSION:+@$VERSION}}"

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
fetch() {
  if [ -n "${MRSENTRY_BINARY_HEADER:-}" ]; then
    if have curl; then curl -fsSL -H "$MRSENTRY_BINARY_HEADER" -o "$2" "$1"; else wget -q --header="$MRSENTRY_BINARY_HEADER" -O "$2" "$1"; fi
  elif have curl; then curl -fsSL -o "$2" "$1"; else wget -qO "$2" "$1"; fi
}
sha256() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | awk '{print $1}'; }

# Prebuilt bundle: unpack it and link the command. No git, Python or uv needed.
if [ -n "${MRSENTRY_BINARY:-}" ]; then
  if [ "$(id -u)" = "0" ]; then LIB_DIR="${MRSENTRY_LIB_DIR:-/opt/mrsentry}"; else LIB_DIR="${MRSENTRY_LIB_DIR:-$HOME/.local/share/mrsentry}"; fi
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "$(uname -m)" in x86_64|amd64) arch=amd64;; aarch64|arm64) arch=arm64;; *) arch="$(uname -m)";; esac
  src="$(echo "$MRSENTRY_BINARY" | sed "s/{os}/$os/g; s/{arch}/$arch/g")"
  have tar || pkg_install tar gzip
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  want="${MRSENTRY_SHA256:-}"
  case "$src" in
    http*://*) say "downloading $src"; fetch "$src" "$tmp/b.tgz" || die "download failed: $src"
               [ -n "$want" ] || { fetch "$src.sha256" "$tmp/sum" 2>/dev/null && want="$(awk '{print $1}' "$tmp/sum")"; } || true;;
    *) for f in $src; do src="$f"; done   # a local path may be a glob such as dist-bin/mrsentry-*-{os}-{arch}.tar.gz
       [ -f "$src" ] || die "no such file: $src"; cp "$src" "$tmp/b.tgz"
       [ -n "$want" ] || [ ! -f "$src.sha256" ] || want="$(awk '{print $1}' "$src.sha256")";;
  esac
  if [ -n "$want" ]; then
    [ "$(sha256 "$tmp/b.tgz")" = "$want" ] || die "checksum mismatch for $src"
    say "checksum verified"
  else say "no checksum given (MRSENTRY_SHA256 or $src.sha256); skipping verification"; fi
  mkdir -p "$tmp/x" "$BIN_DIR" "$(dirname "$LIB_DIR")"
  tar -xzf "$tmp/b.tgz" -C "$tmp/x"
  [ -x "$tmp/x/mrsentry/mrsentry" ] || die "$src is not a mrsentry bundle"
  "$tmp/x/mrsentry/mrsentry" version >/dev/null 2>&1 || die "this bundle does not run here ($os/$arch); pick the matching file"
  if [ -e "$LIB_DIR" ]; then   # only ever replace an earlier bundle, never some other directory
    [ -x "$LIB_DIR/mrsentry" ] && [ -d "$LIB_DIR/_internal" ] || die "$LIB_DIR exists and is not a mrsentry bundle"
    rm -rf "$LIB_DIR"
  fi
  mv "$tmp/x/mrsentry" "$LIB_DIR"
  ln -sf "$LIB_DIR/mrsentry" "$BIN_DIR/mrsentry"
  say "installed $("$BIN_DIR/mrsentry" version) -> $BIN_DIR/mrsentry (bundle in $LIB_DIR)"
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *) say "add $BIN_DIR to PATH";; esac
  say "next: mrsentry doctor"
  exit 0
fi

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
      case "$src" in git+*)
        url="${src#git+}"; ref=""
        case "${url##*/}" in *@*) ref="${url##*@}"; url="${url%@*}";; esac   # @ref only after the last /
        if [ -n "$ref" ]; then git clone -q --depth 1 --branch "$ref" "$url" "$wdir/src"
        else git clone -q --depth 1 "$url" "$wdir/src"; fi
        src="$wdir/src";;
      esac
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
