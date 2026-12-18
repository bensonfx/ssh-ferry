#!/usr/bin/env bash
# Keep local and CI builds on the same Makefile and linker flags.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
    cat <<'HELP'
Usage: ./make.bash [build|install|release|test|race|openssh-test|bench|clean]

  ./make.bash                 Build ./ssh-ferry for this machine
  ./make.bash install         Check and install in ~/.local/bin (override BINDIR)
  ./make.bash release         Build four binaries, archives, guides and checksums in dist/
  VERSION=v0.2.0 ./make.bash  Override the version (default: dev)
HELP
}

if (( $# > 1 )); then
    usage >&2
    exit 2
fi

case "${1:-build}" in
    build|all) target=all ;;
    install|release) target=$1 ;;
    test|race|openssh-test|bench|clean) target=$1 ;;
    -h|--help|help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac

if [[ ! ${VERSION:-dev} =~ ^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$ ]]; then
    echo 'Invalid VERSION' >&2
    exit 2
fi

if [[ $target == release ]]; then
    exec make -j2 release
fi
exec make "$target"
