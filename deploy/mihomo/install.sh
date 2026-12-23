#!/usr/bin/env bash
# Install the pinned Linux binary only. Never start a service or change routing.
set -euo pipefail
umask 022

if (( $# < 1 || $# > 2 )) || [[ $1 != /* || $1 == / ]]; then
    echo "Usage: bash install.sh /absolute/trusted/directory [local-release.gz]" >&2
    exit 2
fi

version=v1.19.35
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        arch=amd64
        sha=1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a
        ;;
    Linux-aarch64|Linux-arm64)
        arch=arm64
        sha=c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94
        ;;
    *)
        echo "Supported hosts: Linux amd64 and arm64" >&2
        exit 2
        ;;
esac

dest=$1
binary="$dest/mihomo-$version"
mkdir -p -- "$dest"
mode=$(stat -c %a -- "$dest")
if [[ -L $dest || ! -O $dest ]] || (( (8#$mode & 0022) != 0 )); then
    echo "Use a directory owned by the installer without group/other write access" >&2
    exit 1
fi
work=$(mktemp -d -- "$dest/.mihomo.XXXXXXXX")
trap 'rm -f -- "$work/archive.gz" "$work/mihomo"; rmdir -- "$work"' EXIT
if (( $# == 2 )); then
    cp -- "$2" "$work/archive.gz"
else
    curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --connect-timeout 10 --max-time 120 --retry 2 --output "$work/archive.gz" \
        "https://github.com/MetaCubeX/mihomo/releases/download/$version/mihomo-linux-$arch-$version.gz"
fi

printf '%s  archive.gz\n' "$sha" | (cd "$work" && sha256sum --check --status -) || {
    echo "Mihomo $version linux/$arch SHA-256 mismatch" >&2
    exit 1
}
gzip -dc -- "$work/archive.gz" > "$work/mihomo"
chmod 0755 "$work/mihomo"
if [[ -e $binary || -L $binary ]]; then
    if [[ -L $binary || ! -f $binary || ! -O $binary || $(stat -c %a -- "$binary") != 755 ]] ||
        ! cmp -s -- "$work/mihomo" "$binary"; then
        echo "Refusing to overwrite $binary" >&2
        exit 1
    fi
else
    ln -T -- "$work/mihomo" "$binary"
fi
printf '%s\n' "$binary"
