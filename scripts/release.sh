#!/bin/sh
set -eu

fail() { printf '%s\n' "$1" >&2; exit 1; }
[ "$#" -eq 2 ] && [ -n "$1" ] && [ -n "$2" ] || fail 'Usage: sh scripts/release.sh REF NEW_OUTPUT_DIR'

export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1 GIT_ALLOW_PROTOCOL=''
floor=97b92553176c4266888e6fa5d2baf1f6251236c1
revision=$(git rev-parse --verify --end-of-options "$1^{commit}")
git merge-base --is-ancestor "$floor" "$revision" || fail 'Revision is outside the two-place release history.'
git diff-tree -r --quiet --no-ext-diff --no-renames "$floor" "$revision" -- checker/protocol.py skills/backend/db/migrations || fail 'Checker protocol or migrations differ from the qualified release.'

case $2 in
    /*) dest=$2 ;;
    *) dest=./$2 ;;
esac
while [ "$dest" != / ] && [ "${dest%/}" != "$dest" ]; do dest=${dest%/}; done
[ ! -e "$dest" ] && [ ! -L "$dest" ] || fail 'Output already exists.'
stage=$(mktemp -d -- "${dest%/*}/.release.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

for part in skills checker; do
    git archive --format=tar.gz -o "$stage/$part.tar.gz" "$revision" -- "$part/"
done
printf '%s\n' "$revision" > "$stage/REVISION"
(cd -- "$stage" && sha256sum REVISION skills.tar.gz checker.tar.gz > SHA256SUMS)
mv -nT -- "$stage" "$dest"
[ ! -d "$stage" ] || fail 'Output already exists.'
