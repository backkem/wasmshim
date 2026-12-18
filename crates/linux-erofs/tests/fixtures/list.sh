#!/bin/sh
# Lists an erofs image, one line per node reached from the root, from fsck.erofs's extraction
# (types, bytes, link targets) and dump.erofs (node numbers, modes, owners, links, times):
#   path nid type permissions uid gid links size mtime sha256 target
# type is d, f, l, p, c, b or s; a field that does not apply is "-". Sorted by path, bytewise.
set -u
img=$1
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fsck.erofs --extract="$t/x" --no-preserve "$img" >/dev/null || exit 1
(cd "$t/x" && find . -printf '%y %p\n') | while read -r ty p; do
  q=${p#.}; [ -z "$q" ] && q=/
  info=$(TZ=UTC dump.erofs --path="$q" "$img")
  f() { echo "$info" | sed -n "s/.*$1: *\\([0-9]*\\).*/\\1/p" | head -1; }
  perm=$(echo "$info" | sed -n 's/.*Access: *0*\([0-7]*\)\/.*/\1/p' | head -1)
  when=$(echo "$info" | sed -n 's/.*Timestamp: *\([0-9-]* [0-9:]*\).*/\1/p' | head -1)
  mt=$(TZ=UTC date -d "$when" +%s)
  sum=-; tgt=-
  case $ty in
    f) sum=$(sha256sum < "$t/x/$p" | cut -d' ' -f1) ;;
    l) tgt=$(readlink "$t/x/$p") ;;
  esac
  echo "$q $(f NID) $ty $perm $(f Uid) $(f Gid) $(f Links) $(f Size) $mt $sum $tgt"
done | LC_ALL=C sort
