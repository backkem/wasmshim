#!/bin/sh
# Lists an ext4 (or ext2) image by e2fsprogs' debugfs, one line per inode reached from the root:
#   path inode type permissions uid gid links size mtime sha256 target rdev attributes
# type is d, f, l, p, c, b or s; a field that does not apply is "-"; attributes are
# name=hex, sorted by name, joined by commas. The reader's tests print the same lines.
set -u
img=$1
t=$(mktemp -d)
d() { debugfs -R "$1" "$img" 2>/dev/null; }
walk() {
  local p i st mode uid gid links size ty sum tgt rdev xa n v mt
  p=$1; i=$2
  st=$(d "stat <$i>")
  mode=$(echo "$st" | sed -n 's/.*Mode: *\([0-7]*\).*/\1/p' | head -1)
  uid=$(echo "$st" | sed -n 's/.*User: *\([0-9]*\).*/\1/p' | head -1)
  gid=$(echo "$st" | sed -n 's/.*Group: *\([0-9]*\).*/\1/p' | head -1)
  links=$(echo "$st" | sed -n 's/.*Links: *\([0-9]*\).*/\1/p' | head -1)
  size=$(echo "$st" | sed -n 's/.*Size: *\([0-9]*\).*/\1/p' | head -1)
  ty=$(echo "$st" | sed -n 's/.*Type: *\([a-zA-Z]*\).*/\1/p' | head -1)
  mt=$(echo "$st" | sed -n 's/^ *mtime: *0x\([0-9a-f]*\).*/\1/p' | head -1)
  mt=$(printf %d "0x$mt")
  sum=-; tgt=-; rdev=-
  case $ty in
    regular) d "dump <$i> $t/f" >/dev/null; sum=$(sha256sum < "$t/f" | cut -d' ' -f1); rm -f "$t/f"; ty=f ;;
    symlink)
      tgt=$(echo "$st" | sed -n 's/.*Fast link dest: "\(.*\)"/\1/p')
      if [ -z "$tgt" ]; then d "dump <$i> $t/f" >/dev/null; tgt=$(cat "$t/f"); rm -f "$t/f"; fi
      ty=l ;;
    directory) ty=d ;;
    FIFO) ty=p ;;
    socket) ty=s ;;
    character|block)
      [ "$ty" = character ] && ty=c || ty=b
      rdev=$(echo "$st" | sed -n 's/.*Device major\/minor number: *0*\([0-9][0-9]*\):0*\([0-9][0-9]*\) .*/\1:\2/p' | head -1) ;;
  esac
  xa=""
  for n in $(d "ea_list <$i>" | sed -n 's/^  \([^ =]*\) .*/\1/p' | sort); do
    debugfs -R "ea_get -f $t/v <$i> $n" "$img" >/dev/null 2>&1
    v=$(od -An -tx1 -v "$t/v" | tr -d ' \n'); rm -f "$t/v"
    xa="$xa${xa:+,}$n=$v"
  done
  [ -z "$xa" ] && xa=-
  echo "$p $i $ty $(printf %o $((0$mode & 07777))) $uid $gid $links $size $mt $sum $tgt $rdev $xa"
  if [ "$ty" = d ]; then
    d "ls -p <$i>" | while IFS=/ read -r _ ci _ _ _ name _; do
      { [ -z "$ci" ] || [ -z "$name" ] || [ "$name" = . ] || [ "$name" = .. ]; } && continue
      if [ "$p" = / ]; then walk "/$name" "$ci"; else walk "$p/$name" "$ci"; fi
    done
  fi
}
walk / 2 | LC_ALL=C sort
rm -rf "$t"
