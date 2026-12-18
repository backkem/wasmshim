#!/bin/sh
# Makes the reader's fixtures in directory $1, in a Linux environment with erofs-utils
# (mkfs.erofs with --file-contexts, fsck.erofs, dump.erofs), perl, GNU find and sha256sum, as
# an ordinary user. Each image is kept whole (<name>.img) with a listing of its tree
# (<name>.list: list.sh's lines, from fsck.erofs's extraction and dump.erofs, each with the
# SELinux label the contexts below give its path as a last field). Times are fixed and the
# contents are patterns, so the same erofs-utils makes the same bytes.
set -eu
out=$(cd "$1" && pwd); here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
src=$w/src; mkdir -p "$src/many" "$src/d/e"
printf 'hi\n' > "$src/a"
: > "$src/empty"
# 4095 bytes: one block less one, kept after the inode when the layout allows (inline).
perl -e 'print "t" x 4095' > "$src/tail"
# 34 KiB of lines: compressible, several physical clusters.
perl -e 'printf "line %05d of a file of a few blocks, %s\n", $_, "x" x ($_ % 37) for 0..600' > "$src/d/blob"
# 20 KiB of xorshift bytes: not compressible, stored plainly.
perl -e '$x = 2463534242; for (1..20480) { $x ^= ($x << 13) & 0xffffffff; $x ^= $x >> 17; $x ^= ($x << 5) & 0xffffffff; print chr($x & 255) }' > "$src/d/e/noise"
# 9000 bytes of noise then text: plain clusters and compressed ones in one file.
{ head -c 9000 "$src/d/e/noise"; head -c 12000 "$src/d/blob"; } > "$src/d/mixed"
# A directory of several blocks.
i=0; while [ $i -lt 150 ]; do printf '%s\n' "$i" > "$src/many/a-name-long-enough-to-fill-blocks-$i"; i=$((i+1)); done
ln -s short "$src/fast"
ln -s "$(perl -e 'print "x" x 300')" "$src/slow"
mkfifo "$src/p"
printf '/.*  u:object_r:system_file:s0\n/d(/.*)?  u:object_r:blob_file:s0\n/a  u:object_r:a_file:s0\n' > "$w/contexts"
make() { # name, then mkfs.erofs's options
  n=$1; shift
  mkfs.erofs -T 1700000000 --all-root -U 0b7f1a3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b \
    --file-contexts="$w/contexts" "$@" "$out/$n.img" "$src" >/dev/null
  # mkfs.erofs writes each label without a NUL (as its images' bytes show).
  sh "$here/list.sh" "$out/$n.img" | awk '{ l = "system_file"
    if ($1 == "/a") l = "a_file"; else if ($1 == "/d" || index($1, "/d/") == 1) l = "blob_file"
    print $0, "u:object_r:" l ":s0" }' > "$out/$n.list"
  echo "$n: $(wc -c < "$out/$n.img") bytes, $(wc -l < "$out/$n.list") nodes listed"
}
# Plain and inline data, compact inodes.
make plain
# Extended inodes.
make extended -Eforce-inode-extended
# LZ4 with compact indexes and 0padding, clusters of a block.
make lz4 -zlz4
# LZ4HC with big physical clusters (16 KiB).
make lz4big -zlz4hc -C16384
# Full (legacy) indexes.
make lz4full -zlz4 -Elegacy-compress
# Tail-packed compressed data, which the reader refuses: the image alone.
mkfs.erofs -T 1700000000 --all-root -zlz4 -Eztailpacking "$out/ztail.img" "$src" >/dev/null
echo "ztail: $(wc -c < "$out/ztail.img") bytes"
