#!/bin/sh
# Makes the reader's fixtures in directory $1, in a Linux environment with e2fsprogs (mke2fs,
# e2fsck, debugfs) and perl, as an ordinary user. Each image is kept as its non-zero 1 KiB
# blocks (<name>.blocks: "EXT4FIXT", the image's size as a little-endian u64, then for each
# non-zero block its index as a u32 and its 1024 bytes) with debugfs's listing of it
# (<name>.list, by list.sh). Times, the UUID and the hash seed are fixed; the contents are
# patterns, so the same e2fsprogs makes the same bytes.
set -eu
out=$(cd "$1" && pwd); here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
export E2FSPROGS_FAKE_TIME=1700000000
src=$w/src; mkdir -p "$src/many" "$src/d"
printf 'hi\n' > "$src/a"
ln "$src/a" "$src/hard"
# 120 long names of one inode: a directory of several blocks, which e2fsck -D indexes.
i=0; while [ $i -lt 120 ]; do ln "$src/a" "$src/many/a-name-long-enough-to-fill-blocks-$i"; i=$((i+1)); done
: > "$src/empty"
ln -s short "$src/fast"
ln -s "$(printf 'x%.0s' $(seq 1 200))" "$src/slow"
# A sparse file: one short record in every other block up to the eighth, then one at block 300
# (an extent tree of more than four extents; with block maps, an indirect and a double
# indirect block).
for b in 0 2 4 6 8 10 12 14 300; do printf 'block %s\n' $b | dd of="$src/sparse" bs=1024 seek=$b conv=notrunc 2>/dev/null; done
i=0; while [ $i -lt 300 ]; do printf 'line %04d of a file of a few blocks\n' $i; i=$((i+1)); done > "$src/d/blob"
mkfifo "$src/p"
find "$src" -exec touch -h -d '2023-11-14 22:13:20' {} +
printf one > "$w/v.one"; printf two > "$w/v.two"
head -c 3000 /dev/zero | tr '\0' y > "$w/v.huge"
head -c 200 /dev/zero | tr '\0' z > "$w/v.mid"
printf 'u:object_r:system_file:s0\0' > "$w/v.label"
make() { # name, size, then mke2fs's options
  n=$1; size=$2; shift 2
  mke2fs -q -F -U 0b7f1a3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b -E hash_seed=6f1e2d3c-4b5a-4968-8776-655443322110 \
    -d "$src" "$@" "$w/$n.img" "$size"
  e2fsck -fyD "$w/$n.img" >/dev/null 2>&1 || [ $? -le 1 ]
  for c in "ea_set -f $w/v.one /a user.small" "ea_set -f $w/v.two /a user.two" \
    "ea_set -f $w/v.label /a security.selinux" "ea_set -f $w/v.mid /empty user.mid" \
    "ea_set -f $w/v.huge /d/blob user.huge" "mknod null c 1 3" "sif null mode 020666" "mknod loop300 b 7 300" "sif loop300 mode 060660"; do
    debugfs -w -R "$c" "$w/$n.img" >/dev/null 2>&1 || true
  done
  sh "$here/list.sh" "$w/$n.img" > "$out/$n.list"
  perl -e 'open(my $f, "<:raw", $ARGV[0]) or die; my $size = -s $f; print "EXT4FIXT", pack("Q<", $size);
    my $i = 0; while (read($f, my $b, 1024)) { print pack("V", $i), $b if $b =~ /[^\0]/; $i++ }' \
    "$w/$n.img" > "$out/$n.blocks"
  echo "$n: $(wc -c < "$out/$n.blocks") bytes kept, $(wc -l < "$out/$n.list") inodes listed"
}
# 4 KiB blocks, metadata checksums, 64-bit descriptors, flexible groups, no journal (as
# Android's read-only images).
make csum4k 2M -t ext4 -b 4096 -I 256 -N 64 -O ^has_journal
# 1 KiB blocks, 128-byte inodes (no room for attributes in the inode), no checksums.
make plain1k 2M -t ext4 -b 1024 -I 128 -N 64 -O ^has_journal,^metadata_csum,^64bit,^flex_bg
# ext2's block maps.
make ext2 2M -t ext2 -b 1024 -I 256 -N 64
