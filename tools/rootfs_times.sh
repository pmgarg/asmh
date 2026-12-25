#!/bin/sh
# Set every time stamp of the files in an ext4 image to one fixed instant. `mkfs.ext4 -d` copies the source tree's times and a
# change time cannot be set on a tree, so two builds of one image differed in bytes: the digest a trial records of its rootfs
# (asmh.evals.trial_resume) changed at every dispatch and its continuation was refused. Usage: rootfs_times.sh IMAGE
set -eu
t=1765411200
export E2FSPROGS_FAKE_TIME="$t"
dumpe2fs "$1" 2>/dev/null | awk -v t="$t" '
  /^Inode count:/ { n = $3 }
  /^  Free inodes:/ { sub(/^  Free inodes: */, ""); m = split($0, r, /, */)
                      for (i = 1; i <= m; i++) if (r[i] != "") { k = split(r[i], e, "-"); for (j = e[1] + 0; j <= e[k] + 0; j++) free[j] = 1 } }
  END { split("atime ctime mtime crtime", f, " ")
        for (i = 1; i <= n; i++) if (!(i in free)) for (j = 1; j <= 4; j++) print "set_inode_field <" i "> " f[j] " @" t }' > "$1.times"
test -s "$1.times"
debugfs -w -f "$1.times" "$1" > /dev/null 2> "$1.times.err"
! grep -v "^debugfs " "$1.times.err"
rm -f "$1.times" "$1.times.err"
