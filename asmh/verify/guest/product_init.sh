#!/bin/sh
# Init (PID 1) of a product-validation microVM. Written into its rootfs by asmh/verify/product_vm.py; the kernel command line names
# it. The root is read-only: everything written goes to memory or to the scratch drive (/dev/vdc). /dev/vdb is the session's image
# store, or in the one VM that makes this store the saved images (read by the agent as a plain device).
export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
# a container has these, the kernel's own device file system does not (V-P1B-02): a script may print to /dev/stderr or read <(...)
ln -s /proc/self/fd /dev/fd; ln -s fd/0 /dev/stdin; ln -s fd/1 /dev/stdout; ln -s fd/2 /dev/stderr
mkdir -p /dev/pts /dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts /dev/pts
mount -t tmpfs -o mode=1777,nosuid,nodev shm /dev/shm
mount -t tmpfs -o mode=0755,nosuid,nodev run /run
mount -t tmpfs -o mode=1777,nosuid,nodev tmp /tmp
mount -t cgroup2 cgroup2 /sys/fs/cgroup
mount -t ext4 -o nosuid,nodev /dev/vdc /asmh/scratch || echo "asmh: no scratch drive"
case " $(cat /proc/cmdline) " in
  *" asmh.mode=prepare "*) mode=prepare; mount -t ext4 -o nosuid,nodev /dev/vdd /asmh/base ;;
  *) mode=session; mount -t ext4 -o ro,nosuid,nodev /dev/vdb /asmh/base ;;
esac
ifconfig lo 127.0.0.1 up
exec /usr/local/bin/docker-init -- /usr/local/bin/python3 -I -S /opt/asmh/product_agent.py "$mode"
