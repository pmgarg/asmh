#!/bin/sh
# Init (PID 1) of a verification microVM (S1.9.7). Written into the verification rootfs by asmh/verify/microvm.py;
# the kernel command line names it (init=/asmh-verify-init). Mounts the job drive, runs the guest agent once as root,
# then resets the VM (Firecracker has no power-off device). Results stay on the job drive for the host.
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
# a container has these, the kernel's own device file system does not (V-P1B-02): a script may print to /dev/stderr or read <(...)
ln -s /proc/self/fd /dev/fd; ln -s fd/0 /dev/stdin; ln -s fd/1 /dev/stdout; ln -s fd/2 /dev/stderr
mkdir -p /dev/pts /dev/shm
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts /dev/pts
mount -t tmpfs -o mode=1777,size=64m,nosuid,nodev,noexec shm /dev/shm
mount -t tmpfs -o mode=1777,size=512m,nosuid,nodev tmp /tmp
mount -t ext4 -o nosuid,nodev /dev/vdb /workspace
/usr/bin/python3 -I -S /opt/asmh/verify_agent.py > /dev/console 2>&1
sync
umount /workspace 2>/dev/null
echo b > /proc/sysrq-trigger
