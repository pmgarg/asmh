#!/bin/sh
# Init (PID 1) of a verification microVM (S1.9.7). Written into the verification rootfs by asmh/verify/microvm.py;
# the kernel command line names it (init=/asmh-verify-init). Mounts the job drive, runs the guest agent once as root,
# then resets the VM (Firecracker has no power-off device). Results stay on the job drive for the host.
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs -o mode=1777,size=512m,nosuid,nodev tmp /tmp
mount -t ext4 -o nosuid,nodev /dev/vdb /workspace
/usr/bin/python3 -I -S /opt/asmh/verify_agent.py > /dev/console 2>&1
sync
umount /workspace 2>/dev/null
echo b > /proc/sysrq-trigger
