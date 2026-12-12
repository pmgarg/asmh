#!/bin/sh
# Guest init (PID 1) of a benchmark trial VM. Mounts the writable workspace drive, runs the job the host placed in
# /workspace/.asmh/job (as the unprivileged agent user, with the environment file the host wrote and checked), then
# powers off. Results stay on the workspace drive; the host reads them after the VM has exited.
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs -o mode=1777,size=512m tmp /tmp
mount -t ext4 /dev/vdb /workspace           # mount point is baked into the read-only rootfs
mkdir -p /workspace/.asmh/out
chown -R 10001:10001 /workspace
if [ -x /workspace/.asmh/job ]; then
  env -i $(cat /workspace/.asmh/env 2>/dev/null) PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    timeout "$(cat /workspace/.asmh/timeout 2>/dev/null || echo 3600)" \
    setpriv --reuid=10001 --regid=10001 --init-groups --no-new-privs /workspace/.asmh/job \
    > /workspace/.asmh/out/stdout 2> /workspace/.asmh/out/stderr
  echo $? > /workspace/.asmh/out/exit_code
else
  echo "no job" > /workspace/.asmh/out/stderr; echo 127 > /workspace/.asmh/out/exit_code
fi
sync
umount /workspace
# Firecracker has no power-off device: a guest reboot (reboot=k, keyboard-controller reset) is what ends the VM.
echo b > /proc/sysrq-trigger
