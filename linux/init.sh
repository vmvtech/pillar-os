#!/bin/sh
# Pillar-OS PID 1 (/init) inside initramfs.cpio.xz
# Host launcher verifies manifest + cmdline on a private 0700 copy BEFORE booting kernel (RedTeam C1.1).
# /init enforces in-guest OS boundaries (RedTeam C5, C6, C7.4, R8):
# 1. Zero swap + core dumps disabled (`ulimit -c 0`, `suid_dumpable=0`)
# 2. Read-only SquashFS rootfs (`/dev/vda` -> `/mnt/ro`, `ro,nodev,nosuid`)
# 3. `ramfs` (non-swappable, `0700`, `1000:1000`) for decrypted active home; `tmpfs` (`noexec`) for `/tmp`
# 4. Outbound-only IPv4 via `udhcpc` + unreachable routes blocking `10.0.2.2`, `169.254.0.0/16`, `fec0::/10`
# 5. Cgroup v2 `/sys/fs/cgroup/pillar-lease` with delegated `cgroup.procs` so `uid 1000` runs isolated jobs
set -eu

export PATH=/bin:/sbin:/usr/bin:/usr/sbin
/bin/busybox --install -s /bin

mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys

# RedTeam C7.4: Disable swap and core dumps immediately at PID 1
swapoff -a 2>/dev/null || true
ulimit -c 0 2>/dev/null || true
echo "|/bin/false" > /proc/sys/kernel/core_pattern 2>/dev/null || true
echo 0 > /proc/sys/fs/suid_dumpable 2>/dev/null || true

echo "PILLAR_OS_BOOT kernel=$(uname -sr) arch=$(uname -m) boot_id=$(cat /proc/sys/kernel/random/boot_id)"

if [ -f /lib/modules.order.load ]; then
  while read -r mod; do
    [ -n "$mod" ] && insmod "$mod" 2>/dev/null || true
  done </lib/modules.order.load
fi

i=0
while [ ! -b /dev/vda ] && [ "$i" -lt 30 ]; do
  sleep 0.1
  i=$((i + 1))
done

mkdir -p /mnt/ro
mount -t squashfs -o ro,nodev,nosuid /dev/vda /mnt/ro

mount -t proc proc /mnt/ro/proc
mount -t sysfs sysfs /mnt/ro/sys
mount -t devtmpfs devtmpfs /mnt/ro/dev
mount -t tmpfs -o size=64m,nosuid,nodev,noexec,mode=1777 tmpfs /mnt/ro/tmp
mount -t tmpfs -o size=32m,nosuid,nodev,mode=0755 tmpfs /mnt/ro/run

# RedTeam C7.4: Active home working area uses `ramfs` (never swapped!) mode 0700 owned by uid 1000
mkdir -p /mnt/ro/run/pillar /mnt/ro/run/state
mount -t ramfs -o mode=0700 ramfs /mnt/ro/run/state

# RedTeam N4 & N5: Restore persistent A/B checksummed vault state from /dev/vdb and keep /dev/vdb 0600 root:root!
if [ -b /dev/vdb ]; then
  chown 0:0 /mnt/ro/dev/vdb 2>/dev/null || true
  chmod 0600 /mnt/ro/dev/vdb 2>/dev/null || true
  chroot /mnt/ro /usr/bin/node /opt/pillar-os/linux/vault-ab.mjs restore || echo restore-failed > /mnt/ro/run/state/.VAULT_DISK_CORRUPT
fi
if [ -b /dev/vdc ]; then
  mkdir -p /mnt/ro/run/boot-seed
  tar --no-same-owner --no-same-permissions -xf /dev/vdc -C /mnt/ro/run/boot-seed 2>/dev/null || true
  chown -h -R 1000:1000 /mnt/ro/run/boot-seed 2>/dev/null || true
  chmod 0700 /mnt/ro/run/boot-seed 2>/dev/null || true
  chmod 0600 /mnt/ro/run/boot-seed/* 2>/dev/null || true
fi

chown -h -R 1000:1000 /mnt/ro/run/pillar /mnt/ro/run/state
chmod 0700 /mnt/ro/run/pillar /mnt/ro/run/state

# RedTeam R8(b): Mount cgroup2 and delegate common-ancestor `cgroup.procs` + `pillar-lease` to uid 1000
if mount -t cgroup2 none /mnt/ro/sys/fs/cgroup 2>/dev/null; then
  echo "+cpu +memory +pids +io" > /mnt/ro/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || \
    echo "+cpu +memory +pids" > /mnt/ro/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
  mkdir -p /mnt/ro/sys/fs/cgroup/pillar-lease
  echo "+cpu +memory +pids +io" > /mnt/ro/sys/fs/cgroup/pillar-lease/cgroup.subtree_control 2>/dev/null || \
    echo "+cpu +memory +pids" > /mnt/ro/sys/fs/cgroup/pillar-lease/cgroup.subtree_control 2>/dev/null || true
  chown 1000:1000 /mnt/ro/sys/fs/cgroup/cgroup.procs 2>/dev/null || true
  chown -R 1000:1000 /mnt/ro/sys/fs/cgroup/pillar-lease 2>/dev/null || true
  echo "PILLAR_OS_CGROUP2 enforced=/sys/fs/cgroup/pillar-lease"
fi

# RedTeam R8(a) & V1 D10/D12: Configure outbound-only IPv4 via udhcpc script + block QEMU host & metadata routes
ip link set lo up
if [ -d /sys/class/net/eth0 ]; then
  ip link set eth0 up 2>/dev/null || true
  udhcpc -i eth0 -s /etc/udhcpc.script -n -q -t 3 >/dev/null 2>&1 || true
fi
ip route add unreachable 10.0.2.2/32 2>/dev/null || true
ip route add unreachable 10.0.2.3/32 2>/dev/null || true
for cidr in 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 198.18.0.0/15 192.0.0.0/24 \
            10.128.0.0/9 10.64.0.0/10 10.32.0.0/11 10.16.0.0/12 10.8.0.0/13 10.4.0.0/14 \
            10.2.0.0/15 10.1.0.0/16 10.0.0.0/23 10.0.3.0/24 10.0.4.0/22 10.0.8.0/21 \
            10.0.16.0/20 10.0.32.0/19 10.0.64.0/18 10.0.128.0/17; do
  ip route add unreachable "$cidr" 2>/dev/null || true
done
ip -6 route add unreachable fc00::/7 2>/dev/null || true
ip -6 route add unreachable fec0::/10 2>/dev/null || true
ip -6 route add unreachable fe80::/10 2>/dev/null || true
ip -6 route add unreachable ::ffff:10.0.2.2/128 2>/dev/null || true

hostname pillar-os
RO_CHECK="$(awk '$2=="/mnt/ro"{print $4}' /proc/mounts)"
echo "PILLAR_OS_ROOTFS fstype=squashfs opts=$RO_CHECK"

exec switch_root /mnt/ro /sbin/pillar-guest-entry
