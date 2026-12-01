#!/bin/bash
# Runs INSIDE the pinned trixie arm64 container (needs network for apt).
# Usage: make-initramfs.sh /out   with /bin-in (release binaries) and /fx-in (fixtures) mounted.
# Produces /out/vmlinuz (Debian arm64 kernel) and /out/initrd.gz (busybox + sshsig + libs + /init).
# Shell because it only assembles files for QEMU; there is no Rust-native way to do it.
set -eu
out=$1
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends busybox-static cpio gzip >/dev/null
kpkg=$(apt-cache depends linux-image-arm64 | awk '/Depends: linux-image-/{print $2; exit}')
cd /tmp && apt-get download "$kpkg" >/dev/null
dpkg-deb -x "$kpkg"_*.deb /tmp/kern
cp /tmp/kern/boot/vmlinuz-* "$out/vmlinuz"
r=/tmp/rootfs
mkdir -p $r/bin $r/proc $r/sys $r/dev $r/fx $r/lib
cp /bin/busybox $r/bin/busybox
for a in sh mount echo cat uname poweroff sleep ls free; do ln -s busybox $r/bin/$a; done
cp /bin-in/sshsig $r/bin/sshsig
cp /fx-in/e5.* $r/fx/
# copy the shared libraries the binary needs (and the dynamic loader) from this Debian image
for l in $(ldd /bin-in/sshsig | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}'); do
  mkdir -p "$r$(dirname "$l")"
  cp -L "$l" "$r$l"
done
cat >$r/init <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
echo "ARCADE-QEMU: booted $(uname -srm)"
free | head -n 2
if /bin/sshsig verify --pubkey /fx/e5.pub --msg /fx/e5.msg /fx/e5.sig; then
  echo "ARCADE-QEMU-SMOKE-OK"
else
  echo "ARCADE-QEMU-SMOKE-FAIL"
fi
poweroff -f
INIT
chmod +x $r/init
(cd $r && find . | cpio -o -H newc --quiet | gzip -9) >"$out/initrd.gz"
ls -l "$out"
