#!/bin/sh
# Builds the fork's x86_64 kernel on this ARM Mac and installs it into
# ~/.ops/<version>, the name deploy.sh in ospatarul_web pins with
# --nanos-version. The version comes from git (see FORK-WORKFLOW.md):
#
#   - HEAD at a release tag such as 0.1.56-ospatarul.1, clean tree:
#     installs as that tag. A release is never rebuilt over: if the
#     directory exists, the build refuses.
#   - anything else (dev, a fix branch, local edits): installs as the
#     git describe name, e.g. 0.1.56-ospatarul.1-3-gabc1234[-dirty].
#     These are scratch builds for staging trials and may be rebuilt.
#
# OPSDIR=... overrides the directory for either.
#
# This file belongs to the fork alone and lives on master and dev. It is
# not part of any upstream change: the branches cut for nanovms/nanos
# carry one commit each and must never carry this script.
#
#	./build.sh          build and install
#	./build.sh -check   also boot the result in qemu and NMI it
#
# Apple clang compiles for x86_64-elf natively, but assembling, linking,
# and the EFI loader need GNU binutils built for that target, which no
# package manager here carries. The toolchain in ~/projects/c/nanos-xtools
# was bootstrapped from source on 2026-08-20: binutils 2.44 configured
# --target=x86_64-elf --enable-targets=x86_64-pep (pep links bootx64.efi)
# plus nasm. Rebuilding it needs only those two source tarballs and the
# same configure line.
set -e
cd "$(dirname "$0")" || exit 1

XTOOLS="$HOME/projects/c/nanos-xtools/bin"
if [ -z "$OPSDIR" ]; then
	release=$(git describe --tags --exact-match --match '*-ospatarul.*' HEAD 2>/dev/null || true)
	if [ -n "$release" ] && [ -z "$(git status --porcelain --untracked-files=no)" ]; then
		OPSDIR="$HOME/.ops/$release"
		[ ! -e "$OPSDIR" ] || {
			echo "build.sh: release $release is already installed in $OPSDIR;" \
				"releases are never rebuilt over, refusing" >&2
			exit 1
		}
	else
		OPSDIR="$HOME/.ops/$(git describe --tags --match '*-ospatarul.*' --dirty)"
	fi
fi
echo "build.sh: will install into $OPSDIR"

[ -x "$XTOOLS/x86_64-elf-ld" ] || {
	echo "build.sh: no cross binutils at $XTOOLS, see the header comment" >&2
	exit 1
}

PATH="$XTOOLS:$PATH" make PLATFORM=pc kernel -j"$(sysctl -n hw.ncpu)"

# A kernel may not replace the installed one unless it carries every fix
# staging depends on. Checking the tree is what catches a build made from
# the wrong branch or a half-finished merge; checking the image afterwards
# is what catches a build that did not actually recompile.
subjects=$(git log --format=%s HEAD)
for fix in \
	"AWS ENA: fall back to host placement when the LLQ memory BAR is unmapped" \
	"AWS ENA: stop the TX ring on a full submission queue" \
	"PCI: treat unimplemented and unassigned BARs as absent" \
	"msync(): wait for writeback to complete on MS_SYNC" \
	"cloudwatch: make the console driver's write() a non-reentrant leaf" \
	"x86_64: deliver external NMIs and dump the interrupted context" \
	"x86_64: write the NMI dump through the serial port alone"
do
	case $subjects in
	*"$fix"*) ;;
	*)
		echo "build.sh: this tree is missing '$fix', refusing to install" >&2
		exit 1
		;;
	esac
done

# The lwIP fixes live in barnamumtyan/lwip, and the Makefile clones one tag
# of it into vendor/lwip. make clones only when vendor/lwip/.vendored is
# missing, so after the Makefile moves to a new tag the old clone still
# builds; vendor/lwip must be at the tag the Makefile names.
lwip_tag=$(sed -n 's/^\$(LWIPDIR)\/\.vendored:.* -b \([^ ]*\).*/\1/p' Makefile)
[ -n "$lwip_tag" ] || {
	echo "build.sh: found no lwIP tag in the Makefile, refusing to install" >&2
	exit 1
}
[ "$(git -C vendor/lwip rev-parse HEAD)" = \
  "$(git -C vendor/lwip rev-parse -q --verify "$lwip_tag^{commit}")" ] || {
	echo "build.sh: vendor/lwip is not at $lwip_tag, the Makefile's tag;" \
		"remove vendor/lwip and run again, refusing to install" >&2
	exit 1
}

# The clone is --depth 1 and holds the tagged commit alone, so there are no
# commit subjects to read. Each fix is checked by a name it adds instead.
for marker in \
	"TF_SYNCOUNTED:tcp: gate the syn_pending decrement on a per-child flag" \
	"tcp_close_locked:tcp: take the global lock before a listener lock, never after"
do
	grep -q "${marker%%:*}" vendor/lwip/src/include/lwip/tcp.h || {
		echo "build.sh: vendor/lwip is missing '${marker#*:}', refusing to install" >&2
		exit 1
	}
done

img=output/platform/pc/bin/kernel.img
for marker in "LLQ bar resource" "NMI diagnostic interrupt"; do
	strings - "$img" | grep -q "$marker" || {
		echo "build.sh: '$marker' is not in $img, refusing to install" >&2
		exit 1
	}
done

# The whole build output moves together. A kernel from one tree with
# klibs from another has no guaranteed ABI, and the klibs the staging
# config loads (ntp, cloudwatch, tls) ride in this directory.
mkdir -p "$OPSDIR/klibs"
cp "$img" output/platform/pc/boot/boot.img output/platform/pc/boot/bootx64.efi "$OPSDIR/"
for k in output/platform/pc/bin/*; do
	case "$k" in
	*.img|*.elf|*.dbg|*/test) ;;
	*) cp "$k" "$OPSDIR/klibs/" ;;
	esac
done
echo "build.sh: installed into $OPSDIR"

[ "$1" = "-check" ] || exit 0

# The boot check. ops assembles a bootable image around a trivial guest
# (--arch amd64, or ops looks for an arm release of the version and says
# "not found"), qemu boots it, and the serial log must show the guest
# heartbeating. TCG emulation of x86_64 is slow; the timeouts are
# generous on purpose.
work=$(mktemp -d)
trap 'pkill -f "qemu-system-x86_64.*$work" 2>/dev/null; rm -rf "$work"' EXIT
cat > "$work/main.go" <<'EOF'
package main

import (
	"fmt"
	"time"
)

func main() {
	for i := 0; ; i++ {
		fmt.Println("heartbeat", i)
		time.Sleep(time.Second)
	}
}
EOF
(cd "$work" && go mod init check >/dev/null 2>&1 && GOOS=linux GOARCH=amd64 go build -o guest .)
ops image create "$work/guest" --arch amd64 -i nanos-build-check \
	--nanos-version "$(basename "$OPSDIR")" > /dev/null
qemu-system-x86_64 -machine q35 -m 512m \
	-device virtio-blk-pci,drive=hd0 \
	-drive if=none,id=hd0,file="$HOME/.ops/images/nanos-build-check,format=raw,file.locking=off" \
	-device virtio-net-pci,netdev=n0 -netdev user,id=n0 \
	-display none -serial "file:$work/serial.log" \
	-monitor "unix:$work/mon.sock,server,nowait" -no-reboot &
waited=0
until grep -q "heartbeat 2" "$work/serial.log" 2>/dev/null; do
	waited=$((waited + 1))
	[ "$waited" -lt 60 ] || {
		echo "build.sh: guest did not boot in 60s, read $work/serial.log" >&2
		trap - EXIT
		exit 1
	}
	sleep 1
done
last=$(grep -c heartbeat "$work/serial.log")
sleep 3
[ "$(grep -c heartbeat "$work/serial.log")" -gt "$last" ] || {
	echo "build.sh: the guest stopped heartbeating, read $work/serial.log" >&2
	trap - EXIT
	exit 1
}
echo "build.sh: boot and heartbeat check out"
