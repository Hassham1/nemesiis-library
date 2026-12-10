#!/bin/bash
# Build + boot the NemesIIS validation VM (Windows 11 Pro ARM64 via VMware Fusion).
set -e
FUSION_LIB="/Applications/VMware Fusion.app/Contents/Library"
MAIN_ISO="$HOME/Virtual Machines.localized/VMWIsoImages/Windows11_26100.4349_Professional_en-us_arm64.iso"
TOOL_ISO="/Applications/VMware Fusion.app/Contents/Library/isoimages/arm64/windows.iso"
VMDIR="$HOME/Virtual Machines.localized/NemesIIS-Lab-Win11ARM.vmwarevm"
LAB="$(cd "$(dirname "$0")" && pwd)"

# host-only or NAT?
NET_IF=$(ifconfig -l | tr ' ' '\n' | grep -m1 '^vmnet1$' || true)
CONN=hostonly
if [ -z "$NET_IF" ]; then
  NET_IF=$(ifconfig -l | tr ' ' '\n' | grep -m1 '^vmnet8$' || true)
  CONN=nat
fi
[ -n "$NET_IF" ] && echo "network: $NET_IF ($CONN)" || echo "no vmnet yet (Fusion starts it on VM launch) - using hostonly ($CONN), MAC 00:50:56:2A:1B:C3"

mkdir -p "$VMDIR" /tmp/unattend-cd
cp "$LAB/vm/Autounattend.xml" "$LAB/vm/lab-setup.ps1" /tmp/unattend-cd/
rm -f /tmp/unattend.iso
hdiutil makehybrid -o /tmp/unattend.iso -iso -joliet -default-volume-name UNATTEND /tmp/unattend-cd -ov >/dev/null
echo "unattend.iso built"

cd "$VMDIR"
"$FUSION_LIB/vmware-vdiskmanager" -c -s 64GB -a lsilogic -t 1 disk.vmdk >/dev/null 2>&1 || echo "vmdk may already exist"

cat > Nemesiis-Lab-Win11ARM.vmx <<VMX
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "NemesIIS-Lab-Win11ARM"
guestOS = "arm-windows11-64"
firmware = "efi"
memsize = "6144"
numvcpus = "4"
cpuid.coresPerSocket = "1"
nvme0.present = "TRUE"
nvme0:0.present = "TRUE"
nvme0:0.fileName = "disk.vmdk"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.deviceType = "cdrom-image"
sata0:0.fileName = "$MAIN_ISO"
sata0:1.present = "TRUE"
sata0:1.deviceType = "cdrom-image"
sata0:1.fileName = "/tmp/unattend.iso"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "vmxnet3"
ethernet0.connectionType = "$CONN"
ethernet0.addressType = "static"
ethernet0.address = "00:50:56:2A:1B:C3"
usb.present = "FALSE"
sound.present = "FALSE"
mks.enable3d = "FALSE"
tools.syncTime = "TRUE"
powerType.powerOff = "soft"
powerType.powerOn = "soft"
powerType.suspend = "soft"
powerType.reset = "soft"
VMX

"$FUSION_LIB/vmrun" -T fusion start "$VMDIR/Nemesiis-Lab-Win11ARM.vmx" nogui
echo "VM booting (unattended install, ETA 15-35 min)"
