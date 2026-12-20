VMI / KVMI sources for Ubuntu 26.10
==================================

Sources and patches only; the QEMU .debs are in the full release package.

kvm/
  kvmi-fixed/                     KVM source subtree with the KVMI port,
                                  EPT views, /dev/kvmmem and all audit
                                  fixes (Linux 7.3.0-15).  This is the
                                  authoritative kernel tree.
  kvmi-introspection-fixes.patch   cumulative patch from the original port
                                   to kvmi-fixed/ (apply after
                                   0001-kvm-vmi-7.3.0-15.patch; includes the
                                   EPT-view and /dev/kvmmem work)
  0001-kvm-vmi-7.3.0-15.patch      original KVMI forward port
  FIXES-README.md                 list of the fixes

qemu/
  qemu-vmi-ubuntu-26.10/          Ubuntu 26.10 QEMU 1:11.0.3+ds-2ubuntu2
                                  source with VMI ported
  qemu-vmi-ubuntu-26.10.patch      the VMI port (applies to the pristine
                                  Ubuntu source, not to the tree above)

Apply:
  kernel: rsync -a kvm/kvmi-fixed/ /path/to/linux-source-7.3.0/
          (see BUILD.md), or equivalently:
          patch -p1 < kvm/0001-kvm-vmi-7.3.0-15.patch
          patch -p1 < kvm/kvmi-introspection-fixes.patch
  qemu:   patch -p1 < qemu/qemu-vmi-ubuntu-26.10.patch   (pristine tree)
