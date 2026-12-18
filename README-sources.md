VMI / KVMI sources for Ubuntu 26.10
==================================

Sources and patches only; the QEMU .debs are in the full release package.

kvm/
  kvmi-fixed/                     KVM source subtree with the KVMI port
                                  and all audit fixes (Linux 7.3.5)
  kvmi-introspection-fixes.patch   cumulative audit fixes (apply after
                                  0001-kvm-vmi-7.3.0-15.patch)
  0001-kvm-vmi-7.3.0-15.patch      original KVMI forward port
  FIXES-README.md                 list of the fixes

qemu/
  qemu-vmi-ubuntu-26.10/          Ubuntu 26.10 QEMU 1:11.0.3+ds-2ubuntu2
                                  source with VMI ported
  qemu-vmi-ubuntu-26.10.patch      the VMI port (applies to the pristine
                                  Ubuntu source, not to the tree above)

Apply:
  kernel: patch -p1 < 0001-kvm-vmi-7.3.0-15.patch
          patch -p1 < kvmi-introspection-fixes.patch
  qemu:   patch -p1 < qemu-vmi-ubuntu-26.10.patch   (pristine tree)
