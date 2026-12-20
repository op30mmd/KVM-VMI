VMI / KVMI release for Ubuntu 26.10
===================================

KVM Virtual Machine Introspection (KVMI) forward ported to
Ubuntu 26.10 (Stonking).

Layout
------

kvm/
  kvmi-fixed/                     fixed KVM source subtree (arch/x86/kvm,
                                  virt/kvm, uapi headers, docs) for Linux
                                  7.3.0-15; this is the authoritative tree
  kvmi-introspection-fixes.patch   cumulative fixes from the original port
                                  to kvmi-fixed/
  0001-kvm-vmi-7.3.0-15.patch      original KVMI forward port

qemu/
  qemu-vmi-ubuntu-26.10/          Ubuntu 26.10 QEMU source
                                  (1:11.0.3+ds-2ubuntu2) with VMI ported
  qemu-vmi-ubuntu-26.10.patch      the VMI port as one patch

debs/
  QEMU .deb packages built from qemu/qemu-vmi-ubuntu-26.10
  (version 1:11.0.3+ds-2ubuntu2+vmi1, amd64, dpkg-buildpackage -B).
  qemu-system-data is architecture-independent and not included;
  the official Ubuntu 26.10 package satisfies the dependency.

interface/
  KVMI and KVM introspection ABI headers, the QEMU handshake
  definition and a minimal example introspection tool
  (see interface/README.md)


Versions
--------

- QEMU source: Ubuntu 26.10, 1:11.0.3+ds-2ubuntu2
- Kernel: Ubuntu 7.3.0-15-generic (7.3.0-15.15)
- KVMI protocol: version 1
- KVM ABI: KVM_CAP_INTROSPECTION = 252,
  KVM_INTROSPECTION_HOOK/UNHOOK/COMMAND/EVENT/PREUNHOOK = 0xd6-0xda


Applying
--------

See BUILD.md for the complete build instructions (dependencies, kernel
modules, libkvmi, examples, QEMU and tests).

Kernel: copy the fixed subtree over the Ubuntu 7.3.0-15.15 source
(see BUILD.md):

    rsync -a kvm/kvmi-fixed/ /path/to/linux-source-7.3.0/

or, equivalently, apply the two patches to a clean source:

    patch -p1 < kvm/0001-kvm-vmi-7.3.0-15.patch
    patch -p1 < kvm/kvmi-introspection-fixes.patch

QEMU (on top of the Ubuntu 26.10 QEMU source):

    patch -p1 < qemu/qemu-vmi-ubuntu-26.10.patch


Notes
-----

- The archive's kernel config for the KVMI modules does not match the
  official linux-image-7.3.0-15-generic: it is missing
  CONFIG_DYNAMIC_DEBUG_CORE=y and CONFIG_DEBUG_INFO_BTF_MODULES=y, so
  struct module is 0x40 bytes smaller and the modules fail to load with
  "this_module section size must match".  Add both options to build
  loadable modules for that kernel.
- The old VMI memory-mapping interface (KVM_EXIT_INTROSPECTION) is no
  longer part of KVMI; the introspection tool accesses memory through
  KVMI commands (KVMI_VM_READ_PHYSICAL/WRITE_PHYSICAL,
  KVMI_VM_SET_PAGE_ACCESS, KVMI_VCPU_TRANSLATE_GVA) or by mapping guest
  memory directly with /dev/kvmmem (see interface/kvmi/kvmmem.h).
