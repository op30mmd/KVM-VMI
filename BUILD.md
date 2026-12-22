Building KVM-VMI
================

There are three things to build: the KVM/KVMI kernel modules, the QEMU VMI
port and the userspace interface (libkvmi and the example tools).
`.github/workflows/build.yml` does all of it in CI and is the reference
for the exact commands.

Versions used by this release
----------------------------

- Kernel: Ubuntu 26.10 (Stonking) 7.3.0-15.15, `7.3.0-15-generic`
- QEMU: Ubuntu 26.10, 1:11.0.3+ds-2ubuntu2
- KVMI protocol: version 1
- KVM ABI: `KVM_CAP_INTROSPECTION` = 252,
  ioctls `KVM_INTROSPECTION_{HOOK,UNHOOK,COMMAND,EVENT,PREUNHOOK}` =
  0xd6-0xda

Dependencies
------------

On Ubuntu 26.10:

    sudo apt install build-essential git bc bison flex libelf-dev \
        libdw-dev libssl-dev dwarves zstd xz-utils cpio kmod rsync \
        uuid-dev autoconf automake libtool pkg-config

Kernel modules
--------------

The kernel side is `kvm/kvmi-fixed/`, a source subtree that is copied over
the matching Ubuntu kernel source (the same approach as the CI).

1. Install the matching source and headers:

       sudo apt install linux-headers-7.3.0-15-generic
       sudo apt install "linux-source-7.3.0=$(dpkg-query -W -f='${Version}' linux-headers-7.3.0-15-generic)"

   The source is pinned to the headers' version on purpose: an unpinned
   `linux-source-7.3.0` resolves to the newest ABI in the archive and the
   modules would not match the stock kernel.

2. Unpack the source and apply the KVMI tree:

       mkdir -p kernel && cd kernel
       tar -xf /usr/src/linux-source-7.3.0.tar.*
       cd linux-source-7.3.0
       rsync -a /path/to/KVM-VMI/kvm/kvmi-fixed/ ./

   (Alternatively apply the two patches from `kvm/` to a clean source:
   `patch -p1 < kvm/0001-kvm-vmi-7.3.0-15.patch` then
   `patch -p1 < kvm/kvmi-introspection-fixes.patch`.  The second one is
   cumulative and the result is identical to `kvmi-fixed/`.)

3. Configure with the stock kernel config so the modules match the
   running kernel, and enable KVMI:

       hdr=/usr/src/linux-headers-7.3.0-15-generic
       cp "$hdr/.config" .config
       cp "$hdr/Module.symvers" .
       scripts/config --enable KVM_INTROSPECTION
       make olddefconfig

4. Build:

       make -j"$(nproc)" modules_prepare KERNELRELEASE=7.3.0-15-generic
       make -j"$(nproc)" M=arch/x86/kvm modules KERNELRELEASE=7.3.0-15-generic

   The result is `arch/x86/kvm/{kvm,kvm-intel,kvm-amd}.ko`.

5. Load (on the matching kernel, with introspection enabled):

       sudo insmod arch/x86/kvm/kvm.ko introspection=1
       sudo insmod arch/x86/kvm/kvm-intel.ko     # or kvm-amd.ko

   `/dev/kvm` clients can then use `KVM_CAP_INTROSPECTION`.

Notes:

- `CONFIG_DYNAMIC_DEBUG_CORE=y` and `CONFIG_DEBUG_INFO_BTF_MODULES=y` must
  match the target kernel, otherwise `struct module` has a different size
  and the modules fail to load ("this_module section size must match").
  Copying the stock `.config` handles this.
- The KVMI code is built only with `CONFIG_KVM_INTROSPECTION=y`.

libkvmi and the examples
------------------------

    cd interface/libkvmi
    ./bootstrap          # autoreconf
    ./configure
    make
    sudo make install    # optional

The example tools build against the ABI headers in `interface/kvmi/`:

    make -C interface/example          # kvmi-client, kvmi-test

`interface/example/kvmi-client.c` is an interactive client: it listens for
QEMU's introspection chardev, performs the handshake and exposes the KVMI
commands (including the EPT view commands).

QEMU
----

The ported QEMU 26.10 tree is `qemu/qemu-vmi-ubuntu-26.10/`; the same
changes are in `qemu/qemu-vmi-ubuntu-26.10.patch` for a pristine tree:

    patch -p1 < qemu/qemu-vmi-ubuntu-26.10.patch

Build it like the distribution package (see the `qemu-debs` job in
`.github/workflows/build.yml`), or with the usual:

    ./configure --target-list=x86_64-softmmu [...]
    make -j"$(nproc)"

The VMI feature is enabled at runtime with:

    -chardev socket,id=kvmi,host=127.0.0.1,port=4444,reconnect-ms=10000 \
    -object introspection,id=vmi0,chardev=kvmi

Tests
-----

Userspace protocol tests (no kernel needed):

    make -C interface/libkvmi/tests clean check

KVM selftest (needs the KVMI modules loaded and a machine with KVM; the
selftests build needs the kernel uapi headers installed in the source
tree with `make headers_install`):

    make -C tools/testing/selftests/kvm ARCH=x86 \
        "$PWD/tools/testing/selftests/kvm/x86/kvmi_test"
    x86/kvmi_test

`x86/kvmi_test` covers the KVMI commands and the EPT view lifecycle.
