# AGENTS.md

Guidance for coding agents working on this KVM-VMI release (Ubuntu 26.10).

## What this repo is

A source release of KVM Virtual Machine Introspection (KVMI) for
Ubuntu 26.10 (Stonking), kernel `7.3.0-15-generic` (7.3.0-15.15):

- `kvm/kvmi-fixed/` - authoritative KVM source subtree with the KVMI port
  and audit fixes. It overlays the matching Ubuntu kernel source.
- `kvm/*.patch` - the original forward port plus the cumulative fixes.
- `qemu/qemu-vmi-ubuntu-26.10/` - Ubuntu QEMU 11.0.3 source with VMI support.
- `interface/` - KVMI/KVM ABI headers, `libkvmi`, example tools and tests.
- `debs/`, `kmods/` - build artifacts (gitignored): `.deb` packages and
  `kvm.ko`/`kvm-intel.ko`/`kvm-amd.ko` for the target kernel.
- `BUILD.md` - full build instructions; `.github/workflows/build.yml` is
  the CI reference for exact commands.

## Building

The machine is a single-CPU (`nproc` = 1) Ubuntu 26.10 host with the
matching `linux-headers-7.3.0-15-generic` installed. There is no
passwordless `sudo`, so packages cannot be installed and modules cannot
be loaded here; compile and verify statically instead.

Long builds (QEMU, kernel modules) take tens of minutes - run them as
background shell commands rather than blocking with short timeouts.

### Kernel modules

Use the headers' own config so `struct module` matches the stock kernel:

    mkdir -p /path/to/kernel && cd /path/to/kernel
    dpkg-source -x ~/kernel-src/linux_7.3.0-15.15.dsc linux-7.3.0
    cd linux-7.3.0
    rsync -a /path/to/this/repo/kvm/kvmi-fixed/ ./
    cp /usr/src/linux-headers-7.3.0-15-generic/.config .config
    cp /usr/src/linux-headers-7.3.0-15-generic/Module.symvers .
    scripts/config --enable KVM_INTROSPECTION
    make olddefconfig
    make -j"$(nproc)" modules_prepare KERNELRELEASE=7.3.0-15-generic
    make -j"$(nproc)" M=arch/x86/kvm modules KERNELRELEASE=7.3.0-15-generic

Always pin `KERNELRELEASE=7.3.0-15-generic` (vermagic). After building,
check every `.ko` matches the stock modules:

    modinfo -F vermagic arch/x86/kvm/kvm.ko
    objdump -h arch/x86/kvm/kvm.ko | awk '$2==".gnu.linkonce.this_module" {print $3}'

Both vermagic and the `.gnu.linkonce.this_module` size must equal the
stock `kvm.ko` (`00000500` here). Do not drop
`CONFIG_DYNAMIC_DEBUG_CORE` or `CONFIG_DEBUG_INFO_BTF_MODULES` from the
config - the modules then fail to load with "this_module section size
must match".

### Interface (libkvmi, examples, tests)

    cd interface/libkvmi
    mkdir -p m4 && ./bootstrap && ./configure --prefix=/usr && make
    make -C tests clean check      # protocol tests, no kernel needed
    make -C ../example             # kvmi-client, kvmi-test

### QEMU (x86 only)

The source checkout is stripped: it has no submodule content and is
missing `pyvenv/meson.build` and the `pc-bios` blobs. Restore missing
files from the matching Ubuntu source package (or the upstream orig
tarball) with `rsync -a --ignore-existing .../` so VMI-modified files are
never overwritten. `pyvenv/meson.build` is required by meson.

Out-of-tree configure/build:

    mkdir -p build/qemu-x86 && cd build/qemu-x86
    /path/to/qemu/qemu-vmi-ubuntu-26.10/configure \
        --target-list=x86_64-softmmu --enable-kvm --prefix=/usr \
        --disable-docs --disable-containers --disable-strip \
        --disable-install-blobs
    ninja

Notes:

- `--disable-install-blobs` is required here: with blob installation
  enabled meson fails on the missing `pc-bios/*.bin` files even for an
  x86-only build.
- Configure creates a Python venv and needs the `pycotap` and
  `qemu.qmp` wheels. They are usually absent; extract
  `python3-pycotap` into a directory and pass it via `PYTHONPATH`, and
  allow PyPI (`--enable-download`, the default) for the tooling group, or
  vendor the wheels under `python/wheels/`.
- Smoke test the result: `./qemu-system-x86_64 -version` and
  `./qemu-system-x86_64 -object help | grep introspection`.

## Packaging

`.deb` artifacts are built by hand with `dpkg-deb --root-owner-group`
from a staged tree (see `debs/` for the expected package names and
control metadata). Kernel modules are copied to
`kmods/<kernel-release>/`.

## Conventions

- Keep changes consistent with the surrounding kernel/QEMU style.
- `kvm/kvmi-fixed/` is authoritative; if you change KVMI code there,
  keep the patches in `kvm/` in sync (the second patch is cumulative and
  must reproduce `kvmi-fixed/` exactly).
- Don't commit build output; `.gitignore` covers `debs/`, `kmods/`,
  `*.ko`, autotools output and the example binaries.
- Treat files in `debs/` and `kmods/` as rebuildable artifacts, not
  source.
