# Libkvmi

(c) 2017-2023 Bitdefender SRL

## Usage

To build the library and the example:
```
$ ./bootstrap
$ ./configure
$ make
```

To see the example in action, ensure you have a Linux kernel built with
CONFIG_KVM_INTROSPECTION and already installed (see `kvm/kvmi-fixed/` in
this repository), plus QEMU built with VM introspection support (see
`qemu/qemu-vmi-ubuntu-26.10/`).

In the `examples/` subdirectory run:
```
# ./hookguest-libkvmi /tmp/introspector
```
then start a KVM domain with:
```
	qemu-system-x86_64 ... \
		-enable-kvm \
		-chardev socket,path=/tmp/introspector,id=chardev0,reconnect-ms=10000 \
		-object introspection,id=kvmi,chardev=chardev0
```

The application can be shut down at any time via `^C`.

The KVMI ABI used by this port is documented in `PORTING.md` and in the
headers under `interface/kvmi/`.
