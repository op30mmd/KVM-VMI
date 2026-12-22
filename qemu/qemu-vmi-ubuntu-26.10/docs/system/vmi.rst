.. _VM Introspection:

VM Introspection (VMI)
======================

QEMU supports the KVM Virtual Machine Introspection (KVMI) interface when
it is available in the host kernel.  The ``introspection`` object connects
QEMU to an introspection tool, performs the handshake and hands the
connection file descriptor over to KVM.  The introspection tool then talks
to KVM directly over that socket.

The host kernel must provide ``KVM_CAP_INTROSPECTION`` and the
``KVM_INTROSPECTION_*`` ioctls, and the ``kvm`` module must be loaded with
``kvm.introspection=1``.  The KVM side is not upstream; it comes from the
KVM-VMI project (https://github.com/KVM-VMI).

Usage
-----

An introspected VM needs a socket chardev with a non-zero reconnect time
and an ``introspection`` object::

    $QEMU \
        -chardev socket,id=vmi_chardev,path=/tmp/vmi-guest1.sock,reconnect-ms=10000 \
        -object introspection,id=vmi,chardev=vmi_chardev \
        ...

The introspection tool connects to the socket.  QEMU authenticates it
during the handshake, hooks KVM and hands the socket over.  If the VM is
paused or migrated, QEMU delays the action and asks KVM to signal the tool
to remove its hooks (breakpoints and so on).

The following object properties are supported:

``chardev``
    ID of the introspection channel (a socket chardev with a non-zero
    reconnect time).  Required.

``key``
    Optional secret object used to authenticate the introspection tool.
    The tool must send back the SHA1 hash of the secret.

``command``
    An allowed KVMI command ID; can be repeated.  If omitted, all commands
    are allowed.  The IDs are the ``KVMI_*`` message IDs from the kernel's
    ``include/uapi/linux/kvmi.h`` and ``arch/x86/include/uapi/asm/kvmi.h``.

``event``
    An allowed KVMI event ID; can be repeated.  If omitted, all events are
    allowed.

``handshake-timeout``
    Seconds to wait for the tool during the handshake (default 10).

``unhook-timeout``
    Seconds to wait for the tool when pausing or migrating (default 60).

``async-unhook``
    Wait asynchronously for the tool to unhook (default true).

Example with authentication::

    $QEMU \
        -chardev socket,id=vmi_chardev,path=/tmp/vmi-guest1.sock,reconnect-ms=10000 \
        -object secret,id=vmi_key,file=/etc/secret \
        -object introspection,id=vmi,chardev=vmi_chardev,key=vmi_key \
        ...

Notes
-----

The ``introspection`` object registers a migration state section (the VM
start time sent in the handshake).  It must therefore also be present on
the destination when doing an incoming migration or loading a snapshot,
otherwise QEMU refuses to load the stream with an "Unknown section"
error.  The chardev does not have to be connected at that point: the
tool reconnects through the socket chardev.

The older Bitdefender memory-mapping interface (``chardev-memintro``,
``chardev-memsrc`` and the ``KVM_EXIT_INTROSPECTION`` exits) is not
supported by current KVMI kernels and is not part of this implementation.
The introspection tool accesses guest memory through the KVMI protocol
(e.g. ``KVMI_VM_READ_PHYSICAL``, ``KVMI_VM_WRITE_PHYSICAL`` and
``KVMI_VM_SET_PAGE_ACCESS``) instead.
