libkvmi for the VMI KVMI ABI
============================

This is libkvmi (from KVM-VMI, commit bc80de9) ported from the old KVMI
userspace ABI to the KVMI ABI used by this release
(interface/kvmi/linux-kvmi.h and interface/kvmi/asm-kvmi.h).

The library API (include/libkvmi.h) is unchanged; hookguest-libkvmi is
the example application.

Build
-----

    ./configure
    make

    # the example needs a QEMU started with an introspection chardev
    ./examples/hookguest-libkvmi /tmp/introspector

QEMU side (the tool listens, QEMU connects; reconnect-ms is required):

    -chardev socket,id=kvmi,path=/tmp/introspector,reconnect-ms=10000
    -object introspection,id=vmi0,chardev=kvmi

For a libvirt domain the socket path has to be allowed by the libvirt
AppArmor profile, or use a TCP chardev
(socket,id=kvmi,host=127.0.0.1,port=4444,reconnect-ms=10000) and a tool
listening on that port.

What changed
------------

- include/linux/kvmi.h and include/linux/x86_64/asm/kvmi.h now contain
  the current ABI headers.
- Event messages are parsed from the [kvmi_event_hdr][kvmi_vcpu_event]
  [event data] layout; the event id is no longer part of the common
  structure.
- Event replies are sent with id KVMI_VCPU_EVENT and carry
  [kvmi_vcpu_hdr][kvmi_vcpu_event_reply][event data], matching the
  kernel's reply validation.
- Batches no longer use KVMI_CONTROL_CMD_RESPONSE (removed from the
  ABI): queued commands are sent together and their replies read in
  order at commit time.
- kvmi_get_maximum_gfn() uses the maximum guest physical address from
  the QEMU handshake, since KVMI_GET_MAX_GFN no longer exists.

Not available in the current ABI (kept as stubs returning -ENOTSUP or
false): the /dev/kvmmem mapping interface, EPT views, SPP / page write
bitmaps, VE support, and the per-GFN allocation commands.

kvmi_shutdown_guest() was removed: shutting the guest down is no longer a
command.  The introspection tool replies to a vCPU event with the
KVMI_EVENT_ACTION_CRASH action (see kvmi_reply_event()), which makes KVM
exit the guest with KVM_EXIT_SHUTDOWN.

Tested by building from a clean tree and running hookguest-libkvmi
against QEMU with the KVMI-enabled KVM module on 7.3.0-15-generic:
handshake, pause events for both vCPUs, event enabling
(CR/MSR/PF, CR3/CR4/MSR_STAR) and event replies all work.
