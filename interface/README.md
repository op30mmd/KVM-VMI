VMI interface
=============

The VM introspection interface has three layers.

1. Introspection tool <-> KVM: the KVMI protocol
   -------------------------------------------------
   After QEMU hands the connected socket to KVM, the tool talks directly to
   the kernel using KVMI messages:

   - kvmi/linux-kvmi.h   generic KVMI message ids, VM/vCPU commands and
                         events, and the generic message structures
   - kvmi/asm-kvmi.h     x86 specific structures (registers, CR/MSR events,
                         exception injection, ...)

   Message header:

       struct kvmi_msg_hdr { __u16 id; __u16 size; __u32 seq; };

   id  even  -> VM message   (KVMI_VM_*)
   id  odd   -> vCPU message (KVMI_VCPU_*)
   id  0 / 1 -> VM/vCPU event

   A request is answered with the same id and seq, followed by
   struct kvmi_error_code and, on success, the command reply.
   Events are answered with a struct kvmi_vcpu_event_reply (action,
   event) followed by event-specific data.

   The full protocol documentation is Documentation/virt/kvm/kvmi.rst in
   the kernel tree.

2. QEMU <-> introspection tool: the handshake
   -------------------------------------------
   Before the socket is handed to KVM, QEMU and the tool exchange:

   - qemu/vmi-handshake.h:
       QEMU sends   qemu_vmi_to_introspector   (struct_size first;
                    uuid, start_time, name, max_gpa)
       tool replies qemu_vmi_from_introspector (struct_size,
                    SHA1 hash of the optional secret)
   Both sides must only read fields that fit in struct_size.

3. QEMU <-> KVM: the introspection ioctls
   ---------------------------------------
   - kvmi/kvm-introspection.h (mirror of include/uapi/linux/kvm.h):
       KVM_CAP_INTROSPECTION (252)
       KVM_INTROSPECTION_HOOK      (0xd6) hand the socket over
       KVM_INTROSPECTION_UNHOOK    (0xd7)
       KVM_INTROSPECTION_COMMAND   (0xd8) allow a KVMI command
       KVM_INTROSPECTION_EVENT     (0xd9) allow a KVMI event
       KVM_INTROSPECTION_PREUNHOOK (0xda) signal the tool before a
                                          pause/migration

   QEMU's 'introspection' object does this; see qemu/vmi-intercept.h for
   the object interface used by the monitor code.

Example
-------
example/kvmi-test.c is a minimal introspection tool: it performs the
handshake, reads KVMI_GET_VERSION, enables the UNHOOK event, and handles
the UNHOOK event triggered by a QMP "stop".  It was used for the
end-to-end test; the test log and harness are not part of this
repository.

example/kvmi-client.c is a complete client: it listens for QEMU
(tcp:HOST:PORT or unix:PATH), performs the handshake and offers an
interactive shell with every KVMI command of this ABI.  vCPU events are
decoded and answered with CONTINUE (CR and MSR values are passed back
unchanged); the VM UNHOOK event closes the connection.  Build it with
"make -C example kvmi-client", then:

    ./example/kvmi-client tcp:127.0.0.1:4444
    kvmi> version
    kvmi> info
    kvmi> registers 0
    kvmi> pause 0 1
    kvmi> help

The shell commands, as listed by "help":

  version                 KVMI_GET_VERSION (also prints the feature bits)
  info                    KVMI_VM_GET_INFO
  check-command ID        KVMI_VM_CHECK_COMMAND
  check-event ID          KVMI_VM_CHECK_EVENT
  control-event ID ON|OFF KVMI_VM_CONTROL_EVENTS
  pause VCPU [WAIT]       KVMI_VM_PAUSE_VCPU
  cleanup ON|OFF          KVMI_VM_CONTROL_CLEANUP
  read-physical GPA SIZE  KVMI_VM_READ_PHYSICAL
  write-physical GPA HEXBYTES
                          KVMI_VM_WRITE_PHYSICAL
  page-access GPA:rwx..   KVMI_VM_SET_PAGE_ACCESS, view 0
  page-access-view VIEW GPA:rwx..
                          KVMI_VM_SET_PAGE_ACCESS for another view
  create-view             KVMI_VM_CREATE_VIEW
  destroy-view VIEW       KVMI_VM_DESTROY_VIEW
  switch-view VCPU VIEW   KVMI_VCPU_SWITCH_VIEW
  get-view VCPU           KVMI_VCPU_GET_VIEW
  control-view VCPU VIEW ON|OFF
                          KVMI_VCPU_CONTROL_VIEW (needs VMFUNC/EPTP)
  vcpu-info VCPU          KVMI_VCPU_GET_INFO
  vcpu-event VCPU EVENT ON|OFF
                          KVMI_VCPU_CONTROL_EVENTS
  registers VCPU          KVMI_VCPU_GET_REGISTERS
  set-register VCPU REG VALUE
                          KVMI_VCPU_SET_REGISTERS (only accepted while
                          replying to a vCPU event)
  cpuid VCPU FUNC IDX     KVMI_VCPU_GET_CPUID
  cr VCPU CR ON|OFF       KVMI_VCPU_CONTROL_CR
  inject VCPU NR [ERR] [ADDR]
                          KVMI_VCPU_INJECT_EXCEPTION
  xcr VCPU XCR            KVMI_VCPU_GET_XCR
  xsave VCPU [FILE]       KVMI_VCPU_GET_XSAVE
  set-xsave VCPU FILE     KVMI_VCPU_SET_XSAVE
  mtrr VCPU GPA           KVMI_VCPU_GET_MTRR_TYPE
  msr VCPU MSR ON|OFF     KVMI_VCPU_CONTROL_MSR
  singlestep VCPU ON|OFF  KVMI_VCPU_CONTROL_SINGLESTEP
  translate VCPU GVA      KVMI_VCPU_TRANSLATE_GVA
  arch [ON|OFF]           verbose event state
  help, quit

Commands whose KVMI support is missing from this release (SPP, #VE,
VMFUNC/EPTP switching) fail with the error returned by the kernel; see
PORTING.md.

The command list above comes from the client source and was checked
against the KVMI ABI headers and the kernel message handlers; the client
has not been driven through a live QEMU/KVMI session in this release.

example/kvmi-listen.py is a small Python listener for the same chardev,
useful when only the handshake and a version check are needed.

Feature support
---------------

The kernel ABI in this release implements EPT views:

    KVMI_VM_CREATE_VIEW     KVMI_VM_DESTROY_VIEW
    KVMI_VCPU_SWITCH_VIEW   KVMI_VCPU_GET_VIEW
    KVMI_VM_SET_PAGE_ACCESS (with a view id)

It does not implement SPP, #VE, VMFUNC/EPTP switching or per-GFN
allocation.  libkvmi keeps the corresponding functions as stubs
returning -ENOTSUP, and the feature bits reported by KVMI_GET_VERSION are
false for them; libkvmi/PORTING.md describes what each one needs.

Guest memory can also be mapped directly with /dev/kvmmem
(KVMMEM_IOCTL_SET_VM, then mmap with the guest physical address as the
offset); libkvmi exposes this as kvmi_memory_mapping(),
kvmi_map_physical_page() and kvmi_unmap_physical_page().  There is no
KVMI_GET_VERSION feature bit for this interface.

The kvmi-client shell exposes the views with:

    kvmi> create-view
    kvmi> switch-view 0 1
    kvmi> get-view 0
    kvmi> page-access-view 1 0x1000:r
    kvmi> destroy-view 1

Build instructions are in ../BUILD.md.

QEMU side:

    -chardev socket,id=kvmi,host=127.0.0.1,port=4444,reconnect-ms=10000
    -object introspection,id=vmi0,chardev=kvmi

