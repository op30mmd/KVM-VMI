KVMI kernel-tree fixes
======================

Fixes for the issues found in the audit of the KVM-VMI forward port
(commit 41391a635, kvm-7.3.0-15-generic-introspection).


Contents
--------

kvmi-fixed/
        Fixed KVM source subtree (same layout as the "source/" directory
        of the archive).

kvmi-introspection-fixes.patch
        Cumulative patch from the tree produced by the original port to
        kvmi-fixed/ (including the EPT-view and /dev/kvmmem work).  Apply
        from the root of the patched kernel source tree with:
        patch -p1 -i kvmi-introspection-fixes.patch

Applying 0001-kvm-vmi-7.3.0-15.patch and then this patch to the matching
Ubuntu source reproduces kvmi-fixed/ exactly.


Fixes
-----

Critical / High

1. UAF on unhook if interrupted
   virt/kvm/introspection/kvmi.c: wait_for_completion() instead of
   wait_for_completion_killable().  Returning early on a fatal signal
   freed kvm->kvmi while the receive thread and vCPUs still held
   references.  The socket is shut down before the wait, so it is
   bounded.

2. Free-before-NULL of vcpu->arch.kvmi
   arch/x86/kvm/kvmi.c: clear the READ_ONCE()'d pointer before kfree().
   (No concurrently dereferencing reader exists - the free happens in
   the owning vCPU thread or at vCPU teardown - but the order was
   wrong and a dangling pointer was observable.)

3. NULL deref in kvmi_alloc() error path
   virt/kvm/introspection/kvmi.c: kvmi_free() and kvmi_clear_mem_access()
   take the kvm_introspection pointer explicitly.  The error path runs
   before kvm->kvmi is assigned, so KVMI(kvm) was NULL.

4. KVM_PAGE_TRACK_PREWRITE did not write-protect SPTEs
   arch/x86/kvm/mmu/page_track.c: the write-protect branch now covers
   PREWRITE as well.  Without this, KVMI page-access restrictions on
   writes were not enforced on already-mapped writable SPTEs and no TLB
   flush happened.

5. Unbalanced preempt_enable() on radix_tree_preload() failure
   virt/kvm/introspection/kvmi.c: radix_tree_preload_end() is only
   called when radix_tree_preload() succeeded.


Medium

6. Concurrent kernel_sendmsg() on the introspection socket
   include/linux/kvmi_host.h, kvmi.c, kvmi_msg.c: new send_lock mutex,
   held around kernel_sendmsg() in kvmi_sock_write().  Writers are the
   receive thread, the vCPU threads and the ioctl thread.

7. Hypercall CPL bypass / Xen HVM interference
   arch/x86/kvm/x86.c, virt/kvm/introspection/kvmi.c,
   include/linux/kvmi_host.h: the hypercall is only diverted to KVMI when
   it is the introspection agent hypercall (magic registers) *and* the
   tool enabled KVMI_VCPU_EVENT_HYPERCALL; Xen/Hyper-V hypercalls keep
   their normal routing.  The CPL bypass is now limited to the agent
   hypercall (documented in the code).

8. Unvalidated CR replacements
   arch/x86/kvm/regs.c: the CR0/CR3/CR4 checks are factored out and run
   again on the value returned by the introspection tool, including
   kvm_is_valid_cr0/cr4, PAE load_pdptrs(), PCID handling and the
   legal-CR3 check.

9. Soft-lockup risk in memslot callbacks
   virt/kvm/introspection/kvmi.c: kvmi_add_memslot()/kvmi_remove_memslot()
   iterate only the populated access-tree entries in [start, end) with
   radix_tree_for_each_slot() instead of every GFN, and reject overflow
   of start + npages.

10. Wrong MSR bitmap in L2
   arch/x86/kvm/svm/svm.c: svm_msr_write_intercepted() tests svm->msrpm,
   the L01 bitmap that svm_set_intercept_for_msr() updates, instead of
   the possibly-merged vmcb02 MSRPM.


Low / hardening

- radix_tree_insert() failure: propagated from kvmi_insert_mem_access();
  page tracking is only updated and the entry only marked used on
  success.
- kvmi_handle_singlestep_exit(): NULL check for VCPUI (a vCPU created
  after the hook has none); the same guard was added to
  kvmi_handle_requests().
- kvmi_arch_cmd_vcpu_inject_exception(): reject vectors >= 32
  (-KVM_EINVAL) before they index bitmaps or reach VM-entry fields.
- kvm_main.c: kvmi_init() failure now aborts KVM initialization instead
  of only warning; the caches would have stayed NULL.
- page_track.c: the PREREAD/PREWRITE/PREEXEC tracking arrays are only
  allocated when kvm.introspection=1 (the parameter is read-only, so
  they can never be needed later).
- spte.c: the upstream WARN_ON_ONCE() is evaluated before applying the
  introspection access mask, so intentionally denying all access on EPT
  no longer trips the warning.


Verification
------------

The fixes were applied to the exact Ubuntu 7.3.0-15.15 kernel source:

  - linux_7.3.0.orig.tar.gz + linux_7.3.0-15.15.diff.gz (stonking-updates)
  - 0001-kvm-vmi-7.3.0-15.patch applies cleanly, then these fixes
  - configured with build/config-7.3.0-15-generic-introspection
    (CONFIG_KVM_INTROSPECTION=y)

All touched objects compile without warnings:
  arch/x86/kvm/{kvmi,regs,x86}.o, arch/x86/kvm/svm/svm.o,
  arch/x86/kvm/mmu/{page_track,spte}.o,
  virt/kvm/introspection/{kvmi,kvmi_msg}.o, virt/kvm/kvm_main.o

arch/x86/kvm/kvm.ko also links ("LD [M] arch/x86/kvm/kvm.o").  MODPOST
cannot complete in a single-module build without vmlinux, but no KVMI
symbol is left unresolved.


End-to-end verification
-----------------------

The ported QEMU was run against the fixed KVMI kernel:

  - Host: nested KVM (VMX exposed), Ubuntu 7.3.0-15-generic image booted
    in a VM with an initramfs containing kvm.ko/kvm-intel.ko built from
    this fixed tree, the ported QEMU 11.0.3 and a small KVMI test tool.
  - The test tool performs the QEMU handshake, then: KVMI_GET_VERSION
    (version=1, max_msg_size=8184, singlestep=1), KVMI_VM_CONTROL_EVENTS
    for the UNHOOK event, QMP "stop" -> KVM_INTROSPECTION_PREUNHOOK ->
    KVMI_VM_EVENT_UNHOOK delivered to the tool -> tool closes the socket
    -> QMP "stop" completes.  Result: TEST PASSED (exit code 0).
  - Log: /home/runner/kvmi-e2e-test.log, harness: /home/runner/kvmi-e2e/

Note on the archive's config: config-7.3.0-15-generic-introspection does
not match the official linux-image-7.3.0-15-generic.  struct module is
0x4c0 with it but 0x500 in the shipped kernel (missing
CONFIG_DYNAMIC_DEBUG_CORE=y and CONFIG_DEBUG_INFO_BTF_MODULES=y), so the
prebuilt kvm.ko cannot load on that kernel ("this_module section size
must match").  With those two options added, the modules built from this
tree load and run.


Second audit round
------------------

KVM (kvmi-fixed/):

- kvmi_fill_and_sent_vcpu_event(): zero the kvmi_vcpu_event on the stack
  (padding fields leaked uninitialized kernel stack to userspace).
- NULL VCPUI() checks in vcpu_can_handle_messages(), kvmi_cmd_vcpu_pause()
  and kvmi_cmd_vcpu_control_events() (vCPUs created after the hook).
- put_page_ptr(): set_page_dirty_lock() after writing to the page
  (writes to clean/reclaimable pages could be lost).
- vcpu->arch.kvmi is now freed with kfree_rcu() and the monitors
  dereference it under rcu_read_lock(); the rcu_head had to move to the
  front of struct kvmi_interception (kfree_rcu requires it in the first
  4K).
- kvmi_msg_process(): reject truncated fixed-size commands
  (-KVM_EINVAL); vCPU messages must contain the vCPU header.
- kvmi_ioctl_preunhook(): take a KVMI reference instead of holding
  kvmi_lock across kernel_sendmsg() (an unresponsive tool could block
  unhook and vCPU teardown).
- kvmi_cmd_read_physical(): copy the data out of the kmap/srcu section
  before sending.
- handle_vcpu_control_singlestep(): only check event permission when
  enabling, so a revoked event can still be turned off.
- 1000ULL for the TSC speed; u32 for the event action in
  kvmi_msg_send_vcpu_msr().

QEMU (qemu-vmi-ubuntu-26.10/):

- action_string[] has a "migrate" entry (out-of-bounds read).
- The handshake/unhook timeout callbacks no longer unref GSource objects
  that disconnect_and_unhook_kvmi() may have already destroyed.
- connect_kernel(): don't overwrite an already set Error (assert).
- Notifiers and vmstate are removed when the object is deleted
  (object-del); a qemu_unregister_shutdown_notifier() helper was added.
- The migration notifier only takes the BQL if it is not already held.
- Only the QMP response of the command that triggered the suspension is
  delayed (qmp_pending), so another command can't overwrite/hang it.
- vmi_chr_can_read(): length clamped to INT_MAX.
- max_gpa(): overflow-safe with uadd64_overflow().
- KVM_CAP_INTROSPECTION result checked with <= 0.

Interface example (kvmi-test.c):

- bounded copy of the handshake structure, uses offsetof instead of
  size - 8, frees the buffer on error and closes the QMP socket.

Verification: both fixed trees pass the nested-VM end-to-end test
(TEST PASSED) and all touched kernel objects compile without warnings.

Third audit round (RCU)

- rcu_read_lock() is now taken *before* READ_ONCE(vcpu->arch.kvmi) in
  all six sites (bp/cr3w/desc/msrw monitors,
  kvmi_arch_request_interception_cleanup, kvmi_msrw_intercept_originator),
  so the pointer cannot be observed outside an RCU read-side section.
- The monitor callbacks receive the kvmi_interception pointer loaded under
  rcu_read_lock() instead of re-reading vcpu->arch.kvmi (which can become
  NULL concurrently).  The MSR mask helpers were changed the same way and
  the remaining caller (__kvmi_msr_event) takes rcu_read_lock() itself.
- kvmi_cmd_read_physical(): a failed buffer allocation now replies with
  -KVM_ENOMEM over the KVMI protocol instead of killing the socket.
- struct kvmi_interception is forward declared in asm/kvmi_host.h so the
  callback prototypes are type-compatible.

Re-verified: kvm.ko/kvm-intel.ko rebuild and the nested-VM end-to-end test
still passes.

Fourth audit round

- kvmi_monitor_msrw_intercept() and kvmi_msrw_intercept_originator():
  initialize ret to false (the short-circuit return was dropped when the
  pointer load moved under rcu_read_lock()).

Fifth audit round

KVM (kvmi-fixed/):

- vcpui == NULL guards in __kvmi_add_job() (-ENOENT),
  kvmi_job_release_vcpu() and vcpu_can_handle_messages(): vCPUs created
  after the hook have no introspection state.
- account_shadowed()/unaccount_shadowed(): the PREWRITE page-track calls
  are only made if CONFIG_KVM_INTROSPECTION is enabled and
  enable_introspection is set.
- kvmi_get_msrs(): the MSR data is zeroed before every read and only
  used when the read succeeded, so a failed read no longer leaks
  uninitialized stack data to the introspection tool.
- kvm_set_cr0()/kvm_set_cr3(): the introspection tool can replace the
  value in kvmi_cr_event().  CR0 is sanitized again (X86_CR0_ET,
  CR0_RESERVED_BITS) and revalidated; for CR3 the PCID sanitization,
  legal-CR3 check and PAE PDPTR load are only repeated if the tool
  actually changed the value (and the TLB flush is then no longer
  skipped).
- Truncated KVMI_VM_WRITE_PHYSICAL and KVMI_VM_SET_PAGE_ACCESS requests
  get a -KVM_EINVAL reply instead of killing the socket; both commands
  were added to kvmi_msg_req_size().

QEMU (qemu-vmi-ubuntu-26.10/):

- wait_until_the_socket_is_closed(): the migration thread no longer
  enters the main loop (main_loop_wait()).  It releases the BQL and
  waits on a condition variable until the chardev close event.
  vmi_can_be_deleted() also checks that no unhook waiter remains.
- continue_with_the_intercepted_action(): the intercepted action is
  always cleared, vm_stop() only runs if the suspension is still
  pending (qmp_cont may have resumed the VM during the unhook) and a
  delayed QMP response is always delivered.  vmi_chr_event_closed()
  always finalizes a pending interception.
- Handshake and unhook timeouts are converted to milliseconds in
  64-bit arithmetic and clamped to G_MAXUINT instead of overflowing
  32 bits.
- A delayed QMP response is validated against the monitor and its
  connection session id under monitor_lock and dropped if the client
  disconnected or reconnected in the meantime (no dangling MonitorQMP
  pointer).
- The machine-ready notifier, the migration/shutdown notifiers and the
  reset handler have separate registration flags and are each
  unregistered only if registered (asymmetric cleanup after a failed
  QMP hot-add).

Verification of this round: the regenerated kernel patch applies to the
forward-ported tree and reverse-applies to kvmi-fixed/; the QEMU patch
does the same for the touched files.  All touched kernel objects
compile without warnings with GCC 15.3 and CONFIG_KVM_INTROSPECTION=y
(arch/x86/kvm/{kvmi,kvmi_msg,regs,x86}.o, arch/x86/kvm/svm/svm.o,
arch/x86/kvm/mmu/{mmu,page_track,spte}.o,
virt/kvm/introspection/{kvmi,kvmi_msg}.o, virt/kvm/kvm_main.o), as do
the QEMU accel/kvm/vmi.c, monitor/qmp.c and monitor/monitor.c objects.

Sixth audit round

QEMU (qemu-vmi-ubuntu-26.10/):

- Live migration waits for the introspection socket to be closed even
  with async-unhook (the default): vmi_maybe_wait_for_unhook() forces
  the synchronous wait for VMI_INTERCEPT_MIGRATE, so the KVMI unhook
  completes before the migration starts.
- vmi_complete(): error_propagate(errp, i->init_error) instead of
  dereferencing errp, which can be NULL.
- char_socket_get_fd(): the QIOChannel is only cast to
  QIOChannelSocket after object_dynamic_cast(); with TLS it is a
  QIOChannelTLS and the "fd" property now returns -1 instead of
  aborting on the QOM type check.
- qmp_cont while a qmp_stop unhook is in progress: the delayed stop
  response is turned into an error ("Suspend canceled by resume")
  instead of reporting success for a VM that was resumed, and the
  socket reconnect time is restored once the socket is closed.
- Handshake: enough_bytes_for_handshake() accepts >= struct_size, and
  a struct_size above MAX_HANDSHAKE_SIZE is rejected immediately
  instead of stalling until the handshake timeout.

KVM (kvmi-fixed/):

- read_protect_gfn()/__rmap_read_protect(): read protection now
  properly unmaps the SPTE instead of clearing only the hardware
  present/read bit while keeping the MMU-present bit.  The old value
  left a malformed SPTE on AMD NPT, could trigger an EPT
  misconfiguration on Intel when execute stayed set, and its early-out
  ignored shadow_mmu_writable_mask.  The next access faults and is
  handled by the introspection code.
- kvm_set_cr3(): the PDPTRs are loaded only after CR3 was accepted by
  kvmi_cr_event() (and revalidated if the tool replaced it), so a
  denied or invalid CR3 cannot leave its PDPTRs behind.
- kvmi_free(): kvm->kvmi is cleared (WRITE_ONCE) before the structure
  is freed.
- KVMI_VCPU_GET_REGISTERS added to kvmi_msg_req_size(), so a truncated
  request is rejected before its header fields are read.
- The monitor callbacks choose the KVMI or KVM implementation from a
  per-vCPU monitor_owner task instead of a swapped function pointer, so
  a concurrent intercept change from another task is not misattributed
  to KVMI.
- kvmi_save_injected_event(): the exception vector is cleared when
  neither an exception nor an interrupt is injected (e.g. NMI
  reinjection), instead of reporting a stale vector.

Verification: the regenerated patches apply to the pristine sources
and reverse-apply to the fixed trees.  All touched kernel objects
compile without warnings with GCC 15.3 and CONFIG_KVM_INTROSPECTION=y
(including arch/x86/kvm/mmu/tdp_mmu.o), as do the QEMU
accel/kvm/vmi.c, monitor/qmp.c, monitor/monitor.c and
chardev/char-socket.c objects.

Seventh audit round (QEMU chardev)

- qemu_chr_socket_connected(): do not unregister the yank function on
  a failed socket connect.  It is only registered after a successful
  connection (tcp_chr_new_client()), and yank_unregister_function()
  aborts when it is not found.  This made QEMU abort at startup when
  the introspection tool was not yet listening on the VMI chardev.

Eighth audit round

Interface (interface/):

- libkvmi: enforce the 16-bit KVMI message size when building the
  SET_PAGE_ACCESS, WRITE_PHYSICAL, GET_REGISTERS, SET_XSAVE and event
  reply messages (hdr.size would silently wrap otherwise).
- libkvmi: drain the payload of replies that cannot be used (register
  reply size mismatch, error replies, failed event push), so the stream
  stays in sync for the following messages.
- libkvmi: do not discard readable data on POLLHUP (the final UNHOOK
  event is often followed by a hangup), and read events with the caller
  timeout instead of NOWAIT (a partial frame used to time out and leave
  the stream half-consumed).
- libkvmi: the listener Unix socket is created 0700 instead of 0777.
- libkvmi: the accept thread survives transient errors, the context is
  joined before being freed, and a committed batch is reset.
- libkvmi: stubs follow the -1/errno convention, VM events don't read
  vCPU data, and the example validates the handshake size, checks
  allocations and closes its sockets.
- kvmi-test.c: resume the VM before "stop" (a stop on a paused VM is no
  longer intercepted) and skip QMP greetings/events when waiting for a
  reply.

KVM (kvmi-fixed/):

- kvmi_arch_restore_interception(): disable the breakpoint, CR3 and
  descriptor interceptions only when KVMI enabled them.  The breakpoint
  control saves and restores the guest debug configuration that existed
  before, instead of clearing all KVM_GUESTDBG_* flags.
- CR/MSR intercept commands require the corresponding event to be
  allowed, and the singlestep command validates its input before the
  permission check.
- The pause request limit is checked atomically, and vcpu->kvmi is
  cleared with WRITE_ONCE().

QEMU (qemu-vmi-ubuntu-26.10/):

- vm_introspection_intercept(): do not latch suspend_pending when no
  introspection object exists.
- qmp_stop: only start the unhook cycle when the VM is running.
- Handshake: reject a struct_size smaller than the size field
  immediately, report an unsupported chardev separately from a missing
  reconnect, and cancel a previous handshake timer.

Ninth audit round (patch cleanup)

- qmp_cont: a resume that races with an in-progress unhook no longer
  reports "VMI: unhook in progress" as a QMP error; the VM is resumed
  anyway and the pending unhook finishes when the socket is closed.
- Both cumulative patches were regenerated from the pristine baseline:
  follow-up hunks that had been appended at the end of the files are
  folded into their per-file sections (one section per file), so they
  apply with git apply as well as with GNU patch.

Tenth audit round

KVM (kvmi-fixed/):

- kvmi_inject_pending_exception(): a pending reinjection no longer
  consumes the KVMI exception; it is injected on the next entry.
- kvmi_control_bp_intercept(): the hardware debug registers and DR7 are
  saved and restored together with guest_debug, and non-breakpoint
  flags changed in the meantime are preserved.  The disable path keeps
  the tracking state if the guest debug restore fails.
- kvmi_cmd_vcpu_control_events(): the event enable mask is updated
  around the intercept change, so an event cannot fire with a stale
  mask.
- kvmi_get()/kvmi_hook(): kvm->kvmi is accessed with READ_ONCE() and
  WRITE_ONCE().
- handle_vcpu_get_cpuid(): the reply is zero-initialized.

QEMU (qemu-vmi-ubuntu-26.10/):

- qmp_cont: a resume racing with an unhook is no longer reported as a
  QMP error (the VM is resumed anyway).
- migration_state_notifier(): does not re-enter an unhook wait that is
  already in progress (duplicate PREUNHOOK, leaked timer).
- suspend_pending is reset when the introspection object is finalized.
- prop_add_to_array(): uses a local Error instead of dereferencing errp.

Interface (interface/):

- libkvmi: setup_unix_socket() rejects an overlong path and no longer
  races between stat() and unlink(); a failed drain after an error reply
  marks the domain disconnected.
- kvmi-client: request() reports the bytes actually copied, the command
  handlers check the reply size, and xsave writes only the received
  bytes.
- kvmi-test: the QMP socket path is checked for truncation and reads
  retry on EINTR.
- hookguest: a socket path starting with a digit is no longer parsed as
  a vsock port.
- kvmi-listen.py: struct formats are explicitly little-endian.

Eleventh audit round (stress testing)

- KVMI read tracking now emulates every access to a read-tracked page,
  not only reads.  x86 cannot deny reads while allowing writes (on EPT,
  R=0 requires W=0), so a write fault used to map the page with R=0/W=1
  and trigger an EPT misconfiguration (found by stressing
  KVMI_VM_SET_PAGE_ACCESS on a live guest).
  kvm_mmu_apply_introspection_access() also clears the write bit when it
  clears the read bit.

Twelfth audit round

KVM (kvmi-fixed/):

- kvm_mmu_free_view_roots(): the check, the free and the clearing of a
  saved EPT-view root now run under mmu_lock.  The vCPU (obsolete roots)
  and a KVMI_VM_DESTROY_VIEW command could otherwise free the same root
  concurrently and double-put it.
- KVMI_EVENT_ACTION_CRASH now requests KVM_REQ_TRIPLE_FAULT in addition
  to setting KVM_EXIT_SHUTDOWN (kvmi_arch_shutdown_guest()).  For events
  handled in the introspection request loop (pause, hypercall, trap) the
  exit reason alone was overwritten by the next guest entry.
- KVMI_VM_SET_PAGE_ACCESS: the 32-bit view id is validated before it is
  truncated to the 16-bit internal type.
- kvmi_get_kvm_by_uuid(): kvm_get_kvm_safe() instead of kvm_get_kvm(), so
  a /dev/kvmmem bind cannot resurrect a VM whose refcount already
  reached zero during teardown.
- kvmi_arch_features(): views are only advertised when TDP is enabled,
  matching what kvmi_arch_switch_view() accepts.

QEMU (qemu-vmi-ubuntu-26.10/):

- The socket reconnect time is restored on MIG_EVENT_FAILED, not only
  from a later qmp_cont: a failed migration resumes with a direct
  vm_start() and used to leave the tool unable to reconnect.
- Only the response of "stop" can be delayed by the QMP dispatcher, and a
  pending response is never overwritten: HMP "stop" no longer arms a
  delay that captured the next unrelated QMP response.
- kvmi_hooked is set right after a successful HOOK ioctl and only
  cleared after a successful UNHOOK, so a failed rollback no longer
  makes QEMU forget the kernel is hooked.
- vm_start_time is set before the machine-ready notifier is registered
  (QMP-created objects can send the handshake synchronously).
- object-del keeps the user-created chardev (qemu_chr_fe_deinit false).
- The vmstate section requirement on the migration destination is
  documented in docs/system/vmi.rst.

Interface (interface/):

- libkvmi: the handshake has an overall deadline instead of a per-recv
  timeout, and kvmi_uninit() shuts down an in-progress handshake socket
  before joining the accept thread.
- libkvmi: dom->kvmmem_fd is protected by dom->lock (double close, fd
  leak and mmap of a recycled descriptor).
- libkvmi: recv_error_code() restores the converted errno after draining
  the error reply.
- libkvmi: stale/truncated replies are drained so the stream stays in
  sync; the handshake reply honors the callback's struct_size.
- libkvmi: kvmi_map_physical_page() returns MAP_FAILED on error and
  kvmi_unmap_physical_page() rejects NULL/MAP_FAILED.
- libkvmi: kvmi_wait_event() no longer blocks in read() while holding
  dom->lock; it only parses a message once it is fully buffered and fills
  the ring non-blockingly (MSG_DONTWAIT).
- libkvmi: kvmi_pause_all_vcpus() loop index, kvmi_create_ept_view()
  output check and the GET_REGISTERS reply-size limit.
- kvmi-client: strdup() result checked.
- protocol test: regression test for a partial event followed by the rest
  of the payload.

Selftest (kvmi_test.c):

- The oversized KVMI_VCPU_GET_REGISTERS request is actually sent (it was
  built and dropped), so the kernel reply-size limit is exercised.
- ioctl asserts no longer accept success when an error is expected; the
  SGDT/LGDT buffer is 10 bytes with proper constraints; the /dev/kvmmem
  check stays inside the mapping and uses a known pattern; struct
  kvm_regs is initialized; pthread_create/calloc results are checked; the
  cross-thread flag is atomic; the write-page size is bounded before it is
  truncated to 16 bits.
