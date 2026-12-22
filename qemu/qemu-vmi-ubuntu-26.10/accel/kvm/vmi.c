/*
 * VM Introspection
 *
 * Copyright (C) 2017-2020 Bitdefender S.R.L.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-types-qom.h"
#include "qapi/qapi-visit-qom.h"
#include "qapi/qmp-registry.h"
#include "qobject/qdict.h"
#include "qobject/qobject.h"
#include "qapi/visitor.h"
#include "qemu/error-report.h"
#include "qemu/host-utils.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "qemu/uuid.h"
#include "qom/object_interfaces.h"
#include "system/system.h"
#include "system/reset.h"
#include "system/runstate.h"
#include "system/kvm.h"
#include "crypto/secret.h"
#include "crypto/hash.h"
#include "chardev/char.h"
#include "chardev/char-fe.h"
#include "migration/vmstate.h"
#include "migration/misc.h"
#include "monitor/monitor.h"
#include "hw/i386/e820_memory_layout.h"

#include "system/vmi-intercept.h"
#include "system/vmi-handshake.h"

#define HANDSHAKE_TIMEOUT_SEC 10
#define UNHOOK_TIMEOUT_SEC 60

/*
 * Sanity limit for the handshake structure size sent by the introspection
 * tool.  The structure may grow in future versions, but a bogus size (e.g.
 * UINT32_MAX) must be rejected instead of stalling until the timeout.
 */
#define MAX_HANDSHAKE_SIZE 4096

typedef struct VMIntrospection {
    Object parent_obj;

    Error *init_error;

    char *chardevid;
    Chardev *chr;
    CharFrontend sock;
    bool connected;

    char *keyid;
    Object *key;
    uint8_t cookie_hash[QEMU_VMI_COOKIE_HASH_SIZE];
    bool key_with_cookie;

    qemu_vmi_from_introspector hsk_in;
    uint64_t hsk_in_read_pos;
    uint64_t hsk_in_read_size;
    GSource *hsk_timer;
    uint32_t handshake_timeout;

    int intercepted_action;
    GSource *unhook_timer;
    uint32_t unhook_timeout;
    bool async_unhook;

    int reconnect_time;

    int64_t vm_start_time;

    Notifier machine_ready;
    NotifierWithReturn migration_state_change;
    Notifier shutdown;
    bool machine_ready_registered;
    bool notifiers_registered;
    bool reset_registered;
    bool created_from_command_line;

    QemuCond socket_closed_cond;
    unsigned int unhook_waiters;

    bool qmp_pending;
    void *qmp_monitor;
    uint64_t qmp_session_id;
    QDict *qmp_rsp;

    bool kvmi_hooked;

    GArray *allowed_commands;
    GArray *allowed_events;
} VMIntrospection;

typedef struct VMIntrospectionClass {
    ObjectClass parent_class;
    uint32_t instance_counter;
    VMIntrospection *uniq;
} VMIntrospectionClass;

static const char *action_string[] = {
    "none",
    "suspend",
    "resume",
    "migrate",
};

static bool suspend_pending;

static __s32 all_IDs = -1;

#define TYPE_VM_INTROSPECTION "introspection"

OBJECT_DECLARE_TYPE(VMIntrospection, VMIntrospectionClass, VM_INTROSPECTION)

static guint timeout_seconds_to_ms(uint32_t timeout_sec)
{
    uint64_t timeout_ms = (uint64_t)timeout_sec * 1000;

    return timeout_ms > G_MAXUINT ? G_MAXUINT : (guint)timeout_ms;
}

static Error *vm_introspection_init(VMIntrospection *i);
static void disconnect_and_unhook_kvmi(VMIntrospection *i);
static bool vmi_maybe_wait_for_unhook(VMIntrospection *i,
                                      VMI_intercept_command action);

static bool vmi_unhook_pending(void *opaque)
{
    VMIntrospection *i = opaque;
    bool pending, locked = bql_locked();

    if (!locked) {
        bql_lock();
    }
    pending = i->connected;
    if (!locked) {
        bql_unlock();
    }

    return pending;
}

static void enable_socket_reconnect_after_close(VMIntrospection *i);

static int migration_state_notifier(NotifierWithReturn *notifier,
                                    MigrationEvent *e, Error **errp)
{
    VMIntrospection *i;
    bool locked;

    if (e->type != MIG_EVENT_SETUP && e->type != MIG_EVENT_FAILED)
        return 0;

    locked = bql_locked();
    if (!locked) {
        bql_lock();
    }

    i = container_of(notifier, VMIntrospection, migration_state_change);

    if (e->type == MIG_EVENT_SETUP) {
        /*
         * MIG_EVENT_SETUP can be emitted from the main thread (BQL held)
         * or from the migration thread (BQL not held).
         */

        /*
         * Do not re-enter while another thread already waits for the
         * socket to close (e.g. a synchronous qmp_stop): that would send a
         * second PREUNHOOK and leak the previous unhook timer.
         */
        if (i->connected && i->intercepted_action == VMI_INTERCEPT_NONE &&
            !i->unhook_waiters) {
            vmi_maybe_wait_for_unhook(i, VMI_INTERCEPT_MIGRATE);
        }
    } else if (e->type == MIG_EVENT_FAILED) {
        /*
         * The migration failed and the VM is about to resume: restore the
         * socket reconnect time disabled while the tool was unhooked for
         * the migration.  Otherwise the introspection tool could never
         * reconnect and the VM would silently run without it.
         */
        if (!suspend_pending) {
            enable_socket_reconnect_after_close(i);
        }
    }

    if (!locked) {
        bql_unlock();
    }

    return 0;
}

static void vmi_machine_ready(Notifier *notifier, void *data)
{
    VMIntrospection *i = container_of(notifier, VMIntrospection, machine_ready);

    i->init_error = vm_introspection_init(i);
    if (i->init_error) {
        Error *err = error_copy(i->init_error);

        error_report_err(err);
        if (i->created_from_command_line) {
            exit(1);
        }
    }
}

static void vmi_shutdown_notify(Notifier *notifier, void *data)
{
    VMIntrospection *i = container_of(notifier, VMIntrospection, shutdown);

    disconnect_and_unhook_kvmi(i);
}

static void update_vm_start_time(VMIntrospection *i)
{
    i->vm_start_time = qemu_clock_get_ms(QEMU_CLOCK_HOST) / 1000;
}

static void vmi_reset(void *opaque)
{
    VMIntrospection *i = opaque;

    if (i->connected) {
        info_report("VMI: Reset, closing the socket...");
    }

    disconnect_and_unhook_kvmi(i);

    update_vm_start_time(i);
}

static const VMStateDescription vmstate_introspection = {
    .name = "vm_introspection",
    .minimum_version_id = 1,
    .version_id = 1,
    .dev_unplug_pending = vmi_unhook_pending,
    .fields = (VMStateField[]) {
        VMSTATE_INT64(vm_start_time, VMIntrospection),
        VMSTATE_END_OF_LIST()
    }
};

static void vmi_complete(UserCreatable *uc, Error **errp)
{
    VMIntrospectionClass *ic = VM_INTROSPECTION_GET_CLASS(uc);
    VMIntrospection *i = VM_INTROSPECTION(uc);

    if (ic->instance_counter > 1) {
        error_setg(errp, "VMI: only one introspection object can be created");
        return;
    }

    if (!i->chardevid) {
        error_setg(errp, "VMI: chardev is not set");
        return;
    }

    /*
     * Set the start time before the machine-ready notifier can run: for
     * objects created through QMP the notifier fires immediately (the
     * machine is already initialized) and may send the handshake.
     */
    update_vm_start_time(i);

    i->machine_ready.notify = vmi_machine_ready;
    qemu_add_machine_init_done_notifier(&i->machine_ready);
    i->machine_ready_registered = true;

    /*
     * If the introspection object is created while parsing the command line,
     * the machine_ready callback will be called later. At that time,
     * if vm_introspection_init() fails, exit() will be called.
     *
     * If the introspection object is created through QMP, machine_init_done
     * is already set and qemu_add_machine_init_done_notifier() will
     * call our machine_done() callback. If vm_introspection_init() fails,
     * we don't call exit() and report the error back to the user.
     */
    if (i->init_error) {
        error_propagate(errp, i->init_error);
        i->init_error = NULL;
        return;
    }

    ic->uniq = i;

    vmstate_register(NULL, 0, &vmstate_introspection, i);

    migration_add_notifier(&i->migration_state_change,
                           migration_state_notifier);

    i->shutdown.notify = vmi_shutdown_notify;
    qemu_register_shutdown_notifier(&i->shutdown);

    qemu_register_reset(vmi_reset, i);
    i->reset_registered = true;

    i->notifiers_registered = true;
}

static void prop_set_chardev(Object *obj, const char *value, Error **errp)
{
    VMIntrospection *i = VM_INTROSPECTION(obj);

    g_free(i->chardevid);
    i->chardevid = g_strdup(value);
}

static void prop_set_key(Object *obj, const char *value, Error **errp)
{
    VMIntrospection *i = VM_INTROSPECTION(obj);

    g_free(i->keyid);
    i->keyid = g_strdup(value);
}

static bool prop_get_async_unhook(Object *obj, Error **errp)
{
    VMIntrospection *i = VM_INTROSPECTION(obj);

    return i->async_unhook;
}

static void prop_set_async_unhook(Object *obj, bool value, Error **errp)
{
    VMIntrospection *i = VM_INTROSPECTION(obj);

    i->async_unhook = value;
}

static void prop_get_uint32(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    uint32_t *value = opaque;

    visit_type_uint32(v, name, value, errp);
}

static void prop_set_uint32(Object *obj, Visitor *v, const char *name,
                            void *opaque, Error **errp)
{
    uint32_t *value = opaque;
    Error *local_err = NULL;

    visit_type_uint32(v, name, value, &local_err);
    if (local_err) {
        error_propagate(errp, local_err);
    }
}

static void prop_add_to_array(Object *obj, Visitor *v,
                              const char *name, void *opaque,
                              Error **errp)
{
    GArray *arr = opaque;
    uint32List *list = NULL, *l;
    Error *local_err = NULL;

    visit_type_uint32List(v, name, &list, &local_err);
    if (local_err) {
        goto out;
    }

    for (l = list; l; l = l->next) {
        if (l->value == (uint32_t)all_IDs) {
            error_setg(&local_err, "VMI: add %s: invalid id %u", name,
                       l->value);
            break;
        }
        g_array_append_val(arr, l->value);
    }

out:
    qapi_free_uint32List(list);
    error_propagate(errp, local_err);
}

static bool vmi_can_be_deleted(UserCreatable *uc)
{
    VMIntrospection *i = VM_INTROSPECTION(uc);

    return !i->connected && !i->unhook_waiters;
}

static void vmi_class_init(ObjectClass *oc, const void *data)
{
    UserCreatableClass *uc = USER_CREATABLE_CLASS(oc);

    uc->complete = vmi_complete;
    uc->can_be_deleted = vmi_can_be_deleted;
}

static void vmi_instance_init(Object *obj)
{
    VMIntrospectionClass *ic = VM_INTROSPECTION_GET_CLASS(obj);
    VMIntrospection *i = VM_INTROSPECTION(obj);

    ic->instance_counter++;

    i->created_from_command_line = !phase_check(PHASE_MACHINE_READY);

    object_property_add_str(obj, "chardev", NULL, prop_set_chardev);
    object_property_add_str(obj, "key", NULL, prop_set_key);

    i->allowed_commands = g_array_new(FALSE, FALSE, sizeof(uint32_t));
    object_property_add(obj, "command", "uint32",
                        NULL, prop_add_to_array,
                        NULL, i->allowed_commands);
    i->allowed_events = g_array_new(FALSE, FALSE, sizeof(uint32_t));
    object_property_add(obj, "event", "uint32",
                        NULL, prop_add_to_array,
                        NULL, i->allowed_events);

    i->handshake_timeout = HANDSHAKE_TIMEOUT_SEC;
    object_property_add(obj, "handshake-timeout", "uint32",
                        prop_get_uint32, prop_set_uint32,
                        NULL, &i->handshake_timeout);

    i->unhook_timeout = UNHOOK_TIMEOUT_SEC;
    object_property_add(obj, "unhook-timeout", "uint32",
                        prop_get_uint32, prop_set_uint32,
                        NULL, &i->unhook_timeout);

    i->async_unhook = true;
    object_property_add_bool(obj, "async-unhook",
                             prop_get_async_unhook,
                             prop_set_async_unhook);

    qemu_cond_init(&i->socket_closed_cond);
}

static void disconnect_chardev(VMIntrospection *i)
{
    if (i->connected) {
        qemu_chr_fe_disconnect(&i->sock);
    }
}

static void unhook_kvmi(VMIntrospection *i)
{
    if (i->kvmi_hooked) {
        if (kvm_vm_ioctl(kvm_state, KVM_INTROSPECTION_UNHOOK, NULL)) {
            error_report("VMI: ioctl/KVM_INTROSPECTION_UNHOOK failed, errno %d",
                         errno);
            return;
        }
        i->kvmi_hooked = false;
    }
}

static void disconnect_and_unhook_kvmi(VMIntrospection *i)
{
    disconnect_chardev(i);
    unhook_kvmi(i);
}

static void cancel_timer(GSource *timer)
{
    if (timer) {
        g_source_destroy(timer);
        g_source_unref(timer);
    }
}

static void cancel_handshake_timer(VMIntrospection *i)
{
    cancel_timer(i->hsk_timer);
    i->hsk_timer = NULL;
}

static void cancel_unhook_timer(VMIntrospection *i)
{
    cancel_timer(i->unhook_timer);
    i->unhook_timer = NULL;
}

static void vmi_instance_finalize(Object *obj)
{
    VMIntrospectionClass *ic = VM_INTROSPECTION_GET_CLASS(obj);
    VMIntrospection *i = VM_INTROSPECTION(obj);

    if (i->allowed_commands) {
        g_array_free(i->allowed_commands, TRUE);
    }
    if (i->allowed_events) {
        g_array_free(i->allowed_events, TRUE);
    }

    g_free(i->chardevid);
    g_free(i->keyid);

    /*
     * The object can be deleted through QMP (object-del): make sure no
     * subsystem keeps a pointer to it.
     */
    if (i->machine_ready_registered) {
        qemu_remove_machine_init_done_notifier(&i->machine_ready);
        i->machine_ready_registered = false;
    }
    if (i->notifiers_registered) {
        migration_remove_notifier(&i->migration_state_change);
        qemu_unregister_shutdown_notifier(&i->shutdown);
        vmstate_unregister(NULL, &vmstate_introspection, i);
        i->notifiers_registered = false;
    }
    if (i->reset_registered) {
        qemu_unregister_reset(vmi_reset, i);
        i->reset_registered = false;
    }

    cancel_unhook_timer(i);
    cancel_handshake_timer(i);

    if (i->chr) {
        qemu_chr_fe_deinit(&i->sock, false);
    }

    error_free(i->init_error);

    qobject_unref(i->qmp_rsp);
    i->qmp_rsp = NULL;
    i->qmp_monitor = NULL;

    /* the pending suspension state dies with the object */
    suspend_pending = false;

    qemu_cond_destroy(&i->socket_closed_cond);

    ic->instance_counter--;
    if (!ic->instance_counter) {
        ic->uniq = NULL;
    }
}

static const TypeInfo info = {
    .name              = TYPE_VM_INTROSPECTION,
    .parent            = TYPE_OBJECT,
    .class_init        = vmi_class_init,
    .class_size        = sizeof(VMIntrospectionClass),
    .instance_size     = sizeof(VMIntrospection),
    .instance_finalize = vmi_instance_finalize,
    .instance_init     = vmi_instance_init,
    .interfaces        = (InterfaceInfo[]){
        {TYPE_USER_CREATABLE},
        {}
    }
};

static void register_types(void)
{
    type_register_static(&info);
}

type_init(register_types);

static uint64_t max_gpa(void)
{
    struct e820_entry *table = NULL;
    uint64_t max = 0;
    int n, i;

    n = e820_get_table(&table);
    for (i = 0; i < n; i++) {
        uint64_t addr = table[i].address;
        uint64_t len = table[i].length;
        uint64_t end;

        if (table[i].type != E820_RAM || !len) {
            continue;
        }

        if (uadd64_overflow(addr, len, &end)) {
            end = UINT64_MAX;
        }
        if (end > max) {
            max = end;
        }
    }

    return max;
}

static bool send_handshake_info(VMIntrospection *i, Error **errp)
{
    qemu_vmi_to_introspector send = {};
    const char *vm_name;
    int r;

    send.struct_size = sizeof(send);
    send.start_time = i->vm_start_time;
    memcpy(&send.uuid, &qemu_uuid, sizeof(send.uuid));
    vm_name = qemu_get_vm_name();
    if (vm_name) {
        snprintf(send.name, sizeof(send.name), "%s", vm_name);
        send.name[sizeof(send.name) - 1] = 0;
    }
    send.max_gpa = max_gpa();

    r = qemu_chr_fe_write_all(&i->sock, (uint8_t *)&send, sizeof(send));
    if (r != sizeof(send)) {
        error_setg_errno(errp, errno, "VMI: error writing to '%s'",
                         i->chardevid);
        return false;
    }

    /* tcp_chr_write may call tcp_chr_disconnect/CHR_EVENT_CLOSED */
    if (!i->connected) {
        error_setg(errp, "VMI: qemu_chr_fe_write_all() failed");
        return false;
    }

    return true;
}

static bool validate_handshake_cookie(VMIntrospection *i)
{
    if (!i->key_with_cookie) {
        return true;
    }

    return 0 == memcmp(&i->cookie_hash, &i->hsk_in.cookie_hash,
                       sizeof(i->cookie_hash));
}

static bool validate_handshake(VMIntrospection *i, Error **errp)
{
    uint32_t min_accepted_size;

    min_accepted_size = offsetof(qemu_vmi_from_introspector, cookie_hash)
                        + QEMU_VMI_COOKIE_HASH_SIZE;

    if (i->hsk_in.struct_size < min_accepted_size) {
        error_setg(errp, "VMI: not enough or invalid handshake data");
        return false;
    }

    if (!validate_handshake_cookie(i)) {
        error_setg(errp, "VMI: received cookie doesn't match");
        return false;
    }

    /*
     * Check hsk_in.struct_size and sizeof(hsk_in) before accessing any
     * other fields. We might get fewer bytes from applications using
     * old versions if we extended the qemu_vmi_from_introspector structure.
     */

    return true;
}

static bool set_allowed_features(int ioctl, GArray *allowed, Error **errp)
{
    struct kvm_introspection_feature feature;
    gint i;

    feature.allow = 1;

    if (allowed->len == 0) {
        feature.id = all_IDs;
        if (kvm_vm_ioctl(kvm_state, ioctl, &feature)) {
            goto out_err;
        }
    } else {
        for (i = 0; i < allowed->len; i++) {
            feature.id = g_array_index(allowed, uint32_t, i);
            if (kvm_vm_ioctl(kvm_state, ioctl, &feature)) {
                goto out_err;
            }
        }
    }

    return true;

out_err:
    error_setg_errno(errp, errno,
                     "VMI: feature %d with id %d failed",
                     ioctl, feature.id);
    return false;
}

static bool connect_kernel(VMIntrospection *i, Error **errp)
{
    struct kvm_introspection_hook kernel;
    int fd;

    fd = object_property_get_int(OBJECT(i->chr), "fd", NULL);
    if (fd < 0) {
        error_setg(errp, "VMI: chardev '%s' is not connected",
                   i->chardevid);
        return false;
    }

    memset(&kernel, 0, sizeof(kernel));
    memcpy(kernel.uuid, &qemu_uuid, sizeof(kernel.uuid));
    kernel.fd = fd;

    if (kvm_vm_ioctl(kvm_state, KVM_INTROSPECTION_HOOK, &kernel)) {
        error_setg_errno(errp, errno,
                         "VMI: ioctl/KVM_INTROSPECTION_HOOK failed");
        if (errno == EPERM) {
            error_append_hint(errp,
                              "Reload the kvm module with kvm.introspection=on\n");
        }

        return false;
    }

    /*
     * The kernel is hooked from now on: remember it before anything else
     * can fail, so that the normal teardown paths retry the unhook.
     */
    i->kvmi_hooked = true;

    if (!set_allowed_features(KVM_INTROSPECTION_COMMAND,
                              i->allowed_commands, errp)) {
        goto error;
    }

    if (!set_allowed_features(KVM_INTROSPECTION_EVENT,
                              i->allowed_events, errp)) {
        goto error;
    }

    info_report("VMI: machine hooked");

    return true;

error:
    unhook_kvmi(i);

    return false;
}

static void enable_socket_reconnect(VMIntrospection *i)
{
    if (i->reconnect_time) {
        info_report("VMI: re-enable socket reconnect");
        qemu_chr_fe_reconnect_time(&i->sock, i->reconnect_time);
        qemu_chr_fe_disconnect(&i->sock);
        i->reconnect_time = 0;
    }
}

static void maybe_disable_socket_reconnect(VMIntrospection *i)
{
    if (i->reconnect_time == 0) {
        info_report("VMI: disable socket reconnect");
        i->reconnect_time = qemu_chr_fe_reconnect_time(&i->sock, 0);
    }
}

/*
 * Restore the reconnect time after CHR_EVENT_CLOSED.  Unlike
 * enable_socket_reconnect(), the socket is already closed here, so it must
 * not be disconnected again (the chardev event runs under chr_write_lock).
 */
static void enable_socket_reconnect_after_close(VMIntrospection *i)
{
    if (i->reconnect_time) {
        info_report("VMI: re-enable socket reconnect");
        qemu_chr_fe_reconnect_time(&i->sock, i->reconnect_time);
        i->reconnect_time = 0;
    }
}

static void continue_with_the_intercepted_action(VMIntrospection *i)
{
    int action = i->intercepted_action;

    i->intercepted_action = VMI_INTERCEPT_NONE;

    switch (action) {
    case VMI_INTERCEPT_NONE:
        break;
    case VMI_INTERCEPT_SUSPEND:
        /*
         * qmp_cont may have already resumed the VM while the unhook was
         * still in progress.  In that case suspend_pending is cleared and
         * the VM must not be stopped.
         */
        if (suspend_pending) {
            vm_stop(RUN_STATE_PAUSED);
        } else if (i->qmp_rsp) {
            Error *err = NULL;

            /*
             * The stop was canceled by a resume: do not report success
             * for a suspension that never happened.
             */
            error_setg(&err, "Suspend canceled by resume");
            qobject_unref(i->qmp_rsp);
            i->qmp_rsp = qmp_error_response(err);
        }
        break;
    case VMI_INTERCEPT_MIGRATE:
        break;
    default:
        error_report("VMI: %s: unexpected action %d", __func__, action);
        break;
    }

    if (action != VMI_INTERCEPT_NONE) {
        const char *name = action >= 0 && action < (int)ARRAY_SIZE(action_string)
                           ? action_string[action] : "unknown";

        info_report("VMI: continue with '%s'", name);
    }

    i->qmp_pending = false;

    if (i->qmp_rsp) {
        monitor_qmp_respond_later(i->qmp_monitor, i->qmp_session_id,
                                  i->qmp_rsp);
        i->qmp_monitor = NULL;
        i->qmp_session_id = 0;
        i->qmp_rsp = NULL;
    }

    /*
     * A resume that arrived while the unhook was in progress could not
     * re-enable the socket reconnect; do it now that the socket is closed.
     */
    if (!suspend_pending && !migration_is_running())
        enable_socket_reconnect_after_close(i);
}

/*
 * We should read only the handshake structure,
 * which might have a different size than what we expect.
 */
static int vmi_chr_can_read(void *opaque)
{
    VMIntrospection *i = opaque;
    uint64_t remaining;

    if (i->hsk_timer == NULL || !i->connected) {
        return 0;
    }

    /* first, we read the incoming structure size */
    if (i->hsk_in_read_pos == 0) {
        return sizeof(i->hsk_in.struct_size);
    }

    /* validate the incoming structure size */
    if (i->hsk_in.struct_size < sizeof(i->hsk_in.struct_size) ||
        i->hsk_in_read_pos >= i->hsk_in.struct_size) {
        return 0;
    }

    /* read the rest of the incoming structure, clamped to INT_MAX */
    remaining = i->hsk_in.struct_size - i->hsk_in_read_pos;
    return remaining > INT_MAX ? INT_MAX : (int)remaining;
}

static bool enough_bytes_for_handshake(VMIntrospection *i)
{
    return i->hsk_in_read_pos  >= sizeof(i->hsk_in.struct_size)
        && i->hsk_in_read_size >= i->hsk_in.struct_size;
}

static bool validate_and_connect(VMIntrospection *i, Error **errp)
{
    if (!validate_handshake(i, errp)) {
        return false;
    }

    if (!connect_kernel(i, errp)) {
        return false;
    }

    return true;
}

static void vmi_chr_read(void *opaque, const uint8_t *buf, int size)
{
    VMIntrospection *i = opaque;
    size_t to_read;

    i->hsk_in_read_size += size;

    to_read = sizeof(i->hsk_in) - i->hsk_in_read_pos;
    if (to_read > size) {
        to_read = size;
    }

    if (to_read) {
        memcpy((uint8_t *)&i->hsk_in + i->hsk_in_read_pos, buf, to_read);
        i->hsk_in_read_pos += to_read;
    }

    /* reject an invalid structure size instead of waiting for the timeout */
    if (i->hsk_in_read_pos >= sizeof(i->hsk_in.struct_size) &&
        (i->hsk_in.struct_size < sizeof(i->hsk_in.struct_size) ||
         i->hsk_in.struct_size > MAX_HANDSHAKE_SIZE)) {
        warn_report("VMI: invalid handshake size %u",
                    (unsigned)i->hsk_in.struct_size);
        cancel_handshake_timer(i);
        qemu_chr_fe_disconnect(&i->sock);
        return;
    }

    if (enough_bytes_for_handshake(i)) {
        Error *local_err = NULL;

        cancel_handshake_timer(i);

        if (!validate_and_connect(i, &local_err)) {
            error_append_hint(&local_err, "reconnecting\n");
            warn_report_err(local_err);
            qemu_chr_fe_disconnect(&i->sock);
        }
    }
}

static gboolean vmi_hsk_timeout(gpointer opaque)
{
    VMIntrospection *i = opaque;
    GSource *timer = i->hsk_timer;

    warn_report("VMI: the handshake takes too long");
    disconnect_and_unhook_kvmi(i);

    /*
     * Disconnecting may have synchronously cancelled the timer (and set
     * i->hsk_timer to NULL).  Only drop our reference if it is still ours.
     */
    if (i->hsk_timer == timer) {
        i->hsk_timer = NULL;
        g_source_unref(timer);
    }
    return G_SOURCE_REMOVE;
}

static void vmi_start_handshake(void *opaque)
{
    VMIntrospection *i = opaque;
    Error *local_err = NULL;

    if (!send_handshake_info(i, &local_err)) {
        error_append_hint(&local_err, "reconnecting\n");
        warn_report_err(local_err);
        qemu_chr_fe_disconnect(&i->sock);
        return;
    }

    info_report("VMI: handshake started");
}

static void vmi_chr_event_open(VMIntrospection *i)
{
    i->connected = true;

    if (suspend_pending || migration_is_running()) {
        info_report("VMI: %s: too soon (suspend=%d, migrate=%d)",
                    __func__, suspend_pending, migration_is_running());
        maybe_disable_socket_reconnect(i);
        qemu_chr_fe_disconnect(&i->sock);
        return;
    }

    memset(&i->hsk_in, 0, sizeof(i->hsk_in));
    i->hsk_in_read_pos = 0;
    i->hsk_in_read_size = 0;

    cancel_handshake_timer(i);

    i->hsk_timer = qemu_chr_timeout_add_ms(i->chr,
                                          timeout_seconds_to_ms(i->handshake_timeout),
                                          vmi_hsk_timeout, i);

    vmi_start_handshake(i);
}

static void vmi_chr_event_closed(VMIntrospection *i)
{
    i->connected = false;
    qemu_cond_broadcast(&i->socket_closed_cond);

    if (i->kvmi_hooked) {
        warn_report("VMI: introspection tool disconnected");
        disconnect_and_unhook_kvmi(i);
    }

    cancel_unhook_timer(i);
    cancel_handshake_timer(i);

    if (suspend_pending || migration_is_running()) {
        maybe_disable_socket_reconnect(i);
    }

    /*
     * Always finish a pending interception: qmp_cont may have cleared
     * suspend_pending while the unhook was still in progress, and the
     * delayed QMP response must still be delivered.
     */
    continue_with_the_intercepted_action(i);
}

static void vmi_chr_event(void *opaque, QEMUChrEvent event)
{
    VMIntrospection *i = opaque;

    switch (event) {
    case CHR_EVENT_OPENED:
        vmi_chr_event_open(i);
        break;
    case CHR_EVENT_CLOSED:
        vmi_chr_event_closed(i);
        break;
    default:
        break;
    }
}

static gboolean unhook_timeout_cbk(gpointer opaque)
{
    VMIntrospection *i = opaque;
    GSource *timer = i->unhook_timer;

    warn_report("VMI: the introspection tool is too slow");
    disconnect_and_unhook_kvmi(i);

    if (i->unhook_timer == timer) {
        i->unhook_timer = NULL;
        g_source_unref(timer);
    }
    return G_SOURCE_REMOVE;
}

static VMIntrospection *vm_introspection_object(void)
{
    VMIntrospectionClass *ic;

    ic = VM_INTROSPECTION_CLASS(object_class_by_name(TYPE_VM_INTROSPECTION));

    return ic ? ic->uniq : NULL;
}

bool vm_introspection_qmp_delay(void *mon, QDict *rsp)
{
    VMIntrospection *i = vm_introspection_object();
    bool intercepted;

    /*
     * Only delay the response of the QMP command that triggered the
     * suspension (qmp_stop), not every command dispatched while the
     * interception is pending: the pending response would be overwritten
     * and its client would never be answered.
     */
    intercepted = i && i->qmp_pending && !i->qmp_rsp &&
                  i->intercepted_action == VMI_INTERCEPT_SUSPEND;

    if (i) {
        i->qmp_pending = false;

        if (intercepted) {
            i->qmp_monitor = mon;
            i->qmp_session_id = monitor_qmp_session_id(mon);
            i->qmp_rsp = rsp;
        }
    }

    return intercepted;
}

/*
 * This ioctl succeeds only when KVM signals the introspection tool.
 * (the socket is connected and the event was sent without error).
 */
static bool signal_introspection_tool_to_unhook(VMIntrospection *i)
{
    int err;

    err = kvm_vm_ioctl(kvm_state, KVM_INTROSPECTION_PREUNHOOK, NULL);

    return !err;
}

static bool record_intercept_action(VMI_intercept_command action)
{
    switch (action) {
    case VMI_INTERCEPT_SUSPEND:
        suspend_pending = true;
        break;
    case VMI_INTERCEPT_RESUME:
        suspend_pending = false;
        break;
    default:
        return false;
    }

    return true;
}

static void wait_until_the_socket_is_closed(VMIntrospection *i)
{
    assert(bql_locked());

    info_report("VMI: start waiting until socket is closed");

    i->unhook_waiters++;
    if (migration_is_running() && migration_thread_is_self()) {
        /*
         * The migration thread must not run the main loop.  Release the
         * BQL while waiting for the main loop to deliver CHR_EVENT_CLOSED,
         * which wakes us up via socket_closed_cond.
         */
        while (i->connected) {
            qemu_cond_wait_bql(&i->socket_closed_cond);
        }
    } else {
        while (i->connected) {
            main_loop_wait(false);
        }
    }
    i->unhook_waiters--;

    info_report("VMI: continue with the intercepted action");

    maybe_disable_socket_reconnect(i);
}

static bool vmi_maybe_wait_for_unhook(VMIntrospection *i,
                                      VMI_intercept_command action)
{
    if (!signal_introspection_tool_to_unhook(i)) {
        disconnect_and_unhook_kvmi(i);
        return false;
    }

    i->unhook_timer = qemu_chr_timeout_add_ms(i->chr,
                                             timeout_seconds_to_ms(i->unhook_timeout),
                                             unhook_timeout_cbk, i);

    /*
     * Migration must not start while the introspection tool is still
     * hooked: wait for the socket to be closed even when async-unhook is
     * enabled.  The unhook timeout bounds the wait.
     */
    if (!i->async_unhook || action == VMI_INTERCEPT_MIGRATE) {
        wait_until_the_socket_is_closed(i);
        return false;
    }

    i->intercepted_action = action;
    return true;
}

static bool intercept_action(VMIntrospection *i,
                             VMI_intercept_command action, Error **errp)
{
    if (i->intercepted_action != VMI_INTERCEPT_NONE || i->unhook_waiters) {
        /*
         * A resume always takes effect (qmp_cont has already resumed the
         * VM), so it must not fail: the pending unhook is finished by the
         * socket close handler, which also restores the reconnect time.
         */
        if (action == VMI_INTERCEPT_RESUME) {
            info_report("VMI: unhook in progress");
            return false;
        }
        error_setg(errp, "VMI: unhook in progress");
        return false;
    }

    switch (action) {
    case VMI_INTERCEPT_RESUME:
        enable_socket_reconnect(i);
        return false;
    default:
        break;
    }

    return vmi_maybe_wait_for_unhook(i, action);
}

bool vm_introspection_intercept(VMI_intercept_command action, Error **errp)
{
    VMIntrospection *i = vm_introspection_object();
    bool intercepted = false;

    if (i && record_intercept_action(action)) {
        info_report("VMI: intercept command: %s", action_string[action]);

        intercepted = intercept_action(i, action, errp);

        if (action == VMI_INTERCEPT_RESUME) {
            i->qmp_pending = false;
        } else if (intercepted) {
            /* the response of this command is delayed until unhook */
            i->qmp_pending = true;
        }

        info_report("VMI: intercept action: %s",
                    intercepted ? "delayed" : "continue");
    }

    return intercepted;
}

static bool make_cookie_hash(const char *key_id, uint8_t *cookie_hash,
                             Error **errp)
{
    uint8_t *cookie = NULL, *hash = NULL;
    size_t cookie_size, hash_size = 0;
    bool done = false;

    if (qcrypto_secret_lookup(key_id, &cookie, &cookie_size, errp) == 0
            && qcrypto_hash_bytes(QCRYPTO_HASH_ALGO_SHA1,
                                  (const char *)cookie, cookie_size,
                                  &hash, &hash_size, errp) == 0) {
        if (hash_size == QEMU_VMI_COOKIE_HASH_SIZE) {
            memcpy(cookie_hash, hash, QEMU_VMI_COOKIE_HASH_SIZE);
            done = true;
        } else {
            error_setg(errp, "VMI: hash algorithm size mismatch");
        }
    }

    g_free(cookie);
    g_free(hash);

    return done;
}

static Error *vm_introspection_init(VMIntrospection *i)
{
    Error *err = NULL;
    int kvmi_version;
    int reconnect;
    Chardev *chr;

    if (!kvm_enabled()) {
        error_setg(&err, "VMI: missing KVM support");
        return err;
    }

    kvmi_version = kvm_check_extension(kvm_state, KVM_CAP_INTROSPECTION);
    if (kvmi_version <= 0) {
        error_setg(&err,
                   "VMI: missing kernel built with CONFIG_KVM_INTROSPECTION");
        return err;
    }

    if (i->keyid) {
        if (!make_cookie_hash(i->keyid, i->cookie_hash, &err)) {
            return err;
        }
        i->key_with_cookie = true;
    } else {
        warn_report("VMI: the introspection tool won't be 'authenticated'");
    }

    chr = qemu_chr_find(i->chardevid);
    if (!chr) {
        error_setg(&err, "VMI: device '%s' not found", i->chardevid);
        return err;
    }

    if (!qemu_chr_fe_init(&i->sock, chr, &err)) {
        error_append_hint(&err, "VMI: device '%s' not initialized\n",
                          i->chardevid);
        return err;
    }

    i->chr = chr;

    reconnect = qemu_chr_fe_reconnect_time(&i->sock, -1);
    if (reconnect < 0) {
        error_setg(&err, "VMI: chardev '%s' does not support reconnect",
                   i->chardevid);
        return err;
    }
    if (reconnect == 0) {
        error_setg(&err, "VMI: missing reconnect for '%s'", i->chardevid);
        return err;
    }

    qemu_chr_fe_set_handlers(&i->sock, vmi_chr_can_read, vmi_chr_read,
                             vmi_chr_event, NULL, i, NULL, true);

    /*
     * The reconnect timer is triggered by either machine init or by a chardev
     * disconnect. For the QMP creation, when the machine is already started,
     * use an artificial disconnect just to restart the timer.
     */
    if (!i->created_from_command_line) {
        qemu_chr_fe_disconnect(&i->sock);
    }

    return NULL;
}
