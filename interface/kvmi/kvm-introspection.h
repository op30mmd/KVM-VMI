/*
 * KVM introspection ioctls and structures.
 *
 * Mirror of the introspection part of include/uapi/linux/kvm.h from the
 * KVMI kernel tree (KVM_CAP_INTROSPECTION = 252, ioctls 0xd6-0xda).
 * Included here for documentation; do not include it in a build together
 * with <linux/kvm.h>.
 */
#ifndef KVM_INTROSPECTION_ABI_H
#define KVM_INTROSPECTION_ABI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define KVMIO 0xAE

/* check for this capability with KVM_CHECK_EXTENSION; returns the KVMI
 * protocol version (currently 1) when kvm.introspection=1 */
#define KVM_CAP_INTROSPECTION 252

struct kvm_introspection_hook {
	__s32 fd;      /* connected socket handed over to KVM */
	__u32 padding; /* must be zero */
	__u8 uuid[16]; /* introspected VM UUID */
};

struct kvm_introspection_feature {
	__u32 allow;
	__s32 id;      /* KVMI command/event id, -1 for all */
};

#define KVM_INTROSPECTION_HOOK      _IOW(KVMIO, 0xd6, struct kvm_introspection_hook)
#define KVM_INTROSPECTION_UNHOOK    _IO(KVMIO, 0xd7)
#define KVM_INTROSPECTION_COMMAND   _IOW(KVMIO, 0xd8, struct kvm_introspection_feature)
#define KVM_INTROSPECTION_EVENT     _IOW(KVMIO, 0xd9, struct kvm_introspection_feature)
#define KVM_INTROSPECTION_PREUNHOOK _IO(KVMIO, 0xda)

#endif /* KVM_INTROSPECTION_ABI_H */
