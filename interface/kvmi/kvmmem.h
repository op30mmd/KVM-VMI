/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI__LINUX_KVMMEM_H
#define _UAPI__LINUX_KVMMEM_H

/*
 * KVMI guest memory mapping device.
 *
 * /dev/kvmmem is bound to a guest by UUID (the one received in the QEMU
 * handshake) and mmap()ed with the guest physical address as the offset.
 */

#include <linux/ioctl.h>
#include <linux/types.h>

struct kvmmem_set_vm {
	__u8 uuid[16];
	__u8 padding[8];
};

#define KVMMEM_IOCTL_MAGIC 'M'

#define KVMMEM_IOCTL_SET_VM _IOW(KVMMEM_IOCTL_MAGIC, 0x00, struct kvmmem_set_vm)

#endif /* _UAPI__LINUX_KVMMEM_H */
