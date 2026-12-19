// SPDX-License-Identifier: GPL-2.0
/*
 * KVMI guest memory mapping device (/dev/kvmmem).
 *
 * The introspection tool maps guest physical memory directly in its own
 * address space instead of copying it through the KVMI socket.  The tool
 * binds the device file to a guest by UUID (the UUID it received in the
 * QEMU handshake) and mmaps it with the guest physical address as the
 * file offset.
 *
 * The guest pages are pinned when they are first mapped and the
 * references are kept in an xarray until the file is closed.  The PTEs
 * are special (raw PFN) mappings, so they don't get an rmap entry of
 * their own; the pinning is what keeps the pages alive.
 *
 * Mappings are invalidated when the memory slots of the guest change:
 * the memslot callbacks in kvmi.c call kvmi_mem_invalidate(), which zaps
 * the PTEs with unmap_mapping_range().  The pinned pages are released
 * when the file is closed.
 */
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>
#include <uapi/linux/kvmmem.h>
#include "kvmi_int.h"

struct kvmmem_file {
	struct file *file;
	struct kvm *kvm;
	struct list_head link;
	struct xarray pages;	/* gfn -> pinned struct page */
	bool dead;
};

static LIST_HEAD(kvmmem_files);
static DEFINE_MUTEX(kvmmem_lock);

static vm_fault_t kvmmem_fault(struct vm_fault *vmf)
{
	struct kvmmem_file *f = vmf->vma->vm_file->private_data;
	struct page *page;
	vm_fault_t ret;
	int idx;

	mutex_lock(&kvmmem_lock);
	if (f->dead || !f->kvm) {
		mutex_unlock(&kvmmem_lock);
		return VM_FAULT_SIGBUS;
	}

	page = xa_load(&f->pages, vmf->pgoff);
	if (!page) {
		idx = srcu_read_lock(&f->kvm->srcu);
		page = gfn_to_page(f->kvm, vmf->pgoff);
		srcu_read_unlock(&f->kvm->srcu, idx);

		if (!page) {
			mutex_unlock(&kvmmem_lock);
			return VM_FAULT_SIGBUS;
		}

		if (xa_err(xa_store(&f->pages, vmf->pgoff, page,
				    GFP_KERNEL))) {
			put_page(page);
			mutex_unlock(&kvmmem_lock);
			return VM_FAULT_OOM;
		}
	}

	ret = vmf_insert_pfn_prot(vmf->vma, vmf->address, page_to_pfn(page),
				  vmf->vma->vm_page_prot);
	mutex_unlock(&kvmmem_lock);

	return ret;
}

static const struct vm_operations_struct kvmmem_vm_ops = {
	.fault = kvmmem_fault,
};

static int kvmmem_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct kvmmem_file *f = file->private_data;
	unsigned long size = vma->vm_end - vma->vm_start;

	if (!f->kvm)
		return -ENODEV;

	/* The offset is the guest physical address. */
	if (vma->vm_pgoff + (size >> PAGE_SHIFT) < vma->vm_pgoff)
		return -EINVAL;

	vm_flags_set(vma, VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &kvmmem_vm_ops;
	return 0;
}

static int kvmmem_set_vm(struct kvmmem_file *f, void __user *arg)
{
	struct kvmmem_set_vm req;
	struct kvm *kvm;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;

	if (non_zero_padding(req.padding, ARRAY_SIZE(req.padding)))
		return -EINVAL;

	kvm = kvmi_get_kvm_by_uuid(req.uuid);
	if (!kvm)
		return -ENOENT;

	mutex_lock(&kvmmem_lock);
	if (f->kvm) {
		mutex_unlock(&kvmmem_lock);
		kvm_put_kvm(kvm);
		return -EBUSY;
	}
	f->kvm = kvm;
	list_add_tail(&f->link, &kvmmem_files);
	mutex_unlock(&kvmmem_lock);

	return 0;
}

static long kvmmem_ioctl(struct file *file, unsigned int cmd,
			 unsigned long arg)
{
	struct kvmmem_file *f = file->private_data;

	switch (cmd) {
	case KVMMEM_IOCTL_SET_VM:
		return kvmmem_set_vm(f, (void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static int kvmmem_open(struct inode *inode, struct file *file)
{
	struct kvmmem_file *f;

	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;

	f->file = file;
	INIT_LIST_HEAD(&f->link);
	xa_init(&f->pages);
	file->private_data = f;
	return 0;
}

static int kvmmem_release(struct inode *inode, struct file *file)
{
	struct kvmmem_file *f = file->private_data;
	struct page *page;
	unsigned long index;

	mutex_lock(&kvmmem_lock);
	if (f->kvm) {
		list_del(&f->link);
		f->dead = true;
		unmap_mapping_range(file->f_mapping, 0, -1, 1);
	}
	xa_for_each(&f->pages, index, page)
		put_page(page);
	xa_destroy(&f->pages);
	mutex_unlock(&kvmmem_lock);

	if (f->kvm)
		kvm_put_kvm(f->kvm);
	kfree(f);
	return 0;
}

static const struct file_operations kvmmem_fops = {
	.owner		= THIS_MODULE,
	.open		= kvmmem_open,
	.release	= kvmmem_release,
	.unlocked_ioctl	= kvmmem_ioctl,
	.mmap		= kvmmem_mmap,
	.llseek		= noop_llseek,
};

static struct miscdevice kvmmem_dev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "kvmmem",
	.fops	= &kvmmem_fops,
	.mode	= 0600,
};

int kvmi_mem_init(void)
{
	return misc_register(&kvmmem_dev);
}

void kvmi_mem_uninit(void)
{
	misc_deregister(&kvmmem_dev);
}

/*
 * Zap the mappings of [start, end) (guest physical addresses).
 * Over-invalidation is harmless: the PTEs are rebuilt on the next fault.
 */
void kvmi_mem_invalidate(struct kvm *kvm, gfn_t start, gfn_t end)
{
	struct kvmmem_file *f;
	loff_t off, len;

	if (start >= end)
		return;

	off = (loff_t)start << PAGE_SHIFT;
	len = (loff_t)(end - start) << PAGE_SHIFT;

	mutex_lock(&kvmmem_lock);
	list_for_each_entry(f, &kvmmem_files, link) {
		if (f->kvm != kvm)
			continue;
		unmap_mapping_range(f->file->f_mapping, off, len, 1);
	}
	mutex_unlock(&kvmmem_lock);
}

/*
 * The introspection channel is gone: no new faults are allowed and all
 * the mappings of this guest are dropped.  The files stay open until the
 * tool closes them (they still hold a reference to the guest).
 */
void kvmi_mem_destroy(struct kvm *kvm)
{
	struct kvmmem_file *f;

	mutex_lock(&kvmmem_lock);
	list_for_each_entry(f, &kvmmem_files, link) {
		if (f->kvm != kvm)
			continue;
		f->dead = true;
		unmap_mapping_range(f->file->f_mapping, 0, -1, 1);
	}
	mutex_unlock(&kvmmem_lock);
}
