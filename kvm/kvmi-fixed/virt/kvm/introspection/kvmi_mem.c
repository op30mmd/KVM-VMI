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
 * references are kept in xarrays until the file is closed.  The PTEs
 * are special (raw PFN) mappings, so they don't get an rmap entry of
 * their own; the pinning is what keeps the pages alive.
 *
 * Mappings are invalidated when the memory slots of the guest change:
 * the memslot callbacks in kvmi.c call kvmi_mem_invalidate(), which zaps
 * the PTEs with unmap_mapping_range() and drops the pinned pages of that
 * range.  The remaining pinned pages are released when the introspection
 * channel is destroyed or the file is closed.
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
	/*
	 * gfn -> pinned struct page.  Read-only and writable mappings use
	 * separate caches: a page pinned for write may have gone through a
	 * COW break and be a different page than the one pinned for read.
	 */
	struct xarray pages_ro;
	struct xarray pages_rw;
	bool dead;
};

static LIST_HEAD(kvmmem_files);
static DEFINE_MUTEX(kvmmem_lock);

static void kvmmem_evict(struct kvmmem_file *f, unsigned long first,
			 unsigned long last);

/*
 * Get a reference to a guest page in the address space that owns the
 * guest memory (the device manager), not in the caller's address space
 * (the introspection tool).  gfn_to_page() would run GUP on current->mm
 * and either fail or, worse, pin the tool's own page when the two address
 * spaces happen to have a mapping at the same address.
 */
static struct page *kvmmem_pin_page(struct kvm *kvm, unsigned long hva,
				    bool write)
{
	struct page *page = NULL;
	unsigned int flags = write ? FOLL_WRITE : 0;

	if (kvmi_get_user_pages_remote(kvm->mm, hva, 1, flags, &page,
				      true) != 1)
		return NULL;

	return page;
}

static vm_fault_t kvmmem_fault(struct vm_fault *vmf)
{
	struct kvmmem_file *f = vmf->vma->vm_file->private_data;
	struct kvm_memory_slot *slot;
	struct xarray *cache;
	struct page *page;
	bool writable = false;
	bool write;
	unsigned long hva;
	pgprot_t prot;
	vm_fault_t ret;
	int idx;

	mutex_lock(&kvmmem_lock);
	if (f->dead || !f->kvm) {
		mutex_unlock(&kvmmem_lock);
		return VM_FAULT_SIGBUS;
	}

	idx = srcu_read_lock(&f->kvm->srcu);
	slot = gfn_to_memslot(f->kvm, vmf->pgoff);
	hva = gfn_to_hva_memslot_prot(slot, vmf->pgoff, &writable);
	if (kvm_is_error_hva(hva)) {
		srcu_read_unlock(&f->kvm->srcu, idx);
		mutex_unlock(&kvmmem_lock);
		return VM_FAULT_SIGBUS;
	}

	/*
	 * The PTE can be writable only if both the VMA and the memory slot
	 * are writable.  A write fault on a read-only slot cannot be
	 * satisfied; read faults still map the page read-only.
	 */
	write = writable && (vmf->vma->vm_flags & VM_WRITE);
	if ((vmf->flags & FAULT_FLAG_WRITE) && !write) {
		srcu_read_unlock(&f->kvm->srcu, idx);
		mutex_unlock(&kvmmem_lock);
		return VM_FAULT_SIGSEGV;
	}

	cache = write ? &f->pages_rw : &f->pages_ro;
	page = xa_load(cache, vmf->pgoff);
	if (!page) {
		page = kvmmem_pin_page(f->kvm, hva, write);
		if (!page) {
			srcu_read_unlock(&f->kvm->srcu, idx);
			mutex_unlock(&kvmmem_lock);
			return VM_FAULT_SIGBUS;
		}

		if (xa_err(xa_store(cache, vmf->pgoff, page,
				    GFP_KERNEL))) {
			unpin_user_page(page);
			srcu_read_unlock(&f->kvm->srcu, idx);
			mutex_unlock(&kvmmem_lock);
			return VM_FAULT_OOM;
		}
	}

	/*
	 * The tool may write through the PTE at any time, so the KVM memory
	 * slot is marked dirty when the writable mapping is created.  The
	 * dirty ring is per-vCPU and cannot be updated from this context;
	 * see kvmi_mark_page_dirty().
	 */
	if (write)
		kvmi_mark_page_dirty(f->kvm, slot, vmf->pgoff);

	srcu_read_unlock(&f->kvm->srcu, idx);

	/* The host page may be file backed: mark it dirty before it is written. */
	if (write)
		set_page_dirty_lock(page);

	prot = vmf->vma->vm_page_prot;
	if (!write)
		prot = vm_get_page_prot(vmf->vma->vm_flags & ~VM_WRITE);

	ret = vmf_insert_pfn_prot(vmf->vma, vmf->address, page_to_pfn(page),
				  prot);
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
	xa_init(&f->pages_ro);
	xa_init(&f->pages_rw);
	file->private_data = f;
	return 0;
}

static int kvmmem_release(struct inode *inode, struct file *file)
{
	struct kvmmem_file *f = file->private_data;

	mutex_lock(&kvmmem_lock);
	if (f->kvm) {
		list_del(&f->link);
		f->dead = true;
		unmap_mapping_range(file->f_mapping, 0, -1, 1);
	}
	kvmmem_evict(f, 0, ~0UL);
	xa_destroy(&f->pages_ro);
	xa_destroy(&f->pages_rw);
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
 * Drop the pinned pages in [first, last].  The PTEs must have been zapped
 * first: a raw PFN mapping does not hold a reference of its own.
 */
static void kvmmem_unpin_range(struct xarray *xa, unsigned long first,
			       unsigned long last)
{
	struct page *page;
	unsigned long index;

	xa_for_each_range(xa, index, page, first, last) {
		xa_erase(xa, index);
		unpin_user_page(page);
	}
}

static void kvmmem_evict(struct kvmmem_file *f, unsigned long first,
			 unsigned long last)
{
	kvmmem_unpin_range(&f->pages_ro, first, last);
	kvmmem_unpin_range(&f->pages_rw, first, last);
}

/*
 * Zap the mappings of [start, end) (guest physical addresses) and forget
 * the pages pinned for them, so that a later fault translates the GFN
 * again instead of reusing a page from a removed memory slot.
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
		kvmmem_evict(f, (unsigned long)start, (unsigned long)end - 1);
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
		kvmmem_evict(f, 0, ~0UL);
	}
	mutex_unlock(&kvmmem_lock);
}
