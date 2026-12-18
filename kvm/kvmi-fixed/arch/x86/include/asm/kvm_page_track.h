/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_KVM_PAGE_TRACK_H
#define _ASM_X86_KVM_PAGE_TRACK_H

#include <linux/kvm_types.h>

enum kvm_page_track_mode {
	KVM_PAGE_TRACK_PREREAD,
	KVM_PAGE_TRACK_PREWRITE,
	KVM_PAGE_TRACK_WRITE,
	KVM_PAGE_TRACK_PREEXEC,
	KVM_PAGE_TRACK_MAX,
};

#ifdef CONFIG_KVM_EXTERNAL_WRITE_TRACKING
/*
 * The notifier represented by @kvm_page_track_notifier_node is linked into
 * the head which will be notified when guest is triggering the track event.
 *
 * Write access on the head is protected by kvm->mmu_lock, read access
 * is protected by track_srcu.
 */
struct kvm_page_track_notifier_head {
	struct srcu_struct track_srcu;
	struct hlist_head track_notifier_list;
};

struct kvm_page_track_notifier_node {
	struct hlist_node node;

	/*
	 * It is called when guest is reading the read-tracked page
	 * and the read emulation is about to happen.
	 */
	bool (*track_preread)(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			      int bytes,
			      struct kvm_page_track_notifier_node *node);

	/*
	 * It is called when guest is writing the write-tracked page
	 * and the write emulation hasn't happened yet.
	 */
	bool (*track_prewrite)(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			       const u8 *new, int bytes,
			       struct kvm_page_track_notifier_node *node);

	/*
	 * It is called when guest is writing the write-tracked page
	 * and write emulation is finished at that time.
	 *
	 * @vcpu: the vcpu where the write access happened.
	 * @gpa: the physical address written by guest.
	 * @gva: the virtual address written by guest.
	 * @new: the data was written to the address.
	 * @bytes: the written length.
	 * @node: this node
	 */
	void (*track_write)(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			    const u8 *new, int bytes,
			    struct kvm_page_track_notifier_node *node);

	/*
	 * It is called when guest is fetching from a exec-tracked page
	 * and the fetch emulation is about to happen.
	 */
	bool (*track_preexec)(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			      struct kvm_page_track_notifier_node *node);

	/*
	 * It is called when memory slot is being created.
	 */
	void (*track_create_slot)(struct kvm *kvm,
				  struct kvm_memory_slot *slot,
				  unsigned long npages,
				  struct kvm_page_track_notifier_node *node);

	/*
	 * It is called when memory slot is being moved or removed so that
	 * active protection for the pages in that slot can be dropped.
	 */
	void (*track_flush_slot)(struct kvm *kvm,
				 struct kvm_memory_slot *slot,
				 struct kvm_page_track_notifier_node *node);

	/*
	 * Invoked when a memory region is removed from the guest.  Or in KVM
	 * terms, when a memslot is deleted.
	 *
	 * @gfn:       base gfn of the region being removed
	 * @nr_pages:  number of pages in the to-be-removed region
	 * @node:      this node
	 */
	void (*track_remove_region)(gfn_t gfn, unsigned long nr_pages,
				    struct kvm_page_track_notifier_node *node);
};

int kvm_page_track_register_notifier(struct kvm *kvm,
				     struct kvm_page_track_notifier_node *n);
void kvm_page_track_unregister_notifier(struct kvm *kvm,
					struct kvm_page_track_notifier_node *n);

int kvm_write_track_add_gfn(struct kvm *kvm, gfn_t gfn);
int kvm_write_track_remove_gfn(struct kvm *kvm, gfn_t gfn);
#else
/*
 * Allow defining a node in a structure even if page tracking is disabled,
 * e.g. to play nice with testing headers via direct inclusion from the
 * command line.
 */
struct kvm_page_track_notifier_node {};
#endif /* CONFIG_KVM_EXTERNAL_WRITE_TRACKING */

#endif
