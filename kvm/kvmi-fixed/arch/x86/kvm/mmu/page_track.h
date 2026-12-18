/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KVM_X86_PAGE_TRACK_H
#define __KVM_X86_PAGE_TRACK_H

#include <linux/kvm_host.h>

#include <asm/kvm_page_track.h>

bool kvm_page_track_write_tracking_enabled(struct kvm *kvm);
int kvm_page_track_write_tracking_alloc(struct kvm_memory_slot *slot);

void kvm_page_track_free_memslot(struct kvm_memory_slot *slot);
int kvm_page_track_create_memslot(struct kvm *kvm,
				  struct kvm_memory_slot *slot,
				  unsigned long npages);

void __kvm_write_track_add_gfn(struct kvm *kvm, struct kvm_memory_slot *slot,
			       gfn_t gfn);
void __kvm_write_track_remove_gfn(struct kvm *kvm,
				  struct kvm_memory_slot *slot, gfn_t gfn);

bool kvm_gfn_is_write_tracked(struct kvm *kvm,
			      const struct kvm_memory_slot *slot, gfn_t gfn);

void kvm_slot_page_track_add_page(struct kvm *kvm,
				  struct kvm_memory_slot *slot, gfn_t gfn,
				  enum kvm_page_track_mode mode);
void kvm_slot_page_track_remove_page(struct kvm *kvm,
				     struct kvm_memory_slot *slot, gfn_t gfn,
				     enum kvm_page_track_mode mode);
bool kvm_slot_page_track_is_active(struct kvm *kvm,
				   const struct kvm_memory_slot *slot, gfn_t gfn,
				   enum kvm_page_track_mode mode);

#ifdef CONFIG_KVM_EXTERNAL_WRITE_TRACKING
int kvm_page_track_init(struct kvm *kvm);
void kvm_page_track_cleanup(struct kvm *kvm);

void __kvm_page_track_write(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			    const u8 *new, int bytes);
void kvm_page_track_delete_slot(struct kvm *kvm, struct kvm_memory_slot *slot);
void kvm_page_track_flush_slot(struct kvm *kvm, struct kvm_memory_slot *slot);

bool kvm_page_track_preread(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			    int bytes);
bool kvm_page_track_prewrite(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva,
			     const u8 *new, int bytes);
bool kvm_page_track_preexec(struct kvm_vcpu *vcpu, gpa_t gpa, gva_t gva);

static inline bool kvm_page_track_has_external_user(struct kvm *kvm)
{
	return !hlist_empty(&kvm->arch.track_notifier_head.track_notifier_list);
}
#else
static inline int kvm_page_track_init(struct kvm *kvm) { return 0; }
static inline void kvm_page_track_cleanup(struct kvm *kvm) { }

static inline void __kvm_page_track_write(struct kvm_vcpu *vcpu, gpa_t gpa,
					  gva_t gva, const u8 *new, int bytes) { }
static inline void kvm_page_track_delete_slot(struct kvm *kvm,
					      struct kvm_memory_slot *slot) { }
static inline void kvm_page_track_flush_slot(struct kvm *kvm,
					     struct kvm_memory_slot *slot) { }

static inline bool kvm_page_track_preread(struct kvm_vcpu *vcpu, gpa_t gpa,
					  gva_t gva, int bytes) { return true; }
static inline bool kvm_page_track_prewrite(struct kvm_vcpu *vcpu, gpa_t gpa,
					   gva_t gva, const u8 *new,
					   int bytes) { return true; }
static inline bool kvm_page_track_preexec(struct kvm_vcpu *vcpu, gpa_t gpa,
					  gva_t gva) { return true; }

static inline bool kvm_page_track_has_external_user(struct kvm *kvm) { return false; }

#endif /* CONFIG_KVM_EXTERNAL_WRITE_TRACKING */

static inline void kvm_page_track_write(struct kvm_vcpu *vcpu, gpa_t gpa,
					gva_t gva, const u8 *new, int bytes)
{
	__kvm_page_track_write(vcpu, gpa, gva, new, bytes);

	kvm_mmu_track_write(vcpu, gpa, new, bytes);
}

#endif /* __KVM_X86_PAGE_TRACK_H */
