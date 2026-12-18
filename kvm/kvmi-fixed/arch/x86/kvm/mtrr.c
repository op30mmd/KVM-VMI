// SPDX-License-Identifier: GPL-2.0-only
/*
 * vMTRR implementation
 *
 * Copyright (C) 2006 Qumranet, Inc.
 * Copyright 2010 Red Hat, Inc. and/or its affiliates.
 * Copyright(C) 2015 Intel Corporation.
 *
 * Authors:
 *   Yaniv Kamay  <yaniv@qumranet.com>
 *   Avi Kivity   <avi@qumranet.com>
 *   Marcelo Tosatti <mtosatti@redhat.com>
 *   Paolo Bonzini <pbonzini@redhat.com>
 *   Xiao Guangrong <guangrong.xiao@linux.intel.com>
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/kvm_host.h>
#include <asm/mtrr.h>

#include "cpuid.h"
#include "msrs.h"

static u64 *find_mtrr(struct kvm_vcpu *vcpu, unsigned int msr)
{
	int index;

	switch (msr) {
	case MTRRphysBase_MSR(0) ... MTRRphysMask_MSR(KVM_NR_VAR_MTRR - 1):
		index = msr - MTRRphysBase_MSR(0);
		return &vcpu->arch.mtrr_state.var[index];
	case MSR_MTRRfix64K_00000:
		return &vcpu->arch.mtrr_state.fixed_64k;
	case MSR_MTRRfix16K_80000:
	case MSR_MTRRfix16K_A0000:
		index = msr - MSR_MTRRfix16K_80000;
		return &vcpu->arch.mtrr_state.fixed_16k[index];
	case MSR_MTRRfix4K_C0000:
	case MSR_MTRRfix4K_C8000:
	case MSR_MTRRfix4K_D0000:
	case MSR_MTRRfix4K_D8000:
	case MSR_MTRRfix4K_E0000:
	case MSR_MTRRfix4K_E8000:
	case MSR_MTRRfix4K_F0000:
	case MSR_MTRRfix4K_F8000:
		index = msr - MSR_MTRRfix4K_C0000;
		return &vcpu->arch.mtrr_state.fixed_4k[index];
	case MSR_MTRRdefType:
		return &vcpu->arch.mtrr_state.deftype;
	default:
		break;
	}
	return NULL;
}

static bool valid_mtrr_type(unsigned t)
{
	return t < 8 && (1 << t) & 0x73; /* 0, 1, 4, 5, 6 */
}

static bool kvm_mtrr_valid(struct kvm_vcpu *vcpu, u32 msr, u64 data)
{
	int i;
	u64 mask;

	if (msr == MSR_MTRRdefType) {
		if (data & ~0xcff)
			return false;
		return valid_mtrr_type(data & 0xff);
	} else if (msr >= MSR_MTRRfix64K_00000 && msr <= MSR_MTRRfix4K_F8000) {
		for (i = 0; i < 8 ; i++)
			if (!valid_mtrr_type((data >> (i * 8)) & 0xff))
				return false;
		return true;
	}

	/* variable MTRRs */
	if (WARN_ON_ONCE(!(msr >= MTRRphysBase_MSR(0) &&
			   msr <= MTRRphysMask_MSR(KVM_NR_VAR_MTRR - 1))))
		return false;

	mask = kvm_vcpu_reserved_gpa_bits_raw(vcpu);
	if ((msr & 1) == 0) {
		/* MTRR base */
		if (!valid_mtrr_type(data & 0xff))
			return false;
		mask |= 0xf00;
	} else {
		/* MTRR mask */
		mask |= 0x7ff;
	}

	return (data & mask) == 0;
}

int kvm_mtrr_set_msr(struct kvm_vcpu *vcpu, u32 msr, u64 data)
{
	u64 *mtrr;

	mtrr = find_mtrr(vcpu, msr);
	if (!mtrr)
		return 1;

	if (!kvm_mtrr_valid(vcpu, msr, data))
		return 1;

	*mtrr = data;
	return 0;
}

int kvm_mtrr_get_msr(struct kvm_vcpu *vcpu, u32 msr, u64 *pdata)
{
	u64 *mtrr;

	/* MSR_MTRRcap is a readonly MSR. */
	if (msr == MSR_MTRRcap) {
		/*
		 * SMRR = 0
		 * WC = 1
		 * FIX = 1
		 * VCNT = KVM_NR_VAR_MTRR
		 */
		*pdata = 0x500 | KVM_NR_VAR_MTRR;
		return 0;
	}

	mtrr = find_mtrr(vcpu, msr);
	if (!mtrr)
		return 1;

	*pdata = *mtrr;
	return 0;
}

static u8 mtrr_default_type(struct kvm_mtrr *mtrr_state)
{
	return mtrr_state->deftype & MTRR_DEF_TYPE_TYPE;
}

static u8 mtrr_disabled_type(struct kvm_vcpu *vcpu)
{
	/*
	 * Intel SDM 11.11.2.2: all MTRRs are disabled when
	 * IA32_MTRR_DEF_TYPE.E bit is cleared, and the UC memory type is
	 * applied to all of physical memory.
	 *
	 * However, virtual machines can be run with CPUID such that there are
	 * no MTRRs.  In that case, the firmware will never enable MTRRs and
	 * it is obviously undesirable to run the guest entirely with UC
	 * memory and we use WB.
	 */
	if (guest_cpu_cap_has(vcpu, X86_FEATURE_MTRR))
		return MTRR_TYPE_UNCACHABLE;
	return MTRR_TYPE_WRBACK;
}

/*
 * Please refer to Intel SDM Volume 3: 11.11.4.1 MTRR Precedences, and combine
 * the type of the current range with the types of the ranges matched so far.
 */
static int mtrr_combine_type(int type, int curr_type)
{
	const int wt_wb_mask = (1 << MTRR_TYPE_WRBACK) |
			       (1 << MTRR_TYPE_WRTHROUGH);

	/* First match. */
	if (type == -1)
		return curr_type;

	/*
	 * If two or more memory ranges match and the memory types are
	 * identical, then that memory type is used.
	 */
	if (type == curr_type)
		return type;

	/*
	 * If two or more memory ranges match and one of the memory types is
	 * UC, the UC memory type is used.
	 */
	if (curr_type == MTRR_TYPE_UNCACHABLE)
		return MTRR_TYPE_UNCACHABLE;

	/*
	 * If two or more memory ranges match and the memory types are WT and
	 * WB, the WT memory type is used.
	 */
	if (((1 << type) & wt_wb_mask) && ((1 << curr_type) & wt_wb_mask))
		return MTRR_TYPE_WRTHROUGH;

	/*
	 * For overlaps not defined by the above rules, processor behavior is
	 * undefined.  We use WB for this undefined behavior. :(
	 */
	return MTRR_TYPE_WRBACK;
}

/*
 * Get the memory type the guest expects for the given page, taking the MTRRs
 * into account.  Note, KVM only tracks the raw MTRR MSRs, the lookup has to be
 * done by hand.
 */
u8 kvm_mtrr_get_guest_memory_type(struct kvm_vcpu *vcpu, gfn_t gfn)
{
	struct kvm_mtrr *mtrr_state = &vcpu->arch.mtrr_state;
	u64 start = gfn_to_gpa(gfn);
	u64 end = start + PAGE_SIZE;
	int type = -1;
	int i;

	if (!(mtrr_state->deftype & MTRR_DEF_TYPE_E))
		return mtrr_disabled_type(vcpu);

	if (mtrr_state->deftype & MTRR_DEF_TYPE_FE) {
		/* Fixed MTRRs: 64KiB ranges. */
		for (i = 0; i < 8; i++) {
			u64 addr = (u64)i * SZ_64K;

			if (start < addr + SZ_64K && end > addr)
				type = mtrr_combine_type(type,
					(mtrr_state->fixed_64k >> (i * 8)) & 0xff);
		}
		/* Fixed MTRRs: 16KiB ranges. */
		for (i = 0; i < 16; i++) {
			u64 addr = SZ_512K + (u64)i * SZ_16K;

			if (start < addr + SZ_16K && end > addr)
				type = mtrr_combine_type(type,
					(mtrr_state->fixed_16k[i / 8] >> ((i % 8) * 8)) & 0xff);
		}
		/* Fixed MTRRs: 4KiB ranges. */
		for (i = 0; i < 64; i++) {
			u64 addr = 0xa0000ULL + (u64)i * SZ_4K;

			if (start < addr + SZ_4K && end > addr)
				type = mtrr_combine_type(type,
					(mtrr_state->fixed_4k[i / 8] >> ((i % 8) * 8)) & 0xff);
		}
	}

	/* Variable MTRRs. */
	for (i = 0; i < KVM_NR_VAR_MTRR; i++) {
		u64 base = mtrr_state->var[i * 2];
		u64 mask = mtrr_state->var[i * 2 + 1];
		u64 phys_base, phys_end;

		if (!(mask & MTRR_PHYSMASK_V))
			continue;

		phys_base = base & PAGE_MASK;
		mask &= PAGE_MASK;
		/* This cannot overflow, reserved bits are validated. */
		phys_end = (phys_base | ~mask) + 1;

		if (start >= phys_end || end <= phys_base)
			continue;

		type = mtrr_combine_type(type, base & MTRR_PHYSBASE_TYPE);
	}

	if (type == -1)
		return mtrr_default_type(mtrr_state);

	return type;
}
