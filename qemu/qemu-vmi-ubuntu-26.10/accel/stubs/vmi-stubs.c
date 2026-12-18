/*
 * QEMU VM Introspection stubs
 *
 * Copyright (C) 2018-2020 Bitdefender S.R.L.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include "qobject/qdict.h"

#include "system/vmi-intercept.h"

bool vm_introspection_intercept(VMI_intercept_command ic, Error **errp)
{
    return false;
}

bool vm_introspection_qmp_delay(void *mon, QDict *rsp)
{
    return false;
}
