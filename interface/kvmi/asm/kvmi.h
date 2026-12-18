/*
 * Build shim: the ABI header uses <asm/kvmi.h>, which in the kernel tree
 * lives in arch/x86/include/uapi/asm/kvmi.h.  Compile with -I interface/kvmi
 * so that this file is found as asm/kvmi.h.
 */
#include "../asm-kvmi.h"
