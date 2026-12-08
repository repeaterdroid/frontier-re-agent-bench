#include "header.h"
uint32_t vm_exec_frame(VmFrameState *st, const uint8_t *p, uint32_t n, const uint32_t *k) {
    __asm__ volatile("nop");
    (void)st; (void)p; (void)n; (void)k;
    return 0u;
}
