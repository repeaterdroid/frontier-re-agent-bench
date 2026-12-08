#pragma once
#include <stdint.h>
void packed_rgb565_blend(const uint16_t *src, uint16_t *dst, int count, uint32_t alpha5);
