typedef unsigned int uint;
typedef int int2 __attribute__((ext_vector_type(2)));
typedef int int4 __attribute__((ext_vector_type(4)));
typedef uint uint2 __attribute__((ext_vector_type(2)));
typedef uint uint4 __attribute__((ext_vector_type(4)));
typedef float float2 __attribute__((ext_vector_type(2)));
typedef float float3 __attribute__((ext_vector_type(3)));
typedef float float4 __attribute__((ext_vector_type(4)));

static inline float sh_abs(float x) { return __builtin_fabsf(x); }
static inline float sh_max(float a, float b) { return a > b ? a : b; }
static inline float sh_min(float a, float b) { return a < b ? a : b; }
static inline float sh_clamp(float x, float lo, float hi) { return sh_min(sh_max(x, lo), hi); }
static inline float sh_sat(float x) { return sh_clamp(x, 0.0f, 1.0f); }
static inline float sh_sqrt(float x) { return __builtin_sqrtf(x); }
static inline float sh_floor(float x) { return __builtin_floorf(x); }
static inline float sh_dot3(float3 a, float3 b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline float3 sh_norm3(float3 v) {
    float inv = 1.0f / sh_sqrt(sh_dot3(v, v) + 1e-8f);
    return v * inv;
}
static inline float3 sh_cross3(float3 a, float3 b) {
    return (float3)(a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x);
}

static inline float dec_7e3(uint bits10) {
    uint b = bits10 & 0x3FFu;
    uint e = (b >> 7) & 7u;
    uint m = b & 0x7Fu;
    if (e == 0u) return (float)m / 1024.0f;
    float scale = (e == 1u) ? 0.25f : ((e == 2u) ? 0.5f : ((e == 3u) ? 1.0f : ((e == 4u) ? 2.0f : ((e == 5u) ? 4.0f : ((e == 6u) ? 8.0f : 16.0f)))));
    return (1.0f + (float)m / 128.0f) * scale;
}

__kernel void sh_entry(__global const uint* edram_words, __global float* out_buf, int idx) {
    int base = idx * 4;
    float3 sum_rgb = (float3)(0.0f, 0.0f, 0.0f);
    float sum_a = 0.0f;
    for (int s = 0; s < 4; ++s) {
        uint w = edram_words[base + s];
        float r = dec_7e3(w & 0x3FFu);
        float g = dec_7e3((w >> 10) & 0x3FFu);
        float bl = dec_7e3((w >> 20) & 0x3FFu);
        float a = (float)((w >> 30) & 3u) / 3.0f;
        sum_rgb += (float3)(r, g, bl);
        sum_a += a;
    }
    float3 hdr = sum_rgb * (1.35f * 0.25f);
    float cov_a = sh_sat(sum_a * 0.25f);
    float L = hdr.x * 0.2126f + hdr.y * 0.7152f + hdr.z * 0.0722f;
    float tm_scale = (1.0f + L * 0.25f) / (1.0f + L);
    float3 ldr = hdr * tm_scale;

    int ob = idx * 4;
    out_buf[ob+0] = sh_sat(ldr.x);
    out_buf[ob+1] = sh_sat(ldr.y);
    out_buf[ob+2] = sh_sat(ldr.z);
    out_buf[ob+3] = cov_a;
}
