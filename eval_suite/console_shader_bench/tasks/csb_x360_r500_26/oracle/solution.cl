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

static inline float pwl_gamma_x360(float x) {
    float v = sh_sat(x);
    if (v < 0.0625f) return v * 4.5f;
    if (v < 0.25f) return 0.28125f + (v - 0.0625f) * 1.35f;
    if (v < 0.625f) return 0.534375f + (v - 0.25f) * 0.78f;
    return 0.826875f + (v - 0.625f) * 0.46166667f;
}

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, int idx) {
    int b = idx * 4;
    float r = in_buf[b+0], g = in_buf[b+1], bl = in_buf[b+2], a = in_buf[b+3];
    float gr = sh_sat(r * 1.08f - g * 0.05f - bl * 0.03f + 0.01f);
    float gg = sh_sat(-r * 0.04f + g * 1.06f - bl * 0.02f + 0.005f);
    float gb = sh_sat(-r * 0.02f - g * 0.06f + bl * 1.10f + 0.015f);

    float pr = sh_sat(pwl_gamma_x360(gr) * 0.8588235f + 0.0627451f);
    float pg = sh_sat(pwl_gamma_x360(gg) * 0.8588235f + 0.0627451f);
    float pb = sh_sat(pwl_gamma_x360(gb) * 0.8588235f + 0.0627451f);

    out_buf[b+0] = pr;
    out_buf[b+1] = pg;
    out_buf[b+2] = pb;
    out_buf[b+3] = a;
}
