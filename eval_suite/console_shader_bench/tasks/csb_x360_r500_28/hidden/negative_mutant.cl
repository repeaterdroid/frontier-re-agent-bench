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

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, int idx) {
    int b = idx * 16;
    float3 N = (float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]);
    float3 V = (float3)(in_buf[b+4], in_buf[b+5], in_buf[b+6]);
    float3 L = (float3)(in_buf[b+8], in_buf[b+9], in_buf[b+10]);
    float recv_z = in_buf[b+11];

    float z_ref = recv_z - 0.0025f;
    float shadow = 0.0f;
    for (int k = 0; k < 4; ++k) {
        if (in_buf[b + 12 + k] >= z_ref) shadow += 0.25f;
    }

    float NoL = sh_sat(sh_dot3(N, L));
    float3 H = sh_norm3(V + L);
    float NoH = sh_sat(sh_dot3(N, H));
    float p2 = NoH * NoH;
    float p4 = p2 * p2;
    float p16 = (NoL > 0.0f) ? (p4 * p4 * p4 * p4) : 0.0f;

    float t_hemi = sh_sat(N.y * 0.5f + 0.5f);
    float3 sky = (float3)(0.14f, 0.22f, 0.36f);
    float3 gnd = (float3)(0.08f, 0.06f, 0.04f);
    float3 amb = gnd + (sky - gnd) * t_hemi;
    float3 sun = (float3)(1.15f, 1.05f, 0.92f) * (shadow * (NoL + 0.25f * p16));
    float3 col = amb + sun;

    int ob = idx * 4;
    out_buf[ob+0] = sh_sat(col.x);
    out_buf[ob+1] = sh_sat(col.y);
    out_buf[ob+2] = sh_sat(col.z);
    out_buf[ob+3] = shadow;
}
