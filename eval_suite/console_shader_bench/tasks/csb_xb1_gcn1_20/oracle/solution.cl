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

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, float4 p0, int idx) {
    int b = idx * 12;
    float view_z = sh_abs(in_buf[b+2]) * 80.0f + 0.5f;
    float recv_z = sh_clamp(sh_abs(in_buf[b+3]), 0.05f, 0.98f);

    float s0 = 6.0f, s1 = 18.0f, s2 = 42.0f, s3 = 96.0f;
    uint casc = (view_z < s0) ? 0u : ((view_z < s1) ? 1u : ((view_z < s2) ? 2u : 3u));
    float casc_scale = (casc == 0u) ? 1.0f : ((casc == 1u) ? 0.5f : ((casc == 2u) ? 0.25f : 0.125f));
    float split_hi = (casc == 0u) ? s0 : ((casc == 1u) ? s1 : ((casc == 2u) ? s2 : s3));
    float blend_w = sh_sat((view_z - split_hi * (1.0f - sh_clamp(p0.z, 0.05f, 0.3f))) / sh_max(split_hi * sh_clamp(p0.z, 0.05f, 0.3f), 1e-4f));

    float bias = (sh_clamp(p0.y, 0.05f, 1.0f) * 0.004f) / casc_scale;
    float blocker_sum = 0.0f;
    int blockers = 0;
    for (int k = 0; k < 4; ++k) {
        float sd = sh_clamp(sh_abs(in_buf[b + 8 + k]), 0.01f, 0.99f);
        if (sd + bias < recv_z) {
            blocker_sum += sd;
            blockers += 1;
        }
    }

    float vis = 1.0f;
    float penumbra = 0.0f;
    if (blockers > 0) {
        float avg_blocker = blocker_sum / (float)blockers;
        float light_uv = sh_max(p0.x, 0.01f) * casc_scale;
        penumbra = sh_max(((recv_z - avg_blocker) / sh_max(avg_blocker, 1e-4f)) * light_uv, sh_max(p0.w, 0.001f));

        // 4-tap radial PCF weighted by penumbra kernel falloff
        float lit_acc = 0.0f;
        float w_acc = 0.0f;
        for (int k = 0; k < 4; ++k) {
            float r_k = sh_sqrt(((float)k + 0.5f) * 0.25f);
            float kw = 1.0f / (1.0f + r_k * penumbra * 16.0f);
            float sd = sh_clamp(sh_abs(in_buf[b + 8 + k]), 0.01f, 0.99f);
            float tap_vis = sh_sat(1.0f - ((recv_z - bias) - sd) / sh_max(0.01f + penumbra * 0.5f, 1e-4f));
            lit_acc += tap_vis * kw;
            w_acc += kw;
        }
        vis = lit_acc / sh_max(w_acc, 1e-6f);
    }

    int ob = idx * 4;
    out_buf[ob+0] = vis;
    out_buf[ob+1] = (float)casc;
    out_buf[ob+2] = penumbra;
    out_buf[ob+3] = blend_w;
}
