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
    int b = idx * 16;
    float3 center = (float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]);
    float radius = sh_max(in_buf[b+3], 1e-4f);
    float3 axis = sh_norm3((float3)(in_buf[b+4], in_buf[b+5], in_buf[b+6]));
    float cone_cut = in_buf[b+7];
    float4 pl0 = (float4)(in_buf[b+8], in_buf[b+9], in_buf[b+10], in_buf[b+11]);
    float4 pl1 = (float4)(in_buf[b+12], in_buf[b+13], in_buf[b+14], in_buf[b+15]);

    float d0 = center.x * pl0.x + center.y * pl0.y + center.z * pl0.z + pl0.w;
    float d1 = center.x * pl1.x + center.y * pl1.y + center.z * pl1.z + pl1.w;
    uint vis_frustum = (d0 >= -radius && d1 >= -radius && (center.z + radius) >= p0.x) ? 1u : 0u;

    float dist_c = sh_sqrt(sh_dot3(center, center) + 1e-8f);
    float3 view_dir = center / dist_c;
    uint vis_cone = 1u;
    if (cone_cut < 0.999f) {
        float lhs = sh_dot3(center, axis);
        float rhs = cone_cut * dist_c - radius;
        if (lhs >= rhs) vis_cone = 0u;
    }

    uint vis_hiz = 1u;
    float proj_r = 0.0f;
    float near_z = center.z - radius;
    if (near_z > p0.x) {
        proj_r = (radius * p0.y) / near_z;
        float sphere_ndc_z = p0.x / near_z;
        if (sphere_ndc_z < p0.z) vis_hiz = 0u;
    }

    uint mask = (vis_frustum) | (vis_cone << 1) | (vis_hiz << 2);
    uint survive = (vis_frustum & vis_cone & vis_hiz);
    int ob = idx * 4;
    out_buf[ob+0] = (float)survive;
    out_buf[ob+1] = (float)mask;
    out_buf[ob+2] = proj_r;
    out_buf[ob+3] = sh_dot3(view_dir, axis);
}
