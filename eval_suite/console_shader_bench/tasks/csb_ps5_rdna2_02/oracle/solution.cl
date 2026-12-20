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
    float3 n = sh_norm3((float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]));
    float rough = sh_sat(in_buf[b+3]);
    float2 ndc_c = (float2)(in_buf[b+4], in_buf[b+5]) / sh_max(sh_abs(in_buf[b+6]), 0.05f);
    float metal = sh_sat(in_buf[b+7]);
    float2 ndc_p = (float2)(in_buf[b+8], in_buf[b+9]) / sh_max(sh_abs(in_buf[b+10]), 0.05f);
    float ao = sh_sat(in_buf[b+11]);

    float l1 = sh_abs(n.x) + sh_abs(n.y) + sh_abs(n.z);
    float ox = n.x / l1;
    float oy = n.y / l1;
    if (n.z < 0.0f) {
        float tx = (1.0f - sh_abs(oy)) * (ox >= 0.0f ? 1.0f : -1.0f);
        float ty = (1.0f - sh_abs(ox)) * (oy >= 0.0f ? 1.0f : -1.0f);
        ox = tx;
        oy = ty;
    }
    uint u_ox = (uint)(sh_sat(ox * 0.5f + 0.5f) * 65535.0f + 0.5f);
    uint u_oy = (uint)(sh_sat(oy * 0.5f + 0.5f) * 65535.0f + 0.5f);
    uint packed_oct = (u_ox & 0xFFFFu) | ((u_oy & 0xFFFFu) << 16);

    uint r10 = (uint)(rough * 1023.0f + 0.5f) & 0x3FFu;
    uint m10 = (uint)(metal * 1023.0f + 0.5f) & 0x3FFu;
    uint a10 = (uint)(ao * 1023.0f + 0.5f) & 0x3FFu;
    uint cls2 = (rough < 0.25f ? 2u : 1u) + (metal > 0.75f ? 1u : 0u);
    uint packed_mat = r10 | (m10 << 10) | (a10 << 20) | ((cls2 & 3u) << 30);

    float2 uv_c = (ndc_c - (float2)(p0.x, p0.y)) * (float2)(0.5f, -0.5f) + (float2)(0.5f, 0.5f);
    float2 uv_p = (ndc_p - (float2)(p0.z, p0.w)) * (float2)(0.5f, -0.5f) + (float2)(0.5f, 0.5f);
    float2 vel = uv_c - uv_p;

    int ob = idx * 4;
    out_buf[ob+0] = (float)(packed_oct & 0xFFFFu) / 65535.0f + (float)(packed_oct >> 16) / 65535.0f;
    out_buf[ob+1] = (float)(packed_mat & 0xFFFFFu) / 1048575.0f + (float)((packed_mat >> 30) & 3u);
    out_buf[ob+2] = vel.x;
    out_buf[ob+3] = vel.y;
}
