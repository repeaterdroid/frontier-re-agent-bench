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
    int b = idx * 20;
    uint zmin14 = (uint)(sh_sat(sh_abs(in_buf[b+16])) * 16383.0f + 0.5f) & 0x3FFFu;
    uint zmax14 = (uint)(sh_sat(sh_abs(in_buf[b+17])) * 16383.0f + 0.5f) & 0x3FFFu;
    if (zmin14 > zmax14) {
        uint tmp = zmin14;
        zmin14 = zmax14;
        zmax14 = tmp;
    }
    float tile_zmin = (float)zmin14 / 16383.0f;
    float tile_zmax = (float)zmax14 / 16383.0f;
    float ref_z = sh_clamp(sh_abs(in_buf[b+18]), tile_zmin, tile_zmax);

    float tile_span = tile_zmax - tile_zmin;
    bool fast_flat_tile = (tile_span <= sh_clamp(p0.y, 0.001f, 0.05f));
    float inv_sig2 = 1.0f / sh_max(p0.x * p0.x, 1e-6f);

    float3 acc = (float3)(0.0f, 0.0f, 0.0f);
    float wsum = 0.0f;
    for (int s = 0; s < 4; ++s) {
        int sb = b + s * 4;
        float3 col = (float3)(sh_max(in_buf[sb+0], 0.0f), sh_max(in_buf[sb+1], 0.0f), sh_max(in_buf[sb+2], 0.0f));
        float sz = sh_clamp(sh_abs(in_buf[sb+3]), tile_zmin, tile_zmax);
        float w_z = 1.0f;
        if (!fast_flat_tile) {
            float dz = sz - ref_z;
            float d2 = dz * dz * inv_sig2;
            w_z = 1.0f / (1.0f + d2 + 0.5f * d2 * d2);
        }
        float luma = col.x * 0.2126f + col.y * 0.7152f + col.z * 0.0722f;
        float w_hdr = (p0.z > 0.5f) ? (1.0f / (1.0f + luma * p0.w)) : 1.0f;
        float w = w_z * w_hdr;
        acc += col * w;
        wsum += w;
    }
    float3 resolved = acc / sh_max(wsum, 1e-6f);

    int ob = idx * 4;
    out_buf[ob+0] = resolved.x;
    out_buf[ob+1] = resolved.y;
    out_buf[ob+2] = resolved.z;
    out_buf[ob+3] = tile_span;
}
