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
    float tl = sh_abs(in_buf[b+0]), tc = sh_abs(in_buf[b+1]), tr = sh_abs(in_buf[b+2]);
    float ml = sh_abs(in_buf[b+3]), mc = sh_abs(in_buf[b+4]), mr = sh_abs(in_buf[b+5]);
    float bl = sh_abs(in_buf[b+6]), bc = sh_abs(in_buf[b+7]), br = sh_abs(in_buf[b+8]);
    float vx = in_buf[b+9], vy = in_buf[b+10], d_edge = sh_abs(in_buf[b+11]);

    float gx = sh_abs((tr + 2.0f * mr + br) - (tl + 2.0f * ml + bl)) * 0.25f;
    float gy = sh_abs((bl + 2.0f * bc + br) - (tl + 2.0f * tc + tr)) * 0.25f;
    float mean_l = (tl + tc + tr + ml + mc + mr + bl + bc + br) * 0.11111111f;
    float denom = sh_max(mean_l + sh_max(p0.w, 0.02f), 0.02f);

    // Motion relaxes detail along motion axis (perceptual blur masking)
    float ex = (gx / denom) / (1.0f + sh_abs(vx) * sh_max(p0.z, 0.0f));
    float ey = (gy / denom) / (1.0f + sh_abs(vy) * sh_max(p0.z, 0.0f));
    if (d_edge > 0.15f) {
        ex *= 2.5f;
        ey *= 2.5f;
    }

    float t4 = sh_clamp(p0.y, 0.02f, 0.25f);
    float t2 = sh_clamp(p0.x, t4 + 0.05f, 0.65f);
    // D3D12_SHADING_RATE 2-bit axis encoding: 0=1x, 1=2x, 2=4x -> byte = (rateX << 2) | rateY
    uint rx = (ex < t4) ? 2u : ((ex < t2) ? 1u : 0u);
    uint ry = (ey < t4) ? 2u : ((ey < t2) ? 1u : 0u);
    if (rx == 2u && ry == 2u && d_edge > 0.05f) {
        rx = 1u;
        ry = 1u;
    }
    uint d3d12_vrs_code = (ry << 2) | rx;

    int ob = idx * 4;
    out_buf[ob+0] = (float)d3d12_vrs_code;
    out_buf[ob+1] = ex;
    out_buf[ob+2] = ey;
    out_buf[ob+3] = mean_l;
}
