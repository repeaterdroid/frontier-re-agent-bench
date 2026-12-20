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
    int b = idx * 24;
    float3 n0 = sh_norm3((float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]));
    float z0 = sh_abs(in_buf[b+3]) * 10.0f + 0.25f;
    float ao0 = sh_sat(sh_abs(in_buf[b+20]));

    float dk = sh_clamp(p0.x, 2.0f, 32.0f);
    float sp = sh_clamp(p0.z, 0.35f, 0.9f);
    float ao_sum = ao0;
    float w_sum = 1.0f;
    float edge_acc = 0.0f;

    for (int k = 0; k < 3; ++k) {
        int nb = b + (k + 1) * 4;
        float3 nk = sh_norm3((float3)(in_buf[nb+0], in_buf[nb+1], in_buf[nb+2]));
        float zk = sh_abs(in_buf[nb+3]) * 10.0f + 0.25f;
        float aok = sh_sat(sh_abs(in_buf[b + 21 + k]));

        float nd = sh_sat(sh_dot3(n0, nk));
        float nd2 = nd * nd;
        float w_n = nd2 * nd2 * nd2 * nd2;
        float rel_dz = sh_abs(zk - z0) / z0;
        float w_z = 1.0f / (1.0f + dk * rel_dz * rel_dz * 16.0f);
        float w = sp * w_n * w_z;
        ao_sum += aok * w;
        w_sum += w;
        edge_acc += (1.0f - w_n * w_z);
    }

    float ao_filt = ao_sum / w_sum;
    float c_str = sh_clamp(p0.w, 0.0f, 1.0f);
    float ao_sharp = ao_filt * ((1.0f - c_str) + c_str * ao_filt);

    int ob = idx * 4;
    out_buf[ob+0] = ao_sharp;
    out_buf[ob+1] = ao_filt;
    out_buf[ob+2] = w_sum;
    out_buf[ob+3] = edge_acc * 0.33333334f;
}
