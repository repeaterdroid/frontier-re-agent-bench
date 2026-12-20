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

static inline float4 quat_norm_raw(float4 q, float* inv_len_out) {
    float l2 = q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w;
    float inv = 1.0f / sh_sqrt(sh_max(l2, 1e-8f));
    *inv_len_out = inv;
    return q * inv;
}

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, float4 p0, int idx) {
    int b = idx * 24;
    float3 pos = (float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]);
    float morph_w = sh_clamp(in_buf[b+3], -1.0f, 1.0f);
    float3 nrm = sh_norm3((float3)(in_buf[b+4], in_buf[b+5], in_buf[b+6]));
    float w0 = sh_sat(in_buf[b+7]);
    float w1 = 1.0f - w0;

    float inv0 = 1.0f, inv1 = 1.0f;
    float4 q0r = quat_norm_raw((float4)(in_buf[b+8], in_buf[b+9], in_buf[b+10], in_buf[b+11]), &inv0);
    float4 q0d = (float4)(in_buf[b+12], in_buf[b+13], in_buf[b+14], in_buf[b+15]) * inv0;
    float4 q1r = quat_norm_raw((float4)(in_buf[b+16], in_buf[b+17], in_buf[b+18], in_buf[b+19]), &inv1);
    float4 q1d = (float4)(in_buf[b+20], in_buf[b+21], in_buf[b+22], in_buf[b+23]) * inv1;

    float dot_q = q0r.x * q1r.x + q0r.y * q1r.y + q0r.z * q1r.z + q0r.w * q1r.w;
    if (dot_q < 0.0f) {
        w1 = -w1;
    }
    float4 br = q0r * w0 + q1r * w1;
    float4 bd = q0d * w0 + q1d * w1;
    float inv_b = 1.0f;
    br = quat_norm_raw(br, &inv_b);
    bd = bd * inv_b;

    float3 p_m = pos + (float3)(p0.x, p0.y, p0.z) * morph_w;
    float3 qv = (float3)(br.x, br.y, br.z);
    float3 dv = (float3)(bd.x, bd.y, bd.z);
    float3 p_rot = p_m + 2.0f * sh_cross3(qv, sh_cross3(qv, p_m) + p_m * br.w);
    float3 trans = 2.0f * (dv * br.w + qv * bd.w - sh_cross3(qv, dv));
    float3 p_final = p_rot + trans;
    float3 n_rot = nrm + 2.0f * sh_cross3(qv, sh_cross3(qv, nrm) + nrm * br.w);

    int ob = idx * 4;
    out_buf[ob+0] = p_final.x;
    out_buf[ob+1] = p_final.y;
    out_buf[ob+2] = p_final.z;
    out_buf[ob+3] = n_rot.z;
}
