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
    float3 cN = (float3)(sh_sat(in_buf[b+0]), sh_sat(in_buf[b+1]), sh_sat(in_buf[b+2]));
    int idN = (int)(sh_abs(in_buf[b+3]) * 8.0f);
    float3 cS = (float3)(sh_sat(in_buf[b+4]), sh_sat(in_buf[b+5]), sh_sat(in_buf[b+6]));
    int idS = (int)(sh_abs(in_buf[b+7]) * 8.0f);
    float3 cE = (float3)(sh_sat(in_buf[b+8]), sh_sat(in_buf[b+9]), sh_sat(in_buf[b+10]));
    int idE = (int)(sh_abs(in_buf[b+11]) * 8.0f);
    float3 cW = (float3)(sh_sat(in_buf[b+12]), sh_sat(in_buf[b+13]), sh_sat(in_buf[b+14]));
    int idW = (int)(sh_abs(in_buf[b+15]) * 8.0f);
    float3 cH = (float3)(sh_sat(in_buf[b+16]), sh_sat(in_buf[b+17]), sh_sat(in_buf[b+18]));
    float vel = sh_abs(in_buf[b+19]);

    // Directional gradient + primitive/object ID continuity weighting for missing checkerboard pixel
    float grad_v = sh_abs(cN.y - cS.y) + ((idN == idS) ? 0.0f : 0.35f);
    float grad_h = sh_abs(cE.y - cW.y) + ((idE == idW) ? 0.0f : 0.35f);
    float wv = 1.0f / (0.02f + grad_v);
    float wh = 1.0f / (0.02f + grad_h);
    float3 spatial = ((cN + cS) * (0.5f * wv) + (cE + cW) * (0.5f * wh)) / (wv + wh);

    float3 cmin = (float3)(
        sh_min(sh_min(cN.x, cS.x), sh_min(cE.x, cW.x)),
        sh_min(sh_min(cN.y, cS.y), sh_min(cE.y, cW.y)),
        sh_min(sh_min(cN.z, cS.z), sh_min(cE.z, cW.z))
    );
    float3 cmax = (float3)(
        sh_max(sh_max(cN.x, cS.x), sh_max(cE.x, cW.x)),
        sh_max(sh_max(cN.y, cS.y), sh_max(cE.y, cW.y)),
        sh_max(sh_max(cN.z, cS.z), sh_max(cE.z, cW.z))
    );
    float pad = sh_clamp(p0.y, 0.01f, 0.15f);
    float3 h_clamped = (float3)(
        sh_clamp(cH.x, cmin.x - pad, cmax.x + pad),
        sh_clamp(cH.y, cmin.y - pad, cmax.y + pad),
        sh_clamp(cH.z, cmin.z - pad, cmax.z + pad)
    );

    uint id_mismatch = ((idN != idS) && (idE != idW)) ? 1u : 0u;
    float disocc = sh_sat(vel * sh_max(p0.x, 1.0f) + (id_mismatch ? 0.45f : 0.0f));
    float h_weight = sh_clamp(p0.z, 0.1f, 0.85f) * (1.0f - disocc);
    float3 out_c = spatial * (1.0f - h_weight) + h_clamped * h_weight;

    int ob = idx * 4;
    out_buf[ob+0] = out_c.x;
    out_buf[ob+1] = out_c.y;
    out_buf[ob+2] = out_c.z;
    out_buf[ob+3] = h_weight;
}
