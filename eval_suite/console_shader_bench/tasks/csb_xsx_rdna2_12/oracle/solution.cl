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

static inline float revz_to_linear(float rev_z, float z_near) {
    return z_near / sh_max(rev_z, 1e-5f);
}

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, float4 p0, int idx) {
    int b = idx * 12;
    float2 uv0 = (float2)(sh_sat(in_buf[b+0]), sh_sat(in_buf[b+1]));
    float rz0 = sh_clamp(sh_abs(in_buf[b+2]), 0.005f, 0.99f);
    float jit = sh_sat(in_buf[b+3]);
    float2 duv = (float2)(in_buf[b+4], in_buf[b+5]) * 0.04f;
    float drz = in_buf[b+6] * 0.02f;

    float z_near = sh_max(p0.x, 0.05f);
    float thick = sh_max(p0.y, 0.05f);
    float soft = sh_max(p0.z, 0.1f);
    float z_bias = sh_max(p0.w, 0.001f);

    float vis = 1.0f;
    float hit_step = -1.0f;
    float min_pen = 0.0f;
    for (int k = 0; k < 4; ++k) {
        float fk = (float)(k + 1) - 0.5f + jit * 0.5f;
        float2 uv = uv0 + duv * fk;
        if (uv.x < 0.0f || uv.x > 1.0f || uv.y < 0.0f || uv.y > 1.0f) break;
        float ray_rz = sh_clamp(rz0 + drz * fk, 1e-4f, 0.999f);
        float scene_rz = sh_clamp(sh_abs(in_buf[b + 8 + k]), 1e-4f, 0.999f);

        float ray_z = revz_to_linear(ray_rz, z_near);
        float scene_z = revz_to_linear(scene_rz, z_near);
        float pen = ray_z - (scene_z + z_bias);
        if (pen > 0.0f && pen < thick) {
            float edge = 1.0f - sh_sat(pen / thick);
            float att = 1.0f - sh_sat((pen / sh_max(soft * thick, 1e-4f)) * edge * 2.0f);
            if (att < vis) {
                vis = att;
                hit_step = (float)(k + 1);
                min_pen = pen;
            }
        }
    }

    int ob = idx * 4;
    out_buf[ob+0] = vis;
    out_buf[ob+1] = hit_step;
    out_buf[ob+2] = min_pen;
    out_buf[ob+3] = revz_to_linear(rz0, z_near);
}
