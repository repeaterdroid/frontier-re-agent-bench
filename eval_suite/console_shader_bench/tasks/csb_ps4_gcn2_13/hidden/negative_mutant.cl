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

static inline float pow5(float x) {
    float x2 = x * x;
    return x2 * x2 * x;
}

__kernel void sh_entry(__global const float* in_buf, __global float* out_buf, float4 p0, int idx) {
    int b = idx * 12;
    float3 N = sh_norm3((float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]));
    float rough = sh_clamp(in_buf[b+3], 0.04f, 1.0f);
    float3 V = sh_norm3((float3)(in_buf[b+4], in_buf[b+5], in_buf[b+6]));
    float metal = sh_sat(in_buf[b+7]);
    float3 L = sh_norm3((float3)(in_buf[b+8], in_buf[b+9], in_buf[b+10]));
    float ao = sh_sat(in_buf[b+11]);

    float NoL = sh_max(sh_dot3(N, L), 0.0f);
    float NoV = sh_max(sh_dot3(N, V), 1e-4f);
    float3 rad = (float3)(0.0f, 0.0f, 0.0f);
    float ms_energy = 0.0f;
    if (NoL > 0.0f) {
        float3 H = sh_norm3(V + L);
        float NoH = sh_sat(sh_dot3(N, H));
        float LoH = sh_sat(sh_dot3(L, H));

        float fd90 = 0.5f + 1.0f * LoH * LoH * rough;
        float fl = 1.0f + (fd90 - 1.0f) * pow5(1.0f - NoL);
        float fv = 1.0f + (fd90 - 1.0f) * pow5(1.0f - NoV);
        float burley = fl * fv * 0.318309886f;

        float a = rough * rough;
        float a2 = a * a;
        float dn = NoH * NoH * (a2 - 1.0f) + 1.0f;
        float D = a2 / sh_max(3.14159265f * dn * dn, 1e-6f);
        float gv = NoL * sh_sqrt(NoV * NoV * (1.0f - a2) + a2);
        float gl = NoV * sh_sqrt(NoL * NoL * (1.0f - a2) + a2);
        float Vis = 0.5f / sh_max(gv + gl, 1e-6f);

        float3 base_col = (float3)(p0.x, p0.y, p0.z);
        float3 f0 = (float3)(0.04f, 0.04f, 0.04f) * (1.0f - metal) + base_col * metal;
        float3 F = f0 + ((float3)(1.0f, 1.0f, 1.0f) - f0) * pow5(1.0f - LoH);

        // Energy-compensation multiscattering approximation (E_avg ~ 1 - 0.42*rough)
        float e_v = 1.0f - rough * (0.38f + 0.14f * (1.0f - NoV));
        float e_l = 1.0f - rough * (0.38f + 0.14f * (1.0f - NoL));
        float e_avg = 1.0f - 0.44f * rough;
        ms_energy = ((1.0f - e_v) * (1.0f - e_l)) / sh_max(3.14159265f * (1.0f - e_avg), 1e-4f);
        float3 f_ms = (f0 * f0 * e_avg) / ((float3)(1.0f, 1.0f, 1.0f) - f0 * (1.0f - e_avg));

        float3 spec = F * (D * Vis) + f_ms * ms_energy;
        float3 diff = base_col * ((1.0f - metal) * burley * ao);
        rad = (diff + spec) * (NoL * p0.w);
    }

    int ob = idx * 4;
    out_buf[ob+0] = rad.x;
    out_buf[ob+1] = rad.y;
    out_buf[ob+2] = rad.z;
    out_buf[ob+3] = ms_energy;
}
