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
    float3 pos = (float3)(in_buf[b+0], in_buf[b+1], in_buf[b+2]);
    float inv_m = sh_sat(sh_abs(in_buf[b+3]));
    float3 prev = (float3)(in_buf[b+4], in_buf[b+5], in_buf[b+6]);
    float damp = sh_clamp(sh_abs(in_buf[b+7]), 0.85f, 0.995f);
    float3 anchor = (float3)(in_buf[b+8], in_buf[b+9], in_buf[b+10]);
    float max_tether = sh_max(sh_abs(in_buf[b+11]) + 0.5f, 0.5f);
    float3 cap_a = (float3)(in_buf[b+12], in_buf[b+13], in_buf[b+14]);
    float cap_r = sh_clamp(sh_abs(in_buf[b+15]) + 0.15f, 0.15f, 1.5f);
    float3 cap_b = (float3)(in_buf[b+16], in_buf[b+17], in_buf[b+18]);
    float mu = sh_sat(sh_abs(in_buf[b+19]));

    float dt = sh_clamp(p0.w, 0.004f, 0.033f);
    float hit_pen = 0.0f;
    if (inv_m > 1e-4f) {
        float3 vel = (pos - prev) * damp;
        float3 wind = (float3)(p0.x, p0.y, p0.z);
        float3 grav = (float3)(0.0f, -9.81f, 0.0f);
        float3 next_p = pos + vel + (grav + wind * inv_m) * (dt * dt);

        // Long-Range Attachment (LRA) inextensible geodesic tether projection
        float3 to_p = next_p - anchor;
        float dist_a = sh_sqrt(sh_dot3(to_p, to_p) + 1e-8f);
        if (dist_a > max_tether) {
            next_p = anchor + to_p * (max_tether / dist_a);
        }

        // Capsule segment [cap_a, cap_b] SDF projection + Coulomb tangential velocity damping
        float3 ab = cap_b - cap_a;
        float ab2 = sh_max(sh_dot3(ab, ab), 1e-6f);
        float t = sh_sat(sh_dot3(next_p - cap_a, ab) / ab2);
        float3 closest = cap_a + ab * t;
        float3 delta = next_p - closest;
        float d = sh_sqrt(sh_dot3(delta, delta) + 1e-8f);
        if (d < cap_r) {
            float3 nrm = delta / d;
            hit_pen = cap_r - d;
            float3 pushed = closest + nrm * cap_r;
            float3 disp = pushed - pos;
            float vn = sh_dot3(disp, nrm);
            float3 vt = disp - nrm * vn;
            next_p = pos + nrm * vn + vt * (1.0f + mu);
        }
        pos = next_p;
    }

    int ob = idx * 4;
    out_buf[ob+0] = pos.x;
    out_buf[ob+1] = pos.y;
    out_buf[ob+2] = pos.z;
    out_buf[ob+3] = hit_pen;
}
