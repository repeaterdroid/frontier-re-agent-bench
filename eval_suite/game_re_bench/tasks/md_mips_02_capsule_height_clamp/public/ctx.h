#pragma once
typedef struct { float x, y, z; float half_h, radius; } Capsule;
int capsule_height_clamp(Capsule *cap, float floor_y, float ceil_y, float *pen_out);
