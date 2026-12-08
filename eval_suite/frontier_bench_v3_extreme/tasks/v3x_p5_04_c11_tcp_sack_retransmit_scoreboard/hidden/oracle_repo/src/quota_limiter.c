#include "../include/tcp_engine.h"
#include <string.h>

void pipe_quota_init(PipeQuotaLimiter* ql, const PipeSysConfig* cfg) {
    if (!ql || !cfg) return;
    memset(ql, 0, sizeof(*ql));
    ql->burst_cap = cfg->quota_burst > 0U ? cfg->quota_burst : 64U;
    ql->tokens_avail = ql->burst_cap;
    ql->refill_rate = cfg->quota_refill_per_epoch > 0U ? cfg->quota_refill_per_epoch : 4U;
    ql->last_epoch16 = cfg->initial_epoch16;
    for (int i = 0; i < 8; ++i) {
        ql->shard_credits[i] = ql->burst_cap;
    }
}

bool pipe_quota_admit(PipeQuotaLimiter* ql, const PipeStampedOp* op, uint32_t cost) {
    if (!ql || !op) return false;
    int16_t ediff = pipe_epoch16_diff(op->op_epoch16, ql->last_epoch16);
    if (ediff > 0) {
        uint32_t add = (uint32_t)ediff * ql->refill_rate;
        ql->tokens_avail = (ql->tokens_avail + add > ql->burst_cap) ? ql->burst_cap : (ql->tokens_avail + add);
        for (int s = 0; s < 8; ++s) {
            uint32_t sc = ql->shard_credits[s] + add;
            ql->shard_credits[s] = sc > ql->burst_cap ? ql->burst_cap : sc;
        }
        ql->last_epoch16 = op->op_epoch16;
    }
    uint32_t shard = (uint32_t)(op->logical_key & 7ULL);
    uint32_t need = cost > 0U ? cost : 1U;
    if (ql->tokens_avail < need || ql->shard_credits[shard] < need) {
        ql->throttled_ops += 1U;
        return false;
    }
    ql->tokens_avail -= need;
    ql->shard_credits[shard] -= need;
    ql->admitted_ops += 1U;
    return true;
}

uint64_t p5_04_qta_diag_lane_0(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x9E3779B9U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0xC2B2AE35U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0xC2B2AE35U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_0(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x9E3779B9U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0xC2B2AE35U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_1(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x24234424U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0xEA879964U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0xEA879964U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_1(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x24234424U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0xEA879964U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_2(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0xAA0F0E8FU ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x125C8493U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x125C8493U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_2(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0xAA0F0E8FU;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x125C8493U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_3(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x2FFAD8FAU ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x3A316FC2U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x3A316FC2U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_3(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x2FFAD8FAU;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x3A316FC2U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_4(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0xB5E6A365U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x62065AF1U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x62065AF1U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_4(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0xB5E6A365U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x62065AF1U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_5(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x3BD26DD0U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x89DB4620U;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x89DB4620U);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_5(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x3BD26DD0U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x89DB4620U ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_6(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0xC1BE383BU ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0xB1B0314FU;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0xB1B0314FU);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_6(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0xC1BE383BU;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0xB1B0314FU ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_7(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x47AA02A6U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0xD9851C7EU;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0xD9851C7EU);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_7(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x47AA02A6U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0xD9851C7EU ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_8(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0xCD95CD11U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x015A07ADU;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x015A07ADU);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_8(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0xCD95CD11U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x015A07ADU ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_9(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0x5381977CU ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x292EF2DCU;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x292EF2DCU);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_9(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0x5381977CU;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x292EF2DCU ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}

uint64_t p5_04_qta_diag_lane_10(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xA24BAED4U << 32) ^ (uint64_t)0xD96D61E7U ^ (uint64_t)epoch_hint;
    if (!samples || count == 0U) {
        acc ^= (uint64_t)0x5103DE0BU;
        acc = (acc << 13) | (acc >> 51);
        return acc * 0xBF58476D1CE4E5B9ULL;
    }
    for (size_t i = 0; i < count; ++i) {
        uint64_t v = samples[i] ^ ((uint64_t)i * (uint64_t)0x5103DE0BU);
        v ^= v >> 29;
        v *= 0x94D049BB133111EBULL;
        acc ^= v + ((acc << 7) | (acc >> 57));
        if ((i & 3U) == 3U) {
            acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93ULL;
        }
    }
    return acc ^ (acc >> 32);
}

uint32_t p5_04_qta_window_fold_10(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
    if (!epochs || n == 0U) {
        return (uint32_t)anchor_epoch ^ 0xD96D61E7U;
    }
    uint32_t ahead = 0U;
    uint32_t behind = 0U;
    uint32_t fold = 0x5103DE0BU ^ (uint32_t)anchor_epoch;
    for (size_t i = 0; i < n; ++i) {
        int16_t delta = (int16_t)(uint16_t)(epochs[i] - anchor_epoch);
        if (delta >= 0) {
            ahead += 1U;
            fold = ((fold << 5) | (fold >> 27)) ^ (uint32_t)(uint16_t)delta;
        } else {
            behind += 1U;
            fold = ((fold << 3) | (fold >> 29)) + (uint32_t)(uint16_t)(-delta);
        }
    }
    return fold ^ (ahead << 16) ^ behind;
}
