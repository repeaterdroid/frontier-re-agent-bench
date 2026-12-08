#include "../include/tcp_engine.h"
#include <string.h>

void pipe_cache_init(PipeClockCache* cc) {
    if (!cc) return;
    memset(cc, 0, sizeof(*cc));
}

bool pipe_cache_is_pinned(uint16_t cur_epoch16, uint16_t pin_until16) {
    return cur_epoch16 < pin_until16;
}

bool pipe_cache_contains(const PipeClockCache* cc, uint64_t key) {
    if (!cc) return false;
    for (size_t i = 0; i < PIPE_CACHE_SLOTS; ++i) {
        if (cc->slots[i].occupied && cc->slots[i].key == key) return true;
    }
    return false;
}

bool pipe_cache_remove(PipeClockCache* cc, uint64_t key, int64_t* out_old_val, uint16_t* out_old_ep) {
    if (!cc) return false;
    for (size_t i = 0; i < PIPE_CACHE_SLOTS; ++i) {
        if (cc->slots[i].occupied && cc->slots[i].key == key) {
            if (out_old_val) *out_old_val = cc->slots[i].value;
            if (out_old_ep) *out_old_ep = cc->slots[i].epoch16;
            memset(&cc->slots[i], 0, sizeof(cc->slots[i]));
            if (cc->active_count > 0U) cc->active_count -= 1U;
            return true;
        }
    }
    return false;
}

PipeCacheOutcome pipe_cache_stage(
    PipeClockCache* cc,
    uint64_t key,
    int64_t val,
    uint16_t op_epoch16,
    uint16_t pin_until16,
    bool dirty,
    PipeCkptJournal* jr
) {
    PipeCacheOutcome out;
    memset(&out, 0, sizeof(out));
    if (!cc) return out;

    for (size_t i = 0; i < PIPE_CACHE_SLOTS; ++i) {
        if (cc->slots[i].occupied && cc->slots[i].key == key) {
            out.ok = true;
            out.had_prev_for_key = true;
            out.prev_val = cc->slots[i].value;
            out.prev_epoch16 = cc->slots[i].epoch16;
            cc->slots[i].value = val;
            cc->slots[i].epoch16 = op_epoch16;
            cc->slots[i].pin_until16 = pin_until16;
            cc->slots[i].dirty = cc->slots[i].dirty || dirty;
            cc->slots[i].ref_bit = true;
            return out;
        }
    }

    for (size_t i = 0; i < PIPE_CACHE_SLOTS; ++i) {
        if (!cc->slots[i].occupied) {
            cc->slots[i].occupied = true;
            cc->slots[i].key = key;
            cc->slots[i].value = val;
            cc->slots[i].epoch16 = op_epoch16;
            cc->slots[i].pin_until16 = pin_until16;
            cc->slots[i].dirty = dirty;
            cc->slots[i].ref_bit = true;
            cc->active_count += 1U;
            out.ok = true;
            return out;
        }
    }

    size_t chosen = PIPE_CACHE_SLOTS;
    for (size_t pass = 0; pass < PIPE_CACHE_SLOTS * 3U; ++pass) {
        size_t idx = cc->clock_hand % PIPE_CACHE_SLOTS;
        cc->clock_hand = (idx + 1U) % PIPE_CACHE_SLOTS;
        if (pipe_cache_is_pinned(op_epoch16, cc->slots[idx].pin_until16)) {
            continue;
        }
        if (cc->slots[idx].ref_bit) {
            cc->slots[idx].ref_bit = false;
        } else {
            chosen = idx;
            break;
        }
    }
    if (chosen >= PIPE_CACHE_SLOTS) {
        return out;
    }

    PipeCacheSlot* vic = &cc->slots[chosen];
    out.ok = true;
    out.evicted_other = true;
    out.evicted_key = vic->key;
    out.evicted_val = vic->value;
    out.evicted_epoch16 = vic->epoch16;
    cc->evictions += 1U;
    if (vic->dirty && jr && op_epoch16 < 0xFFF0U) {
        pipe_journal_append(jr, vic->key, vic->value, vic->epoch16, PIPE_OP_UPSERT, 1U, 1U);
        cc->dirty_writebacks += 1U;
    }
    vic->occupied = true;
    vic->key = key;
    vic->value = val;
    vic->epoch16 = op_epoch16;
    vic->pin_until16 = pin_until16;
    vic->dirty = dirty;
    vic->ref_bit = true;
    return out;
}

uint64_t p5_04_cc_diag_lane_0(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0x9E3779B9U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_0(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_1(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0x24234424U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_1(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_2(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0xAA0F0E8FU ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_2(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_3(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0x2FFAD8FAU ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_3(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_4(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0xB5E6A365U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_4(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_5(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0x3BD26DD0U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_5(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_6(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0xC1BE383BU ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_6(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_7(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0x47AA02A6U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_7(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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

uint64_t p5_04_cc_diag_lane_8(const uint64_t* samples, size_t count, uint32_t epoch_hint) {
    uint64_t acc = ((uint64_t)0xC2B2AE35U << 32) ^ (uint64_t)0xCD95CD11U ^ (uint64_t)epoch_hint;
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

uint32_t p5_04_cc_window_fold_8(const uint16_t* epochs, size_t n, uint16_t anchor_epoch) {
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
