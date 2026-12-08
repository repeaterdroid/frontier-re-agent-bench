"""Unified pipeline configuration, modular epoch arithmetic, and checksum primitives."""

from dataclasses import dataclass

MASK16 = 0xFFFF
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF

PIPE_CACHE_SLOTS = 12
PIPE_MERKLE_BUCKETS = 16
PIPE_MAX_BATCH_OPS = 64
PIPE_MAX_JOURNAL_RECS = 256
PIPE_MAX_AUTH_ROWS = 96
PIPE_FRAME_MAGIC = 0x56335850

PIPE_OP_UPSERT = 1
PIPE_OP_DELETE = 2
PIPE_OP_SPECULATIVE = 3
PIPE_OP_CKPT_CUT = 4

@dataclass
class PipeSysConfig:
    initial_epoch16: int
    cache_capacity: int
    quota_burst: int
    quota_refill_per_epoch: int
    domain_salt: int

    @classmethod
    def create(cls, domain_salt: int, stress_profile: bool) -> "PipeSysConfig":
        return cls(
            initial_epoch16=0xFFE2 if stress_profile else 0xFFFB,
            cache_capacity=PIPE_CACHE_SLOTS,
            quota_burst=128 if stress_profile else 32,
            quota_refill_per_epoch=8,
            domain_salt=(domain_salt ^ 0x811C9DC5 ^ (20 * 0x9E37)) & MASK32,
        )

def epoch16_diff(a: int, b: int) -> int:
    raw = ((a & MASK16) - (b & MASK16)) & MASK16
    return raw - 0x10000 if raw >= 0x8000 else raw

def epoch16_add(e: int, delta: int) -> int:
    return ((e & MASK16) + (delta & MASK16)) & MASK16

def mix64(x: int, salt: int) -> int:
    x = ((x & MASK64) ^ (((salt & MASK32) * 0x9E3779B97F4A7C15) & MASK64)) & MASK64
    x = ((x ^ (x >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    x = ((x ^ (x >> 27)) * 0x94D049BB133111EB) & MASK64
    x = (x ^ (x >> 31)) & MASK64
    return x | 1

def crc32_bytes(data: bytes, seed: int) -> int:
    crc = (~seed) & MASK32
    for b in data:
        crc ^= b
        for _ in range(8):
            mask = MASK32 if (crc & 1) else 0
            crc = ((crc >> 1) ^ (0xEDB88320 & mask)) & MASK32
    return (~crc) & MASK32

def p5_20_cfg_diag_lane_0(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x9E3779B9 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xC2B2AE35) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xC2B2AE35) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_0(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x9E3779B9) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xC2B2AE35 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_1(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x24234424 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xEA879964) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xEA879964) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_1(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x24234424) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xEA879964 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_2(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xAA0F0E8F ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x125C8493) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x125C8493) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_2(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xAA0F0E8F) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x125C8493 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_3(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x2FFAD8FA ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x3A316FC2) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x3A316FC2) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_3(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x2FFAD8FA) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x3A316FC2 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_4(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xB5E6A365 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x62065AF1) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x62065AF1) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_4(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xB5E6A365) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x62065AF1 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_5(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x3BD26DD0 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x89DB4620) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x89DB4620) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_5(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x3BD26DD0) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x89DB4620 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_6(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xC1BE383B ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xB1B0314F) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xB1B0314F) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_6(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xC1BE383B) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xB1B0314F ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_7(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x47AA02A6 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xD9851C7E) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xD9851C7E) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_7(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x47AA02A6) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xD9851C7E ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_8(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xCD95CD11 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x015A07AD) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x015A07AD) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_8(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xCD95CD11) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x015A07AD ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_9(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x5381977C ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x292EF2DC) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x292EF2DC) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_9(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x5381977C) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x292EF2DC ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_10(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xD96D61E7 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x5103DE0B) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x5103DE0B) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_10(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xD96D61E7) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x5103DE0B ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_11(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0x5F592C52 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0x78D8C93A) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0x78D8C93A) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_11(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x5F592C52) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0x78D8C93A ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF

def p5_20_cfg_diag_lane_12(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x811C9DC5 & 0xFFFFFFFF) << 32) ^ 0xE544F6BD ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xA0ADB469) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xA0ADB469) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_cfg_window_fold_12(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0xE544F6BD) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xA0ADB469 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
    for ep in epochs:
        raw = ((ep & 0xFFFF) - (anchor_epoch & 0xFFFF)) & 0xFFFF
        delta = raw - 0x10000 if raw >= 0x8000 else raw
        if delta >= 0:
            ahead += 1
            fold = ((((fold << 5) | (fold >> 27)) & 0xFFFFFFFF) ^ (delta & 0xFFFF)) & 0xFFFFFFFF
        else:
            behind += 1
            fold = ((((fold << 3) | (fold >> 29)) & 0xFFFFFFFF) + ((-delta) & 0xFFFF)) & 0xFFFFFFFF
    return (fold ^ ((ahead << 16) & 0xFFFFFFFF) ^ behind) & 0xFFFFFFFF
