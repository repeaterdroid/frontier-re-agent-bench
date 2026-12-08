"""Binary wire-frame serializer and CRC-verified decoder."""

from dataclasses import dataclass
import struct
from .sys_config import MASK16, MASK32, MASK64, PIPE_FRAME_MAGIC, PIPE_MAX_BATCH_OPS, crc32_bytes

@dataclass
class PipeWireOp:
    op_kind: int
    flags: int
    pin_ttl: int
    logical_key: int
    raw_payload: int

def wire_encode(batch_seq: int, base_epoch16: int, ops: list[PipeWireOp]) -> bytes | None:
    if len(ops) > PIPE_MAX_BATCH_OPS:
        return None
    buf = bytearray(
        struct.pack(
            "<IHHHH",
            PIPE_FRAME_MAGIC,
            batch_seq & MASK16,
            base_epoch16 & MASK16,
            len(ops) & MASK16,
            1,
        )
    )
    for op in ops:
        buf.extend(
            struct.pack(
                "<BBHQq",
                op.op_kind & 0xFF,
                op.flags & 0xFF,
                op.pin_ttl & MASK16,
                op.logical_key & MASK64,
                int(op.raw_payload),
            )
        )
    crc = crc32_bytes(bytes(buf), 0x56335800 ^ (batch_seq & MASK16))
    buf.extend(struct.pack("<I", crc & MASK32))
    return bytes(buf)

def wire_decode(buf: bytes) -> tuple[int, int, list[PipeWireOp]] | None:
    if len(buf) < 16:
        return None
    magic, seq, base_ep, cnt, _ = struct.unpack("<IHHHH", buf[:12])
    if magic != PIPE_FRAME_MAGIC or cnt > PIPE_MAX_BATCH_OPS or len(buf) != 12 + cnt * 20 + 4:
        return None
    got_crc = struct.unpack("<I", buf[-4:])[0]
    exp_crc = crc32_bytes(buf[:-4], 0x56335800 ^ seq)
    if got_crc != exp_crc:
        return None
    ops: list[PipeWireOp] = []
    off = 12
    for _ in range(cnt):
        kind, flags, ttl, lkey, rpay = struct.unpack("<BBHQq", buf[off : off + 20])
        ops.append(PipeWireOp(kind, flags, ttl, lkey, rpay))
        off += 20
    return seq, base_ep, ops

def p5_20_wire_diag_lane_0(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x9E3779B9 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_0(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_1(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x24234424 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_1(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_2(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xAA0F0E8F ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_2(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_3(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x2FFAD8FA ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_3(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_4(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xB5E6A365 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_4(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_5(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x3BD26DD0 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_5(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_6(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xC1BE383B ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_6(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_7(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x47AA02A6 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_7(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_8(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xCD95CD11 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_8(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_9(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x5381977C ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_9(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_10(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xD96D61E7 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_10(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_11(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x5F592C52 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_11(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_12(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0xE544F6BD ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_20_wire_window_fold_12(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_20_wire_diag_lane_13(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x9E3779B9 & 0xFFFFFFFF) << 32) ^ 0x6B30C128 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
    if not samples:
        acc = (acc ^ 0xC8829F98) & mask64
        acc = ((acc << 13) | (acc >> 51)) & mask64
        return (acc * 0xBF58476D1CE4E5B9) & mask64
    for i, smp in enumerate(samples):
        v = ((smp & mask64) ^ ((i * 0xC8829F98) & mask64)) & mask64
        v ^= v >> 29
        v = (v * 0x94D049BB133111EB) & mask64
        rot = ((acc << 7) | (acc >> 57)) & mask64
        acc = (acc ^ ((v + rot) & mask64)) & mask64
        if (i & 3) == 3:
            acc = ((acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93) & mask64
    return (acc ^ (acc >> 32)) & mask64

def p5_20_wire_window_fold_13(epochs: list[int], anchor_epoch: int) -> int:
    if not epochs:
        return ((anchor_epoch & 0xFFFF) ^ 0x6B30C128) & 0xFFFFFFFF
    ahead = 0
    behind = 0
    fold = (0xC8829F98 ^ (anchor_epoch & 0xFFFF)) & 0xFFFFFFFF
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
