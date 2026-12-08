"""Write-ahead checkpoint journal and fuzzy recovery replay engine."""

from dataclasses import dataclass
import struct
from .sys_config import (
    MASK16,
    MASK32,
    MASK64,
    PIPE_MAX_AUTH_ROWS,
    PIPE_MAX_JOURNAL_RECS,
    PIPE_OP_DELETE,
    PIPE_OP_SPECULATIVE,
    PIPE_OP_UPSERT,
    crc32_bytes,
    epoch16_diff,
)

@dataclass
class PipeAuthRow:
    key: int
    value: int
    epoch16: int
    occupied: bool = True

@dataclass
class PipeJournalEntry:
    lsn: int
    epoch16: int
    op_kind: int
    committed: int
    from_writeback: int
    key: int
    value: int
    crc: int

def journal_entry_crc(lsn: int, ep: int, kind: int, comm: int, key: int, val: int) -> int:
    raw = struct.pack(
        "<IHBBQq",
        lsn & MASK32,
        ep & MASK16,
        kind & 0xFF,
        comm & 0xFF,
        key & MASK64,
        int(val),
    )
    return crc32_bytes(raw, 0x165667B1)

class PipeCkptJournal:
    def __init__(self) -> None:
        self.entries: list[PipeJournalEntry] = []
        self.next_lsn = 1
        self.has_fuzzy_cut = False
        self.fuzzy_cut_epoch16 = 0
        self.baseline: list[PipeAuthRow] = []
        self.writeback_flushes = 0

    def append(self, key: int, value: int, epoch16: int, op_kind: int, committed: int, from_wb: int) -> bool:
        if len(self.entries) >= PIPE_MAX_JOURNAL_RECS:
            return False
        lsn = self.next_lsn
        self.next_lsn += 1
        ep = epoch16 & MASK16
        crc = journal_entry_crc(lsn, ep, op_kind, committed, key, value)
        self.entries.append(
            PipeJournalEntry(
                lsn=lsn,
                epoch16=ep,
                op_kind=op_kind,
                committed=committed,
                from_writeback=from_wb,
                key=key,
                value=value,
                crc=crc,
            )
        )
        if from_wb:
            self.writeback_flushes += 1
        return True

    def begin_fuzzy_ckpt(self, cut_epoch16: int, live_rows: list[PipeAuthRow]) -> None:
        self.has_fuzzy_cut = True
        self.fuzzy_cut_epoch16 = cut_epoch16 & MASK16
        self.baseline = [
            PipeAuthRow(r.key, r.value, r.epoch16, True)
            for r in live_rows
            if r.occupied
        ][:PIPE_MAX_AUTH_ROWS]

    def replay_fuzzy(self, quarantine_flags: list[bool]) -> list[PipeAuthRow]:
        out: dict[int, PipeAuthRow] = {}
        for b in self.baseline:
            if b.occupied:
                out[b.key] = PipeAuthRow(b.key, b.value, b.epoch16, True)
        for i, e in enumerate(self.entries):
            exp_c = journal_entry_crc(e.lsn, e.epoch16, e.op_kind, e.committed, e.key, e.value)
            if e.crc != exp_c:
                break
            if i < len(quarantine_flags) and quarantine_flags[i]:
                continue
            if e.committed == 0:
                continue
            if self.has_fuzzy_cut and epoch16_diff(e.epoch16, self.fuzzy_cut_epoch16) < 0:
                continue
            if e.op_kind in (PIPE_OP_UPSERT, PIPE_OP_SPECULATIVE):
                out[e.key] = PipeAuthRow(e.key, e.value, e.epoch16, True)
            elif e.op_kind == PIPE_OP_DELETE:
                out.pop(e.key, None)
        return list(out.values())

def p5_19_jrn_diag_lane_0(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x9E3779B9 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_0(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_1(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x24234424 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_1(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_2(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xAA0F0E8F ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_2(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_3(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x2FFAD8FA ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_3(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_4(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xB5E6A365 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_4(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_5(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x3BD26DD0 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_5(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_6(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xC1BE383B ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_6(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_7(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x47AA02A6 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_7(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_8(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xCD95CD11 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_8(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_9(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x5381977C ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_9(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_10(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xD96D61E7 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_10(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_11(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0x5F592C52 ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_11(epochs: list[int], anchor_epoch: int) -> int:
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

def p5_19_jrn_diag_lane_12(samples: list[int], epoch_hint: int) -> int:
    mask64 = 0xFFFFFFFFFFFFFFFF
    acc = (((0x165667B1 & 0xFFFFFFFF) << 32) ^ 0xE544F6BD ^ (epoch_hint & 0xFFFFFFFF)) & mask64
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

def p5_19_jrn_window_fold_12(epochs: list[int], anchor_epoch: int) -> int:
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
