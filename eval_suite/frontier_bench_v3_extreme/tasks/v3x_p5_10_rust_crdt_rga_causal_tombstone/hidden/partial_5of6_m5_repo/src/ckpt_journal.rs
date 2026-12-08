use crate::sys_config::{
    crc32_bytes, epoch16_diff, PIPE_MAX_AUTH_ROWS, PIPE_MAX_JOURNAL_RECS,
    PIPE_OP_DELETE, PIPE_OP_SPECULATIVE, PIPE_OP_UPSERT,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct PipeAuthRow {
    pub key: u64,
    pub value: i64,
    pub epoch16: u16,
    pub occupied: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PipeJournalEntry {
    pub lsn: u32,
    pub epoch16: u16,
    pub op_kind: u8,
    pub committed: u8,
    pub from_writeback: u8,
    pub key: u64,
    pub value: i64,
    pub crc: u32,
}

pub fn journal_entry_crc(lsn: u32, ep: u16, kind: u8, comm: u8, key: u64, val: i64) -> u32 {
    let mut tmp = [0u8; 24];
    tmp[0..4].copy_from_slice(&lsn.to_le_bytes());
    tmp[4..6].copy_from_slice(&ep.to_le_bytes());
    tmp[6] = kind;
    tmp[7] = comm;
    tmp[8..16].copy_from_slice(&key.to_le_bytes());
    tmp[16..24].copy_from_slice(&(val as u64).to_le_bytes());
    crc32_bytes(&tmp, 0x1656_67B1)
}

pub struct PipeCkptJournal {
    pub entries: Vec<PipeJournalEntry>,
    pub next_lsn: u32,
    pub has_fuzzy_cut: bool,
    pub fuzzy_cut_epoch16: u16,
    pub baseline: Vec<PipeAuthRow>,
    pub writeback_flushes: u32,
}

impl PipeCkptJournal {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_lsn: 1,
            has_fuzzy_cut: false,
            fuzzy_cut_epoch16: 0,
            baseline: Vec::new(),
            writeback_flushes: 0,
        }
    }

    pub fn append(&mut self, key: u64, value: i64, epoch16: u16, op_kind: u8, committed: u8, from_wb: u8) -> bool {
        if self.entries.len() >= PIPE_MAX_JOURNAL_RECS {
            return false;
        }
        let lsn = self.next_lsn;
        self.next_lsn += 1;
        let crc = journal_entry_crc(lsn, epoch16, op_kind, committed, key, value);
        self.entries.push(PipeJournalEntry {
            lsn,
            epoch16,
            op_kind,
            committed,
            from_writeback: from_wb,
            key,
            value,
            crc,
        });
        if from_wb != 0 {
            self.writeback_flushes += 1;
        }
        true
    }

    pub fn begin_fuzzy_ckpt(&mut self, cut_epoch16: u16, live_rows: &[PipeAuthRow]) {
        self.has_fuzzy_cut = true;
        self.fuzzy_cut_epoch16 = cut_epoch16;
        self.baseline.clear();
        for r in live_rows {
            if r.occupied && self.baseline.len() < PIPE_MAX_AUTH_ROWS {
                self.baseline.push(*r);
            }
        }
    }

    pub fn replay_fuzzy(&self, quarantine_flags: &[bool]) -> Vec<PipeAuthRow> {
        let mut out: Vec<PipeAuthRow> = Vec::new();
        let upsert_row = |rows: &mut Vec<PipeAuthRow>, key: u64, val: i64, ep: u16| {
            if let Some(hit) = rows.iter_mut().find(|r| r.occupied && r.key == key) {
                hit.value = val;
                hit.epoch16 = ep;
                return;
            }
            if let Some(free) = rows.iter_mut().find(|r| !r.occupied) {
                *free = PipeAuthRow { key, value: val, epoch16: ep, occupied: true };
                return;
            }
            if rows.len() < PIPE_MAX_AUTH_ROWS {
                rows.push(PipeAuthRow { key, value: val, epoch16: ep, occupied: true });
            }
        };
        for b in &self.baseline {
            if b.occupied {
                upsert_row(&mut out, b.key, b.value, b.epoch16);
            }
        }
        for (i, e) in self.entries.iter().enumerate() {
            let exp_c = journal_entry_crc(e.lsn, e.epoch16, e.op_kind, e.committed, e.key, e.value);
            if e.crc != exp_c {
                break;
            }
            if i < quarantine_flags.len() && quarantine_flags[i] {
                continue;
            }
            if e.committed == 0 {
                continue;
            }
            if self.has_fuzzy_cut && epoch16_diff(e.epoch16, self.fuzzy_cut_epoch16) < 0 {
                continue;
            }
            if e.op_kind == PIPE_OP_UPSERT || e.op_kind == PIPE_OP_SPECULATIVE {
                upsert_row(&mut out, e.key, e.value, e.epoch16);
            } else if e.op_kind == PIPE_OP_DELETE {
                if let Some(hit) = out.iter_mut().find(|r| r.occupied && r.key == e.key) {
                    hit.occupied = false;
                }
            }
        }
        out.into_iter().filter(|r| r.occupied).collect()
    }
}

pub fn p5_10_jrn_diag_lane_0(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x9E3779B9u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0xC2B2AE35u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0xC2B2AE35u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_0(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x9E3779B9u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0xC2B2AE35u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_1(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x24234424u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0xEA879964u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0xEA879964u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_1(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x24234424u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0xEA879964u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_2(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0xAA0F0E8Fu32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x125C8493u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x125C8493u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_2(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0xAA0F0E8Fu32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x125C8493u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_3(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x2FFAD8FAu32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x3A316FC2u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x3A316FC2u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_3(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x2FFAD8FAu32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x3A316FC2u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_4(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0xB5E6A365u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x62065AF1u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x62065AF1u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_4(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0xB5E6A365u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x62065AF1u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_5(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x3BD26DD0u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x89DB4620u32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x89DB4620u32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_5(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x3BD26DD0u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x89DB4620u32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_6(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0xC1BE383Bu32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0xB1B0314Fu32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0xB1B0314Fu32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_6(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0xC1BE383Bu32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0xB1B0314Fu32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_7(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x47AA02A6u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0xD9851C7Eu32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0xD9851C7Eu32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_7(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x47AA02A6u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0xD9851C7Eu32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_8(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0xCD95CD11u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x015A07ADu32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x015A07ADu32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_8(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0xCD95CD11u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x015A07ADu32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}

pub fn p5_10_jrn_diag_lane_9(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x1656_67B1u32 as u64) << 32) ^ (0x5381977Cu32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x292EF2DCu32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x292EF2DCu32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_jrn_window_fold_9(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x5381977Cu32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x292EF2DCu32 ^ (anchor_epoch as u32);
    for &ep in epochs {
        let delta = ep.wrapping_sub(anchor_epoch) as i16;
        if delta >= 0 {
            ahead += 1;
            fold = fold.rotate_left(5) ^ ((delta as u16) as u32);
        } else {
            behind += 1;
            fold = fold.rotate_left(3).wrapping_add(((-delta) as u16) as u32);
        }
    }
    fold ^ (ahead << 16) ^ behind
}
