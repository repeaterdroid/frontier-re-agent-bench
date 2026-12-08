use crate::ckpt_journal::{journal_entry_crc, PipeCkptJournal};
use crate::sys_config::{mix64, PIPE_OP_SPECULATIVE};

#[derive(Clone, Copy, Debug, Default)]
pub struct PipeScrubReport {
    pub scanned: u32,
    pub quarantined_count: u32,
    pub crc_faults: u32,
    pub scrub_digest: u64,
}

pub fn scrubber_run(jr: &PipeCkptJournal) -> (PipeScrubReport, Vec<bool>) {
    let mut rep = PipeScrubReport {
        scanned: 0,
        quarantined_count: 0,
        crc_faults: 0,
        scrub_digest: 0x517C_C1B7_2722_0A95,
    };
    let mut flags = Vec::with_capacity(jr.entries.len());
    for e in &jr.entries {
        rep.scanned += 1;
        let exp_c = journal_entry_crc(e.lsn, e.epoch16, e.op_kind, e.committed, e.key, e.value);
        let bad_crc = exp_c != e.crc;
        if bad_crc {
            rep.crc_faults += 1;
        }
        let q = bad_crc || e.committed == 0 || e.op_kind == PIPE_OP_SPECULATIVE;
        flags.push(q);
        if q {
            rep.quarantined_count += 1;
        }
        rep.scrub_digest ^= mix64(e.key ^ (e.value as u64) ^ (q as u64), e.lsn);
    }
    (rep, flags)
}

pub fn p5_10_scb_diag_lane_0(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x9E3779B9u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_0(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_1(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x24234424u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_1(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_2(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0xAA0F0E8Fu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_2(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_3(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x2FFAD8FAu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_3(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_4(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0xB5E6A365u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_4(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_5(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x3BD26DD0u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_5(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_6(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0xC1BE383Bu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_6(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_7(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x47AA02A6u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_7(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_8(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0xCD95CD11u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_8(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_9(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x5381977Cu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_10_scb_window_fold_9(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_10_scb_diag_lane_10(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0xD96D61E7u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x5103DE0Bu32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x5103DE0Bu32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_scb_window_fold_10(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0xD96D61E7u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x5103DE0Bu32 ^ (anchor_epoch as u32);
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

pub fn p5_10_scb_diag_lane_11(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x517C_C1B7u32 as u64) << 32) ^ (0x5F592C52u32 as u64) ^ (epoch_hint as u64);
    if samples.is_empty() {
        acc ^= 0x78D8C93Au32 as u64;
        acc = acc.rotate_left(13);
        return acc.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    }
    for (i, &smp) in samples.iter().enumerate() {
        let mut v = smp ^ ((i as u64).wrapping_mul(0x78D8C93Au32 as u64));
        v ^= v >> 29;
        v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= v.wrapping_add(acc.rotate_left(7));
        if (i & 3) == 3 {
            acc = (acc ^ (acc >> 31)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
        }
    }
    acc ^ (acc >> 32)
}

pub fn p5_10_scb_window_fold_11(epochs: &[u16], anchor_epoch: u16) -> u32 {
    if epochs.is_empty() {
        return (anchor_epoch as u32) ^ 0x5F592C52u32;
    }
    let mut ahead: u32 = 0;
    let mut behind: u32 = 0;
    let mut fold: u32 = 0x78D8C93Au32 ^ (anchor_epoch as u32);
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
