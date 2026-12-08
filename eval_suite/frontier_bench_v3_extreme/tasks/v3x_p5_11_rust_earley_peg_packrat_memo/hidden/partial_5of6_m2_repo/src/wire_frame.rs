use crate::sys_config::{crc32_bytes, PIPE_FRAME_MAGIC, PIPE_MAX_BATCH_OPS};

#[derive(Clone, Copy, Debug, Default)]
pub struct PipeWireOp {
    pub op_kind: u8,
    pub flags: u8,
    pub pin_ttl: u16,
    pub logical_key: u64,
    pub raw_payload: i64,
}

pub fn wire_encode(batch_seq: u16, base_epoch16: u16, ops: &[PipeWireOp]) -> Option<Vec<u8>> {
    if ops.len() > PIPE_MAX_BATCH_OPS {
        return None;
    }
    let mut out = Vec::with_capacity(12 + ops.len() * 20 + 4);
    out.extend_from_slice(&PIPE_FRAME_MAGIC.to_le_bytes());
    out.extend_from_slice(&batch_seq.to_le_bytes());
    out.extend_from_slice(&base_epoch16.to_le_bytes());
    out.extend_from_slice(&(ops.len() as u16).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    for op in ops {
        out.push(op.op_kind);
        out.push(op.flags);
        out.extend_from_slice(&op.pin_ttl.to_le_bytes());
        out.extend_from_slice(&op.logical_key.to_le_bytes());
        out.extend_from_slice(&(op.raw_payload as u64).to_le_bytes());
    }
    let crc = crc32_bytes(&out, 0x5633_5800 ^ (batch_seq as u32));
    out.extend_from_slice(&crc.to_le_bytes());
    Some(out)
}

pub fn wire_decode(buf: &[u8]) -> Option<(u16, u16, Vec<PipeWireOp>)> {
    if buf.len() < 16 {
        return None;
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != PIPE_FRAME_MAGIC {
        return None;
    }
    let seq = u16::from_le_bytes([buf[4], buf[5]]);
    let base_ep = u16::from_le_bytes([buf[6], buf[7]]);
    let cnt = u16::from_le_bytes([buf[8], buf[9]]) as usize;
    if cnt > PIPE_MAX_BATCH_OPS || buf.len() != 12 + cnt * 20 + 4 {
        return None;
    }
    let body_end = buf.len() - 4;
    let got_crc = u32::from_le_bytes([buf[body_end], buf[body_end + 1], buf[body_end + 2], buf[body_end + 3]]);
    let exp_crc = crc32_bytes(&buf[..body_end], 0x5633_5800 ^ (seq as u32));
    if got_crc != exp_crc {
        return None;
    }
    let mut ops = Vec::with_capacity(cnt);
    let mut off = 12usize;
    for _ in 0..cnt {
        let op_kind = buf[off];
        let flags = buf[off + 1];
        let pin_ttl = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
        let mut kb = [0u8; 8];
        kb.copy_from_slice(&buf[off + 4..off + 12]);
        let mut pb = [0u8; 8];
        pb.copy_from_slice(&buf[off + 12..off + 20]);
        ops.push(PipeWireOp {
            op_kind,
            flags,
            pin_ttl,
            logical_key: u64::from_le_bytes(kb),
            raw_payload: u64::from_le_bytes(pb) as i64,
        });
        off += 20;
    }
    Some((seq, base_ep, ops))
}

pub fn p5_11_wire_diag_lane_0(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x9E3779B9u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_0(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_1(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x24234424u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_1(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_2(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0xAA0F0E8Fu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_2(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_3(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x2FFAD8FAu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_3(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_4(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0xB5E6A365u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_4(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_5(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x3BD26DD0u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_5(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_6(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0xC1BE383Bu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_6(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_7(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x47AA02A6u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_7(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_8(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0xCD95CD11u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_8(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_9(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0x5381977Cu32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_9(epochs: &[u16], anchor_epoch: u16) -> u32 {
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

pub fn p5_11_wire_diag_lane_10(samples: &[u64], epoch_hint: u32) -> u64 {
    let mut acc: u64 = ((0x9E37_79B9u32 as u64) << 32) ^ (0xD96D61E7u32 as u64) ^ (epoch_hint as u64);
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

pub fn p5_11_wire_window_fold_10(epochs: &[u16], anchor_epoch: u16) -> u32 {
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
