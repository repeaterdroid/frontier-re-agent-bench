package colstore

type PipeWireOp struct {
	OpKind     uint8
	Flags      uint8
	PinTTL     uint16
	LogicalKey uint64
	RawPayload int64
}

func pipePutU16LE(dst []byte, v uint16) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
}

func pipePutU32LE(dst []byte, v uint32) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
}

func pipePutU64LE(dst []byte, v uint64) {
	for i := 0; i < 8; i++ {
		dst[i] = byte(v >> (uint(i) * 8))
	}
}

func pipeGetU16LE(src []byte) uint16 {
	return uint16(src[0]) | (uint16(src[1]) << 8)
}

func pipeGetU32LE(src []byte) uint32 {
	return uint32(src[0]) | (uint32(src[1]) << 8) | (uint32(src[2]) << 16) | (uint32(src[3]) << 24)
}

func pipeGetU64LE(src []byte) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(src[i]) << (uint(i) * 8)
	}
	return v
}

func PipeWireEncode(batchSeq uint16, baseEpoch16 uint16, ops []PipeWireOp) ([]byte, bool) {
	if len(ops) > PipeMaxBatchOps {
		return nil, false
	}
	out := make([]byte, 12+len(ops)*20+4)
	pipePutU32LE(out[0:4], PipeFrameMagic)
	pipePutU16LE(out[4:6], batchSeq)
	pipePutU16LE(out[6:8], baseEpoch16)
	pipePutU16LE(out[8:10], uint16(len(ops)))
	pipePutU16LE(out[10:12], 1)
	off := 12
	for _, op := range ops {
		out[off] = op.OpKind
		out[off+1] = op.Flags
		pipePutU16LE(out[off+2:off+4], op.PinTTL)
		pipePutU64LE(out[off+4:off+12], op.LogicalKey)
		pipePutU64LE(out[off+12:off+20], uint64(op.RawPayload))
		off += 20
	}
	crc := PipeCrc32Bytes(out[:off], 0x56335800^uint32(batchSeq))
	pipePutU32LE(out[off:off+4], crc)
	return out, true
}

func PipeWireDecode(buf []byte) (uint16, uint16, []PipeWireOp, bool) {
	if len(buf) < 16 {
		return 0, 0, nil, false
	}
	if pipeGetU32LE(buf[0:4]) != PipeFrameMagic {
		return 0, 0, nil, false
	}
	seq := pipeGetU16LE(buf[4:6])
	baseEp := pipeGetU16LE(buf[6:8])
	cnt := int(pipeGetU16LE(buf[8:10]))
	if cnt > PipeMaxBatchOps || len(buf) != 12+cnt*20+4 {
		return 0, 0, nil, false
	}
	bodyEnd := len(buf) - 4
	gotCrc := pipeGetU32LE(buf[bodyEnd:])
	expCrc := PipeCrc32Bytes(buf[:bodyEnd], 0x56335800^uint32(seq))
	if gotCrc != expCrc {
		return 0, 0, nil, false
	}
	ops := make([]PipeWireOp, cnt)
	off := 12
	for i := 0; i < cnt; i++ {
		ops[i] = PipeWireOp{
			OpKind:     buf[off],
			Flags:      buf[off+1],
			PinTTL:     pipeGetU16LE(buf[off+2 : off+4]),
			LogicalKey: pipeGetU64LE(buf[off+4 : off+12]),
			RawPayload: int64(pipeGetU64LE(buf[off+12 : off+20])),
		}
		off += 20
	}
	return seq, baseEp, ops, true
}

func PipeWireDiagLane0(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x9E3779B9)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0xC2B2AE35))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0xC2B2AE35)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold0(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x9E3779B9)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0xC2B2AE35) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane1(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x24234424)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0xEA879964))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0xEA879964)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold1(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x24234424)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0xEA879964) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane2(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0xAA0F0E8F)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x125C8493))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x125C8493)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold2(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0xAA0F0E8F)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x125C8493) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane3(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x2FFAD8FA)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x3A316FC2))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x3A316FC2)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold3(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x2FFAD8FA)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x3A316FC2) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane4(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0xB5E6A365)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x62065AF1))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x62065AF1)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold4(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0xB5E6A365)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x62065AF1) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane5(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x3BD26DD0)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x89DB4620))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x89DB4620)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold5(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x3BD26DD0)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x89DB4620) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane6(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0xC1BE383B)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0xB1B0314F))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0xB1B0314F)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold6(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0xC1BE383B)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0xB1B0314F) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane7(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x47AA02A6)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0xD9851C7E))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0xD9851C7E)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold7(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x47AA02A6)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0xD9851C7E) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane8(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0xCD95CD11)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x015A07AD))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x015A07AD)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold8(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0xCD95CD11)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x015A07AD) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}

func PipeWireDiagLane9(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x9E3779B9)) << 32) ^ uint64(uint32(0x5381977C)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x292EF2DC))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x292EF2DC)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeWireWindowFold9(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x5381977C)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x292EF2DC) ^ uint32(anchorEpoch)
	for _, ep := range epochs {
		delta := int16(ep - anchorEpoch)
		if delta >= 0 {
			ahead++
			fold = ((fold << 5) | (fold >> 27)) ^ uint32(uint16(delta))
		} else {
			behind++
			fold = ((fold << 3) | (fold >> 29)) + uint32(uint16(-delta))
		}
	}
	return fold ^ (ahead << 16) ^ behind
}
