package builddag

type PipeStampedOp struct {
	SeqNo      uint32
	OpEpoch16  uint16
	PinUntil16 uint16
	OpKind     uint8
	Flags      uint8
	LogicalKey uint64
	RawPayload int64
}

type PipeBatchCursor struct {
	CursorEpoch16 uint16
	NextSeqNo     uint32
	EpochWraps    uint32
	readIdx       int
	queue         []PipeStampedOp
}

func NewPipeBatchCursor(startEpoch16 uint16) *PipeBatchCursor {
	return &PipeBatchCursor{
		CursorEpoch16: startEpoch16,
		NextSeqNo:     1,
	}
}

func (c *PipeBatchCursor) Ingest(ops []PipeWireOp) bool {
	if c.readIdx == len(c.queue) {
		c.readIdx = 0
		c.queue = c.queue[:0]
	}
	if len(c.queue)+len(ops) > PipeMaxBatchOps {
		return false
	}
	for _, op := range ops {
		ep := c.CursorEpoch16
		nxt := PipeEpoch16Add(ep, 1)
		if nxt < ep {
			c.EpochWraps++
		}
		c.CursorEpoch16 = nxt
		seq := c.NextSeqNo
		c.NextSeqNo++
		c.queue = append(c.queue, PipeStampedOp{
			SeqNo:      seq,
			OpEpoch16:  ep,
			PinUntil16: PipeEpoch16Add(ep, op.PinTTL),
			OpKind:     op.OpKind,
			Flags:      op.Flags,
			LogicalKey: op.LogicalKey,
			RawPayload: op.RawPayload,
		})
	}
	return true
}

func (c *PipeBatchCursor) Pop() (PipeStampedOp, bool) {
	if c.readIdx >= len(c.queue) {
		return PipeStampedOp{}, false
	}
	op := c.queue[c.readIdx]
	c.readIdx++
	return op, true
}

func PipeCurDiagLane0(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x9E3779B9)) ^ uint64(epochHint)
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

func PipeCurWindowFold0(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane1(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x24234424)) ^ uint64(epochHint)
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

func PipeCurWindowFold1(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane2(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0xAA0F0E8F)) ^ uint64(epochHint)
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

func PipeCurWindowFold2(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane3(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x2FFAD8FA)) ^ uint64(epochHint)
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

func PipeCurWindowFold3(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane4(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0xB5E6A365)) ^ uint64(epochHint)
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

func PipeCurWindowFold4(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane5(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x3BD26DD0)) ^ uint64(epochHint)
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

func PipeCurWindowFold5(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane6(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0xC1BE383B)) ^ uint64(epochHint)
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

func PipeCurWindowFold6(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane7(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x47AA02A6)) ^ uint64(epochHint)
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

func PipeCurWindowFold7(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane8(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0xCD95CD11)) ^ uint64(epochHint)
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

func PipeCurWindowFold8(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane9(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0x5381977C)) ^ uint64(epochHint)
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

func PipeCurWindowFold9(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCurDiagLane10(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xFD7046C5)) << 32) ^ uint64(uint32(0xD96D61E7)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x5103DE0B))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x5103DE0B)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeCurWindowFold10(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0xD96D61E7)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x5103DE0B) ^ uint32(anchorEpoch)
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
