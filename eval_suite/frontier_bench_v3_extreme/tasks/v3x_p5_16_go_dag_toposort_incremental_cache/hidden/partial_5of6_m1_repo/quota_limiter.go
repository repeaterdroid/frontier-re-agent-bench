package builddag

type PipeQuotaLimiter struct {
	TokensAvail  uint32
	BurstCap     uint32
	RefillRate   uint32
	LastEpoch16  uint16
	AdmittedOps  uint32
	ThrottledOps uint32
	ShardCredits [8]uint32
}

func NewPipeQuotaLimiter(cfg PipeSysConfig) *PipeQuotaLimiter {
	burst := cfg.QuotaBurst
	if burst == 0 {
		burst = 64
	}
	rate := cfg.QuotaRefillPerEpoch
	if rate == 0 {
		rate = 4
	}
	ql := &PipeQuotaLimiter{
		TokensAvail: burst,
		BurstCap:    burst,
		RefillRate:  rate,
		LastEpoch16: cfg.InitialEpoch16,
	}
	for i := 0; i < 8; i++ {
		ql.ShardCredits[i] = burst
	}
	return ql
}

func (ql *PipeQuotaLimiter) Admit(op PipeStampedOp, cost uint32) bool {
	ediff := PipeEpoch16Diff(op.OpEpoch16, ql.LastEpoch16)
	if ediff > 0 {
		add := uint32(ediff) * ql.RefillRate
		if ql.TokensAvail+add > ql.BurstCap {
			ql.TokensAvail = ql.BurstCap
		} else {
			ql.TokensAvail += add
		}
		for s := 0; s < 8; s++ {
			if ql.ShardCredits[s]+add > ql.BurstCap {
				ql.ShardCredits[s] = ql.BurstCap
			} else {
				ql.ShardCredits[s] += add
			}
		}
		ql.LastEpoch16 = op.OpEpoch16
	}
	shard := op.LogicalKey & 7
	need := cost
	if need == 0 {
		need = 1
	}
	if ql.TokensAvail < need || ql.ShardCredits[shard] < need {
		ql.ThrottledOps++
		return false
	}
	ql.TokensAvail -= need
	ql.ShardCredits[shard] -= need
	ql.AdmittedOps++
	return true
}

func PipeQtaDiagLane0(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x9E3779B9)) ^ uint64(epochHint)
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

func PipeQtaWindowFold0(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane1(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x24234424)) ^ uint64(epochHint)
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

func PipeQtaWindowFold1(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane2(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0xAA0F0E8F)) ^ uint64(epochHint)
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

func PipeQtaWindowFold2(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane3(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x2FFAD8FA)) ^ uint64(epochHint)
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

func PipeQtaWindowFold3(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane4(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0xB5E6A365)) ^ uint64(epochHint)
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

func PipeQtaWindowFold4(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane5(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x3BD26DD0)) ^ uint64(epochHint)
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

func PipeQtaWindowFold5(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane6(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0xC1BE383B)) ^ uint64(epochHint)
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

func PipeQtaWindowFold6(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane7(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x47AA02A6)) ^ uint64(epochHint)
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

func PipeQtaWindowFold7(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane8(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0xCD95CD11)) ^ uint64(epochHint)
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

func PipeQtaWindowFold8(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane9(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0x5381977C)) ^ uint64(epochHint)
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

func PipeQtaWindowFold9(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeQtaDiagLane10(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0xA24BAED4)) << 32) ^ uint64(uint32(0xD96D61E7)) ^ uint64(epochHint)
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

func PipeQtaWindowFold10(epochs []uint16, anchorEpoch uint16) uint32 {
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
