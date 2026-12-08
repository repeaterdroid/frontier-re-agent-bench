package colstore

const (
	PipeCacheSlots     = 12
	PipeMerkleBuckets  = 16
	PipeMaxBatchOps    = 64
	PipeMaxJournalRecs = 256
	PipeMaxAuthRows    = 96
	PipeFrameMagic     = uint32(0x56335850)

	PipeOpUpsert      = uint8(1)
	PipeOpDelete      = uint8(2)
	PipeOpSpeculative = uint8(3)
	PipeOpCkptCut     = uint8(4)
)

type PipeSysConfig struct {
	InitialEpoch16      uint16
	CacheCapacity       uint16
	QuotaBurst          uint32
	QuotaRefillPerEpoch uint32
	DomainSalt          uint32
}

func NewPipeSysConfig(domainSalt uint32, stressProfile bool) PipeSysConfig {
	initEp := uint16(0xFFFB)
	burst := uint32(32)
	if stressProfile {
		initEp = 0xFFE2
		burst = 128
	}
	return PipeSysConfig{
		InitialEpoch16:      initEp,
		CacheCapacity:       PipeCacheSlots,
		QuotaBurst:          burst,
		QuotaRefillPerEpoch: 8,
		DomainSalt:          domainSalt ^ 0x811C9DC5 ^ uint32(14*0x9E37),
	}
}

func PipeEpoch16Diff(a uint16, b uint16) int16 {
	return int16(a - b)
}

func PipeEpoch16Add(e uint16, delta uint16) uint16 {
	return e + delta
}

func PipeMix64(x uint64, salt uint32) uint64 {
	x ^= uint64(salt) * 0x9E3779B97F4A7C15
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	x ^= x >> 31
	return x | 1
}

func PipeCrc32Bytes(data []byte, seed uint32) uint32 {
	crc := ^seed
	for _, b := range data {
		crc ^= uint32(b)
		for bit := 0; bit < 8; bit++ {
			var mask uint32
			if (crc & 1) != 0 {
				mask = 0xFFFFFFFF
			}
			crc = (crc >> 1) ^ (0xEDB88320 & mask)
		}
	}
	return ^crc
}

func PipeCfgDiagLane0(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x9E3779B9)) ^ uint64(epochHint)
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

func PipeCfgWindowFold0(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane1(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x24234424)) ^ uint64(epochHint)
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

func PipeCfgWindowFold1(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane2(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0xAA0F0E8F)) ^ uint64(epochHint)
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

func PipeCfgWindowFold2(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane3(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x2FFAD8FA)) ^ uint64(epochHint)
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

func PipeCfgWindowFold3(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane4(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0xB5E6A365)) ^ uint64(epochHint)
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

func PipeCfgWindowFold4(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane5(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x3BD26DD0)) ^ uint64(epochHint)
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

func PipeCfgWindowFold5(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane6(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0xC1BE383B)) ^ uint64(epochHint)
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

func PipeCfgWindowFold6(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane7(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x47AA02A6)) ^ uint64(epochHint)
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

func PipeCfgWindowFold7(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane8(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0xCD95CD11)) ^ uint64(epochHint)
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

func PipeCfgWindowFold8(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane9(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0x5381977C)) ^ uint64(epochHint)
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

func PipeCfgWindowFold9(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeCfgDiagLane10(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x811C9DC5)) << 32) ^ uint64(uint32(0xD96D61E7)) ^ uint64(epochHint)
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

func PipeCfgWindowFold10(epochs []uint16, anchorEpoch uint16) uint32 {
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
