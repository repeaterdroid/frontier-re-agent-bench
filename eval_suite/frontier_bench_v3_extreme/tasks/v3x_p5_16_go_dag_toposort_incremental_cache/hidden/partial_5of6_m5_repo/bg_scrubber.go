package builddag

type PipeScrubReport struct {
	Scanned          uint32
	QuarantinedCount uint32
	CRCFaults        uint32
	ScrubDigest      uint64
}

func PipeScrubberRun(jr *PipeCkptJournal) (PipeScrubReport, []bool) {
	rep := PipeScrubReport{ScrubDigest: 0x517CC1B727220A95}
	flags := make([]bool, len(jr.Entries))
	for i, e := range jr.Entries {
		rep.Scanned++
		expC := pipeJournalEntryCRC(e.LSN, e.Epoch16, e.OpKind, e.Committed, e.Key, e.Value)
		badCRC := expC != e.CRC
		if badCRC {
			rep.CRCFaults++
		}
		q := badCRC || e.Committed == 0 || e.OpKind == PipeOpSpeculative
		flags[i] = q
		var qv uint64
		if q {
			rep.QuarantinedCount++
			qv = 1
		}
		rep.ScrubDigest ^= PipeMix64(e.Key^uint64(e.Value)^qv, e.LSN)
	}
	return rep, flags
}

func PipeScbDiagLane0(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x9E3779B9)) ^ uint64(epochHint)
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

func PipeScbWindowFold0(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane1(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x24234424)) ^ uint64(epochHint)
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

func PipeScbWindowFold1(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane2(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0xAA0F0E8F)) ^ uint64(epochHint)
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

func PipeScbWindowFold2(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane3(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x2FFAD8FA)) ^ uint64(epochHint)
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

func PipeScbWindowFold3(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane4(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0xB5E6A365)) ^ uint64(epochHint)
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

func PipeScbWindowFold4(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane5(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x3BD26DD0)) ^ uint64(epochHint)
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

func PipeScbWindowFold5(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane6(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0xC1BE383B)) ^ uint64(epochHint)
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

func PipeScbWindowFold6(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane7(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x47AA02A6)) ^ uint64(epochHint)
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

func PipeScbWindowFold7(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane8(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0xCD95CD11)) ^ uint64(epochHint)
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

func PipeScbWindowFold8(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane9(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x5381977C)) ^ uint64(epochHint)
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

func PipeScbWindowFold9(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane10(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0xD96D61E7)) ^ uint64(epochHint)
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

func PipeScbWindowFold10(epochs []uint16, anchorEpoch uint16) uint32 {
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

func PipeScbDiagLane11(samples []uint64, epochHint uint32) uint64 {
	acc := (uint64(uint32(0x517CC1B7)) << 32) ^ uint64(uint32(0x5F592C52)) ^ uint64(epochHint)
	if len(samples) == 0 {
		acc ^= uint64(uint32(0x78D8C93A))
		acc = (acc << 13) | (acc >> 51)
		return acc * 0xBF58476D1CE4E5B9
	}
	for i, smp := range samples {
		v := smp ^ (uint64(i) * uint64(uint32(0x78D8C93A)))
		v ^= v >> 29
		v *= 0x94D049BB133111EB
		acc ^= v + ((acc << 7) | (acc >> 57))
		if (i & 3) == 3 {
			acc = (acc ^ (acc >> 31)) * 0xD6E8FEB86659FD93
		}
	}
	return acc ^ (acc >> 32)
}

func PipeScbWindowFold11(epochs []uint16, anchorEpoch uint16) uint32 {
	if len(epochs) == 0 {
		return uint32(anchorEpoch) ^ uint32(0x5F592C52)
	}
	var ahead uint32
	var behind uint32
	fold := uint32(0x78D8C93A) ^ uint32(anchorEpoch)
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
