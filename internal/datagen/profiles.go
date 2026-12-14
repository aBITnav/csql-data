package datagen

import (
	"fmt"
	"math"
	"strings"
)

// LoadProfile selects the throughput traffic shape during `csql-data load`.
type LoadProfile string

const (
	ProfileSteady     LoadProfile = "steady"
	ProfileRamp       LoadProfile = "ramp"
	ProfileBurst      LoadProfile = "burst"
	ProfileSoak       LoadProfile = "soak"
	ProfileContention LoadProfile = "contention"
)

// ParseLoadProfile normalizes a `--profile` load shape flag.
func ParseLoadProfile(raw string) (LoadProfile, error) {
	switch LoadProfile(strings.ToLower(strings.TrimSpace(raw))) {
	case "", ProfileSteady:
		return ProfileSteady, nil
	case ProfileRamp:
		return ProfileRamp, nil
	case ProfileBurst:
		return ProfileBurst, nil
	case ProfileSoak:
		return ProfileSoak, nil
	case ProfileContention:
		return ProfileContention, nil
	default:
		return "", fmt.Errorf("unsupported load --profile %q (supported: steady, ramp, burst, soak, contention)", raw)
	}
}

// TPSAtProgress computes the instantaneous target TPS at fractional test progress `p` in [0.0, 1.0].
func TPSAtProgress(profile LoadProfile, baseTPS float64, progress float64) float64 {
	if baseTPS <= 0 {
		return 0
	}
	if progress < 0 {
		progress = 0
	}
	if progress > 1 {
		progress = 1
	}
	switch profile {
	case ProfileRamp:
		// Linearly ramp from 10% to 100% of target TPS
		return math.Max(1, baseTPS*(0.10+0.90*progress))
	case ProfileBurst:
		// Flash-sale 3x spike bursts during 25%-35% and 70%-80% windows
		if (progress >= 0.25 && progress <= 0.35) || (progress >= 0.70 && progress <= 0.80) {
			return baseTPS * 3.0
		}
		return baseTPS * 0.6
	case ProfileContention:
		return baseTPS
	default:
		return baseTPS
	}
}
