package templates

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/store"
)

// Unambiguous alphabet (excludes 0/O/1/I/L) for 6-char share codes.
const shareAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

var validPersonalities = map[string]bool{
	"balanced":  true,
	"flanker":   true,
	"kiter":     true,
	"disruptor": true,
	"feinter":   true,
}

type CreateRequest struct {
	Name          string  `json:"name"`
	Personality   string  `json:"personality"`
	HPMult        float64 `json:"hp_mult"`
	SpeedMult     float64 `json:"speed_mult"`
	SpawnRateMult float64 `json:"spawn_rate_mult"`
	FeintFreq     float64 `json:"feint_freq"`
	EnableLLM     bool    `json:"enable_llm"`
	EnableEaster  bool    `json:"enable_easter"`
}

// ValidateAndBuild enforces server hard bounds and anti-farm reward capping.
func ValidateAndBuild(req CreateRequest, authorID string, existing map[string]*store.PVETemplate, now time.Time) (*store.PVETemplate, error) {
	name := strings.TrimSpace(req.Name)
	if len(name) < 2 || len(name) > 40 {
		return nil, errors.New("template name must be 2..40 characters")
	}
	pers := strings.ToLower(strings.TrimSpace(req.Personality))
	if pers == "" {
		pers = "balanced"
	}
	if !validPersonalities[pers] {
		return nil, fmt.Errorf("invalid ai personality %q", pers)
	}
	if req.HPMult < 0.6 || req.HPMult > 2.5 {
		return nil, errors.New("hp_mult must be within [0.6, 2.5]")
	}
	if req.SpeedMult < 0.7 || req.SpeedMult > 1.5 {
		return nil, errors.New("speed_mult must be within [0.7, 1.5]")
	}
	if req.SpawnRateMult < 0.5 || req.SpawnRateMult > 2.0 {
		return nil, errors.New("spawn_rate_mult must be within [0.5, 2.0]")
	}
	if req.FeintFreq < 0.0 || req.FeintFreq > 1.0 {
		return nil, errors.New("feint_freq must be within [0.0, 1.0]")
	}

	// Anti-farm hard cap: making enemies easier proportionally scales down reward;
	// making enemies harder NEVER exceeds 1.0x to prevent custom-template exploit farming.
	difficultyScore := req.HPMult * req.SpeedMult * (0.5 + 0.5*req.SpawnRateMult)
	rewardCap := difficultyScore
	if rewardCap > 1.0 {
		rewardCap = 1.0
	}
	if rewardCap < 0.25 {
		rewardCap = 0.25
	}

	code, err := generateUniqueCode(existing)
	if err != nil {
		return nil, err
	}
	return &store.PVETemplate{
		Code:          code,
		Name:          name,
		AuthorID:      authorID,
		Personality:   pers,
		HPMult:        req.HPMult,
		SpeedMult:     req.SpeedMult,
		SpawnRateMult: req.SpawnRateMult,
		FeintFreq:     req.FeintFreq,
		EnableLLM:     req.EnableLLM,
		EnableEaster:  req.EnableEaster,
		RewardCapMult: rewardCap,
		CreatedUnix:   now.Unix(),
	}, nil
}

func generateUniqueCode(existing map[string]*store.PVETemplate) (string, error) {
	maxN := big.NewInt(int64(len(shareAlphabet)))
	for attempt := 0; attempt < 32; attempt++ {
		var b strings.Builder
		for i := 0; i < 6; i++ {
			n, err := rand.Int(rand.Reader, maxN)
			if err != nil {
				return "", err
			}
			b.WriteByte(shareAlphabet[n.Int64()])
		}
		code := b.String()
		if _, dup := existing[code]; !dup {
			return code, nil
		}
	}
	return "", errors.New("failed to allocate unique 6-char share code")
}
