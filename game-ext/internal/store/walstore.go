package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/catalog"
)

type TrialGrant struct {
	SKUID       string `json:"sku_id"`
	RoomID      string `json:"room_id"`
	StartedUnix int64  `json:"started_unix"`
	Active      bool   `json:"active"`
}

type GiftGrant struct {
	GiftID       string `json:"gift_id"`
	OrderID      string `json:"order_id"`
	SlotBit      uint32 `json:"slot_bit"`
	FromPlayerID string `json:"from_player_id"`
	SKUID        string `json:"sku_id"`
	GrantedUnix  int64  `json:"granted_unix"`
	Revoked      bool   `json:"revoked"`
}

type TravelogueProgress struct {
	VolumeID       string `json:"volume_id"`
	UnlockedPaid   bool   `json:"unlocked_paid"`
	XP             int64  `json:"xp"`
	Level          int    `json:"level"`
	ClaimedLevels  []int  `json:"claimed_levels"`
	NeverExpires   bool   `json:"never_expires"`
}

type MatchRecord struct {
	MatchID       string `json:"match_id"`
	RoomID        string `json:"room_id"`
	Mode          string `json:"mode"`
	Won           bool   `json:"won"`
	DurationSec   int    `json:"duration_sec"`
	FeverTriggers int    `json:"fever_triggers"`
	SettledUnix   int64  `json:"settled_unix"`
}

type PlayerRecord struct {
	PlayerID           string               `json:"player_id"`
	DisplayName        string               `json:"display_name"`
	Channel            string               `json:"channel"`
	Platform           string               `json:"platform"`
	OwnedSKUs          []string             `json:"owned_skus"`
	ActiveTrial        *TrialGrant          `json:"active_trial,omitempty"`
	GiftGrants         []GiftGrant          `json:"gift_grants"`
	RevokedGiftBitmap  []uint64             `json:"revoked_gift_bitmap"`
	TravelogueVolumes  []TravelogueProgress `json:"travelogue_volumes"`
	WeeklyAdClaims     map[string]int       `json:"weekly_ad_claims"`
	WeeklyPropClaims   map[string]int       `json:"weekly_prop_claims"`
	RecentMatches      []MatchRecord        `json:"recent_matches"`
	CreatedUnix        int64                `json:"created_unix"`
}

type OrderRecord struct {
	OrderID         string   `json:"order_id"`
	IdempotencyKey  string   `json:"idempotency_key"`
	PlayerID        string   `json:"player_id"`
	Platform        string   `json:"platform"`
	Channel         string   `json:"channel"`
	SKUID           string   `json:"sku_id"`
	GrantItems      []string `json:"grant_items"`
	GiftRecipientID string   `json:"gift_recipient_id,omitempty"`
	GiftID          string   `json:"gift_id,omitempty"`
	AmountFen       int64    `json:"amount_fen"`
	Status          string   `json:"status"` // pending | paid | refunded
	ExternalTxID    string   `json:"external_tx_id,omitempty"`
	CreatedUnix     int64    `json:"created_unix"`
	PaidUnix        int64    `json:"paid_unix,omitempty"`
	RefundedUnix    int64    `json:"refunded_unix,omitempty"`
}

type PVETemplate struct {
	Code           string  `json:"code"`
	Name           string  `json:"name"`
	AuthorID       string  `json:"author_id"`
	Personality    string  `json:"personality"`     // balanced | flanker | kiter | disruptor | feinter
	HPMult         float64 `json:"hp_mult"`         // [0.6, 2.5]
	SpeedMult      float64 `json:"speed_mult"`      // [0.7, 1.5]
	SpawnRateMult  float64 `json:"spawn_rate_mult"` // [0.5, 2.0]
	FeintFreq      float64 `json:"feint_freq"`      // [0.0, 1.0]
	EnableLLM      bool    `json:"enable_llm"`
	EnableEaster   bool    `json:"enable_easter"`
	RewardCapMult  float64 `json:"reward_cap_mult"` // anti-farm hard cap <= 1.0
	CreatedUnix    int64   `json:"created_unix"`
}

type RoomRecord struct {
	RoomID       string   `json:"room_id"`
	HostPlayerID string   `json:"host_player_id"`
	Mode         string   `json:"mode"` // 2v2 | ffa | pve_coop | quick_duel
	TemplateCode string   `json:"template_code,omitempty"`
	HostDLCIDs   []string `json:"host_dlc_ids"`
	MemberIDs    []string `json:"member_ids"`
	CreatedUnix  int64    `json:"created_unix"`
}

type AuditEvent struct {
	TimestampUnix int64  `json:"ts"`
	Action        string `json:"action"`
	ActorID       string `json:"actor_id"`
	TargetID      string `json:"target_id,omitempty"`
	Detail        string `json:"detail"`
	RemoteIP      string `json:"remote_ip,omitempty"`
}

type Snapshot struct {
	SchemaVersion int                      `json:"schema_version"`
	NextGiftBit   uint32                   `json:"next_gift_bit"`
	Players       map[string]*PlayerRecord `json:"players"`
	Orders        map[string]*OrderRecord  `json:"orders"`
	OrderByIdemp  map[string]string        `json:"order_by_idemp"`
	Templates     map[string]*PVETemplate  `json:"templates"`
	Rooms         map[string]*RoomRecord   `json:"rooms"`
	UsedNonces    map[string]int64         `json:"used_nonces"`
}

type walEntry struct {
	Seq       uint64   `json:"seq"`
	Timestamp int64    `json:"ts"`
	Snapshot  Snapshot `json:"snapshot"`
}

// WALStore provides durable, crash-safe atomic snapshot + write-ahead log persistence.
type WALStore struct {
	mu           sync.Mutex
	dir          string
	walPath      string
	snapshotPath string
	auditPath    string
	seq          uint64
	state        Snapshot
}

func OpenWAL(dir string) (*WALStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &WALStore{
		dir:          dir,
		walPath:      filepath.Join(dir, "platform.wal.jsonl"),
		snapshotPath: filepath.Join(dir, "platform.snapshot.json"),
		auditPath:    filepath.Join(dir, "audit.jsonl"),
		state:        newEmptySnapshot(),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func newEmptySnapshot() Snapshot {
	return Snapshot{
		SchemaVersion: 1,
		Players:       make(map[string]*PlayerRecord),
		Orders:        make(map[string]*OrderRecord),
		OrderByIdemp:  make(map[string]string),
		Templates:     make(map[string]*PVETemplate),
		Rooms:         make(map[string]*RoomRecord),
		UsedNonces:    make(map[string]int64),
	}
}

func (s *WALStore) ensureMaps() {
	if s.state.Players == nil {
		s.state.Players = make(map[string]*PlayerRecord)
	}
	if s.state.Orders == nil {
		s.state.Orders = make(map[string]*OrderRecord)
	}
	if s.state.OrderByIdemp == nil {
		s.state.OrderByIdemp = make(map[string]string)
	}
	if s.state.Templates == nil {
		s.state.Templates = make(map[string]*PVETemplate)
	}
	if s.state.Rooms == nil {
		s.state.Rooms = make(map[string]*RoomRecord)
	}
	if s.state.UsedNonces == nil {
		s.state.UsedNonces = make(map[string]int64)
	}
}

func (s *WALStore) load() error {
	if raw, err := os.ReadFile(s.snapshotPath); err == nil && len(raw) > 0 {
		var snap Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return fmt.Errorf("corrupt snapshot %s: %w", s.snapshotPath, err)
		}
		s.state = snap
	}
	f, err := os.Open(s.walPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.ensureMaps()
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var e walEntry
		if err := json.Unmarshal(line, &e); err != nil {
			// Tail truncation after power loss is safely ignored; previous snapshot+entries remain intact.
			break
		}
		s.state = e.Snapshot
		s.seq = e.Seq
	}
	s.ensureMaps()
	return nil
}

// Update runs a serialized transaction, appends an fsynced WAL entry, and periodically compacts snapshot.
func (s *WALStore) Update(fn func(st *Snapshot) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.state); err != nil {
		return err
	}
	s.seq++
	entry := walEntry{Seq: s.seq, Timestamp: time.Now().Unix(), Snapshot: s.state}
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if s.seq%25 == 0 {
		_ = s.compactLocked()
	}
	return nil
}

func (s *WALStore) Read(fn func(st *Snapshot)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.state)
}

func (s *WALStore) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.compactLocked()
}

func (s *WALStore) compactLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.snapshotPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.snapshotPath); err != nil {
		return err
	}
	return os.WriteFile(s.walPath, nil, 0o644)
}

func (s *WALStore) BackupTo(destFile string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.compactLocked(); err != nil {
		return err
	}
	src, err := os.Open(s.snapshotPath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(destFile), 0o755); err != nil {
		return err
	}
	dst, err := os.Create(destFile)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, err = io.Copy(dst, src)
	return err
}

func (s *WALStore) RestoreFrom(backupFile string) error {
	raw, err := os.ReadFile(backupFile)
	if err != nil {
		return err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("invalid backup json: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = snap
	s.ensureMaps()
	return s.compactLocked()
}

func (s *WALStore) AppendAudit(ev AuditEvent) {
	if ev.TimestampUnix == 0 {
		ev.TimestampUnix = time.Now().Unix()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(b)
}

// GetOrCreatePlayer guarantees every player receives the free default companion pet (0 combat bonus)
// and Volume 1 of the never-expiring Travelogue.
func GetOrCreatePlayer(st *Snapshot, playerID, displayName, channel, platform string, now time.Time) *PlayerRecord {
	if p, ok := st.Players[playerID]; ok {
		if displayName != "" {
			p.DisplayName = displayName
		}
		if platform != "" {
			p.Platform = platform
		}
		return p
	}
	p := &PlayerRecord{
		PlayerID:    playerID,
		DisplayName: displayName,
		Channel:     channel,
		Platform:    platform,
		OwnedSKUs:   []string{catalog.DefaultFreePetID},
		GiftGrants:  []GiftGrant{},
		TravelogueVolumes: []TravelogueProgress{
			{
				VolumeID:      "travelogue_vol1_spring",
				UnlockedPaid:  false,
				XP:            0,
				Level:         1,
				ClaimedLevels: []int{},
				NeverExpires:  true,
			},
		},
		WeeklyAdClaims:   map[string]int{},
		WeeklyPropClaims: map[string]int{},
		RecentMatches:    []MatchRecord{},
		CreatedUnix:      now.Unix(),
	}
	st.Players[playerID] = p
	return p
}

// EffectiveOwnedMap computes directly owned SKUs + non-revoked friend gifts (checked via bitmap).
func EffectiveOwnedMap(p *PlayerRecord) map[string]bool {
	m := make(map[string]bool, len(p.OwnedSKUs)+len(p.GiftGrants))
	for _, id := range p.OwnedSKUs {
		m[id] = true
	}
	for _, g := range p.GiftGrants {
		if !g.Revoked && !IsGiftBitRevoked(p.RevokedGiftBitmap, g.SlotBit) {
			m[g.SKUID] = true
		}
	}
	return m
}

func SetGiftBitRevoked(bitmap *[]uint64, slotBit uint32) {
	word := int(slotBit / 64)
	bit := slotBit % 64
	for len(*bitmap) <= word {
		*bitmap = append(*bitmap, 0)
	}
	(*bitmap)[word] |= (uint64(1) << bit)
}

func IsGiftBitRevoked(bitmap []uint64, slotBit uint32) bool {
	word := int(slotBit / 64)
	if word >= len(bitmap) {
		return false
	}
	return (bitmap[word] & (uint64(1) << (slotBit % 64))) != 0
}
