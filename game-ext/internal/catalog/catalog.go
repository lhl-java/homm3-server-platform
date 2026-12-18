package catalog

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// SKU represents a conscience-commercialization store item.
// Hard invariants: CombatBonus MUST be 0, IsGacha MUST be false.
type SKU struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Tier          string   `json:"tier"`           // icebreaker | bundle | cosmetic | pet | travelogue | room_prop | buyout | dlc | supporter
	Category      string   `json:"category"`       // fx | drop_skin | crit_font | wardrobe | no_ad | share_frame | hero_skin | pet | bundle | travelogue | room_theme | buyout | dlc | supporter
	PriceFen      int64    `json:"price_fen"`      // CNY fen (100 = 1 RMB)
	CombatBonus   int      `json:"combat_bonus"`   // MUST ALWAYS BE 0
	IsGacha       bool     `json:"is_gacha"`       // MUST ALWAYS BE FALSE
	SupportsTrial bool     `json:"supports_trial"` // 1-match free try-before-buy
	Giftable      bool     `json:"giftable"`       // Friend pure-cosmetic gifting
	HostShareDLC  bool     `json:"host_share_dlc"` // Host owns -> 4-player room shares
	Platforms     []string `json:"platforms"`      // pc | console | mobile | minigame_global | minigame_cn_licensed | minigame_cn_unlicensed
	BundleItems   []string `json:"bundle_items"`   // Non-empty for Steam-style dynamic gap bundles
	BundleRatePct int      `json:"bundle_rate_pct"`
	ArtAsset      string   `json:"art_asset"`
}

// PlatformPolicy enforces regional & store compliance rules.
type PlatformPolicy struct {
	Platform               string `json:"platform"`
	HideRealMoneyIAP       bool   `json:"hide_real_money_iap"`
	HideFriendGifting      bool   `json:"hide_friend_gifting"`
	RewardedVideoAllowed   bool   `json:"rewarded_video_allowed"`
	WeeklyRewardedVideoCap int    `json:"weekly_rewarded_video_cap"`
	WeeklyPartyPropFreeCap int    `json:"weekly_party_prop_free_cap"`
	AllowBuyoutDLC         bool   `json:"allow_buyout_dlc"`
}

const DefaultFreePetID = "pet_default_jade_rabbit"

func PolicyForPlatform(platform string, adRewardEnabled bool) PlatformPolicy {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = "pc"
	}
	pol := PlatformPolicy{
		Platform:               p,
		WeeklyRewardedVideoCap: 7,
		WeeklyPartyPropFreeCap: 5,
	}
	switch p {
	case "minigame_cn_unlicensed":
		// Domestic unlicensed mini-games physically hide real-money IAP & gifting.
		pol.HideRealMoneyIAP = true
		pol.HideFriendGifting = true
		pol.RewardedVideoAllowed = adRewardEnabled
	case "minigame_cn_licensed", "minigame_global", "webgl":
		pol.RewardedVideoAllowed = adRewardEnabled
	case "pc", "console":
		pol.AllowBuyoutDLC = true
		pol.RewardedVideoAllowed = false
	case "mobile", "harmony":
		pol.RewardedVideoAllowed = adRewardEnabled
	default:
		pol.AllowBuyoutDLC = true
	}
	return pol
}

func DefaultSKUs() []SKU {
	allPaid := []string{"pc", "console", "mobile", "harmony", "webgl", "minigame_global", "minigame_cn_licensed"}
	miniWeb := []string{"webgl", "minigame_global", "minigame_cn_licensed"}
	pcConsole := []string{"pc", "console"}

	return []SKU{
		{ID: DefaultFreePetID, Name: "祥瑞玉兔伴行灵宠（全员默认免费）", Tier: "free_default", Category: "pet", PriceFen: 0, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: append([]string{"minigame_cn_unlicensed"}, allPaid...), ArtAsset: "art/characters/pet_jade_rabbit_default.png"},
		{ID: "ice_firecracker_fx", Name: "新春招财小爆竹氛围特效", Tier: "icebreaker", Category: "fx", PriceFen: 100, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/vfx/vfx_spring_firecracker.png"},
		{ID: "ice_ingot_drop_skin", Name: "金元宝铜钱局内掉落皮肤", Tier: "icebreaker", Category: "drop_skin", PriceFen: 600, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/marketing/sku_ingot_drop_skin.png"},
		{ID: "ice_calligraphy_crit", Name: "楷书朱砂暴击跳字皮肤", Tier: "icebreaker", Category: "crit_font", PriceFen: 600, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/ui/ui_crit_calligraphy.png"},
		{ID: "ice_choice_wardrobe_4in1", Name: "四选一自选新春霓裳匣", Tier: "icebreaker", Category: "wardrobe", PriceFen: 1200, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/marketing/sku_wardrobe_4in1.png"},
		{ID: "perm_no_ad_card", Name: "一次性永久免广告特权卡", Tier: "icebreaker", Category: "no_ad", PriceFen: 1200, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: miniWeb, ArtAsset: "art/marketing/sku_perm_no_ad_card.png"},
		{ID: "ice_share_card_frame", Name: "瑞雪福字战绩分享卡底纹", Tier: "icebreaker", Category: "share_frame", PriceFen: 600, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: true, Platforms: allPaid, ArtAsset: "art/ui/ui_share_card_frame.png"},
		{ID: "skin_hero_spring_caishen", Name: "招财仙君·新春角色皮肤+法阵", Tier: "cosmetic", Category: "hero_skin", PriceFen: 2800, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/characters/hero_spring_caishen.png"},
		{ID: "pet_golden_toad_spring", Name: "招财三足金蟾伴行灵宠", Tier: "pet", Category: "pet", PriceFen: 1800, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/characters/pet_golden_toad_spring.png"},
		{ID: "pet_pixiu_lucky", Name: "纳福玉貔貅伴行灵宠", Tier: "pet", Category: "pet", PriceFen: 1800, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/characters/pet_pixiu_lucky.png"},
		{ID: "bundle_spring_fortune_set", Name: "新春纳财典藏礼盒（8.5折缺口补齐）", Tier: "bundle", Category: "bundle", PriceFen: 0, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: allPaid, BundleItems: []string{"skin_hero_spring_caishen", "pet_golden_toad_spring", "ice_ingot_drop_skin", "ice_calligraphy_crit"}, BundleRatePct: 85, ArtAsset: "art/marketing/bundle_spring_fortune_set.png"},
		{ID: "travelogue_vol1_spring", Name: "游历手记·第一卷（永不过期）", Tier: "travelogue", Category: "travelogue", PriceFen: 3000, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: allPaid, ArtAsset: "art/ui/ui_travelogue_vol1.png"},
		{ID: "room_theme_spring_pavilion", Name: "开黑房全队共享新春仙阁背景", Tier: "room_prop", Category: "room_theme", PriceFen: 1800, CombatBonus: 0, IsGacha: false, SupportsTrial: true, Giftable: true, Platforms: allPaid, ArtAsset: "art/ui/bg_spring_pavilion.png"},
		{ID: "base_game_buyout", Name: "仙境英雄志·PC/主机买断本体", Tier: "buyout", Category: "buyout", PriceFen: 3800, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: pcConsole, ArtAsset: "art/marketing/cover_buyout.png"},
		{ID: "dlc_kunlun_secret_realm", Name: "昆仑秘境扩展包（房主买断全队4人共享）", Tier: "dlc", Category: "dlc", PriceFen: 1800, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, HostShareDLC: true, Platforms: pcConsole, ArtAsset: "art/marketing/dlc_kunlun_realm.png"},
		{ID: "pack_founder_supporter", Name: "创始支持者典藏包（纯外观纪念）", Tier: "supporter", Category: "supporter", PriceFen: 6800, CombatBonus: 0, IsGacha: false, SupportsTrial: false, Giftable: false, Platforms: pcConsole, ArtAsset: "art/marketing/pack_founder_supporter.png"},
	}
}

type Registry struct {
	ordered []SKU
	byID    map[string]SKU
}

func NewRegistry(skus []SKU) (*Registry, error) {
	byID := make(map[string]SKU, len(skus))
	for _, s := range skus {
		if err := ValidateSKU(s); err != nil {
			return nil, err
		}
		if _, dup := byID[s.ID]; dup {
			return nil, fmt.Errorf("duplicate sku id %q", s.ID)
		}
		byID[s.ID] = s
	}
	for _, s := range skus {
		for _, child := range s.BundleItems {
			c, ok := byID[child]
			if !ok {
				return nil, fmt.Errorf("bundle %q references missing child sku %q", s.ID, child)
			}
			if c.CombatBonus != 0 || c.IsGacha {
				return nil, fmt.Errorf("bundle child %q violates zero-combat-bonus rule", child)
			}
		}
	}
	return &Registry{ordered: skus, byID: byID}, nil
}

// ValidateSKU enforces the zero-P2W, zero-gacha commercialization redlines.
func ValidateSKU(s SKU) error {
	if strings.TrimSpace(s.ID) == "" {
		return errors.New("sku id is required")
	}
	if s.CombatBonus != 0 {
		return fmt.Errorf("conscience redline violated: sku %q has combat_bonus=%d (must be 0)", s.ID, s.CombatBonus)
	}
	if s.IsGacha {
		return fmt.Errorf("conscience redline violated: sku %q has is_gacha=true (must be false)", s.ID)
	}
	if s.PriceFen < 0 {
		return fmt.Errorf("sku %q has negative price %d", s.ID, s.PriceFen)
	}
	return nil
}

func (r *Registry) Get(id string) (SKU, bool) {
	s, ok := r.byID[id]
	return s, ok
}

func (r *Registry) VisibleForPlatform(platform string, adRewardEnabled bool) ([]SKU, PlatformPolicy) {
	pol := PolicyForPlatform(platform, adRewardEnabled)
	out := make([]SKU, 0, len(r.ordered))
	for _, s := range r.ordered {
		if pol.HideRealMoneyIAP && s.PriceFen > 0 {
			continue
		}
		if pol.HideRealMoneyIAP && len(s.BundleItems) > 0 {
			continue
		}
		if !skuAllowsPlatform(s, pol.Platform) {
			continue
		}
		out = append(out, s)
	}
	return out, pol
}

func skuAllowsPlatform(s SKU, platform string) bool {
	for _, p := range s.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}

// BundleQuote is a signed Steam-style dynamic gap quote preventing concurrent double-buy.
type BundleQuote struct {
	BundleID        string   `json:"bundle_id"`
	PlayerID        string   `json:"player_id"`
	OwnedItems      []string `json:"owned_items"`
	MissingItems    []string `json:"missing_items"`
	OriginalFen     int64    `json:"original_fen"`
	DiscountedFen   int64    `json:"discounted_fen"`
	DiscountRatePct int      `json:"discount_rate_pct"`
	ExpiresAtUnix   int64    `json:"expires_at_unix"`
	QuoteToken      string   `json:"quote_token"`
}

func (r *Registry) QuoteBundle(bundleID, playerID string, owned map[string]bool, secret string, now time.Time) (BundleQuote, error) {
	b, ok := r.byID[bundleID]
	if !ok || len(b.BundleItems) == 0 {
		return BundleQuote{}, fmt.Errorf("bundle %q not found", bundleID)
	}
	rate := b.BundleRatePct
	if rate <= 0 || rate > 100 {
		rate = 85
	}
	ownedList := make([]string, 0)
	missingList := make([]string, 0)
	var origFen int64
	for _, itemID := range b.BundleItems {
		if owned[itemID] {
			ownedList = append(ownedList, itemID)
			continue
		}
		missingList = append(missingList, itemID)
		origFen += r.byID[itemID].PriceFen
	}
	sort.Strings(ownedList)
	sort.Strings(missingList)
	if len(missingList) == 0 {
		return BundleQuote{}, errors.New("all bundle items already owned")
	}
	discounted := int64(math.Round(float64(origFen) * float64(rate) / 100.0))
	if discounted < 100 {
		discounted = 100
	}
	exp := now.Add(5 * time.Minute).Unix()
	q := BundleQuote{
		BundleID:        bundleID,
		PlayerID:        playerID,
		OwnedItems:      ownedList,
		MissingItems:    missingList,
		OriginalFen:     origFen,
		DiscountedFen:   discounted,
		DiscountRatePct: rate,
		ExpiresAtUnix:   exp,
	}
	q.QuoteToken = signBundleQuote(q, secret)
	return q, nil
}

func VerifyBundleQuote(q BundleQuote, currentOwned map[string]bool, secret string, now time.Time) error {
	if now.Unix() > q.ExpiresAtUnix {
		return errors.New("bundle quote expired")
	}
	expected := signBundleQuote(q, secret)
	if !hmac.Equal([]byte(expected), []byte(q.QuoteToken)) {
		return errors.New("bundle quote signature mismatch")
	}
	for _, itemID := range q.MissingItems {
		if currentOwned[itemID] {
			return fmt.Errorf("inventory changed concurrently: %q already owned, please re-quote", itemID)
		}
	}
	return nil
}

func signBundleQuote(q BundleQuote, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	payload := fmt.Sprintf("%s|%s|%s|%d|%d", q.BundleID, q.PlayerID, strings.Join(q.MissingItems, ","), q.DiscountedFen, q.ExpiresAtUnix)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}
