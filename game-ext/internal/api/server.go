package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/auth"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/catalog"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/config"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/middleware"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/payment"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/store"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/templates"
)

type Server struct {
	cfg        config.Config
	store      *store.WALStore
	catalog    *catalog.Registry
	auth       *auth.Authenticator
	pay        *payment.Service
	ipLimiter  *middleware.RateLimiter
	accLimiter *middleware.RateLimiter
	nowFn      func() time.Time
	handler    http.Handler
}

func NewServer(cfg config.Config, st *store.WALStore) (*Server, error) {
	reg, err := catalog.NewRegistry(catalog.DefaultSKUs())
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:        cfg,
		store:      st,
		catalog:    reg,
		auth:       auth.NewAuthenticator(cfg),
		pay:        payment.NewService(cfg, reg, st),
		ipLimiter:  middleware.NewRateLimiter(cfg.RateLimitIPRPS),
		accLimiter: middleware.NewRateLimiter(cfg.RateLimitAcctRPS),
		nowFn:      time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("/api/v1/profile/me", s.handleProfile)
	mux.HandleFunc("/api/v1/store/catalog", s.handleCatalog)
	mux.HandleFunc("/api/v1/store/trial/start", s.handleStartTrial)
	mux.HandleFunc("/api/v1/store/bundles/quote", s.handleBundleQuote)
	mux.HandleFunc("/api/v1/store/gifts/send", s.handleSendGift)
	mux.HandleFunc("/api/v1/payments/create", s.handleCreateOrder)
	mux.HandleFunc("/api/v1/payments/webhook", s.handlePaymentWebhook)
	mux.HandleFunc("/api/v1/payments/refund", s.handlePaymentRefund)
	mux.HandleFunc("/api/v1/travelogue/state", s.handleTravelogueState)
	mux.HandleFunc("/api/v1/travelogue/claim", s.handleTravelogueClaim)
	mux.HandleFunc("/api/v1/ads/reward/claim", s.handleAdRewardClaim)
	mux.HandleFunc("/api/v1/pve/templates", s.handleTemplates)
	mux.HandleFunc("/api/v1/pve/templates/", s.handleTemplateByCode)
	mux.HandleFunc("/api/v1/rooms/create", s.handleCreateRoom)
	mux.HandleFunc("/api/v1/rooms/join", s.handleJoinRoom)
	mux.HandleFunc("/api/v1/internal/battle/settlement", s.handleSettlementCallback)

	s.handler = middleware.WithCORS(cfg.CORSAllowedOrigins, s.rateLimitIP(mux))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

func (s *Server) rateLimitIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && !s.ipLimiter.Allow(middleware.ClientIP(r)) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited_ip", "too many requests from IP")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) (auth.SessionClaims, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	tok := strings.TrimPrefix(hdr, "Bearer ")
	if tok == "" || tok == hdr {
		writeErr(w, http.StatusUnauthorized, "missing_token", "Bearer session token required")
		return auth.SessionClaims{}, false
	}
	claims, err := auth.VerifyToken[auth.SessionClaims](tok, s.cfg.InternalSecret)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "invalid_token", err.Error())
		return auth.SessionClaims{}, false
	}
	if s.nowFn().Unix() > claims.ExpiresUnix {
		writeErr(w, http.StatusUnauthorized, "expired_token", "session expired")
		return auth.SessionClaims{}, false
	}
	if !s.accLimiter.Allow(claims.PlayerID) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited_account", "too many requests for account")
		return auth.SessionClaims{}, false
	}
	return claims, true
}

func (s *Server) decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, s.cfg.MaxBodyBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid json payload: %w", err)
	}
	return nil
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"service":    "homm3-server-platform-ext",
		"auth_mode":  s.cfg.AuthMode,
		"pay_mode":   s.cfg.PayMode,
		"ad_enabled": s.cfg.AdRewardEnabled,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req auth.LoginRequest
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	ident, err := s.auth.VerifyLogin(req)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "auth_failed", err.Error())
		return
	}
	now := s.nowFn()
	var profile *store.PlayerRecord
	if err := s.store.Update(func(st *store.Snapshot) error {
		p := store.GetOrCreatePlayer(st, ident.PlayerID, ident.DisplayName, ident.Channel, ident.Platform, now)
		cp := *p
		profile = &cp
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	claims := auth.SessionClaims{
		PlayerID:    ident.PlayerID,
		DisplayName: profile.DisplayName,
		Platform:    ident.Platform,
		Channel:     ident.Channel,
		IssuedUnix:  now.Unix(),
		ExpiresUnix: now.Add(24 * time.Hour).Unix(),
	}
	token, err := auth.SignToken(claims, s.cfg.InternalSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "sign_error", err.Error())
		return
	}
	s.store.AppendAudit(store.AuditEvent{
		Action:   "auth.login",
		ActorID:  ident.PlayerID,
		Detail:   fmt.Sprintf("channel=%s platform=%s mode=%s", ident.Channel, ident.Platform, s.cfg.AuthMode),
		RemoteIP: middleware.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"session_token": token,
		"player_id":     profile.PlayerID,
		"display_name":  profile.DisplayName,
		"platform":      profile.Platform,
		"policy":        catalog.PolicyForPlatform(profile.Platform, s.cfg.AdRewardEnabled),
		"owned_skus":    sortedKeys(store.EffectiveOwnedMap(profile)),
	})
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var out map[string]any
	s.store.Read(func(st *store.Snapshot) {
		p := st.Players[claims.PlayerID]
		if p == nil {
			return
		}
		activeGifts := make([]store.GiftGrant, 0, len(p.GiftGrants))
		for _, g := range p.GiftGrants {
			if !g.Revoked && !store.IsGiftBitRevoked(p.RevokedGiftBitmap, g.SlotBit) {
				activeGifts = append(activeGifts, g)
			}
		}
		out = map[string]any{
			"ok":                  true,
			"player_id":           p.PlayerID,
			"display_name":        p.DisplayName,
			"platform":            p.Platform,
			"owned_skus":          sortedKeys(store.EffectiveOwnedMap(p)),
			"active_trial":        p.ActiveTrial,
			"active_gifts":        activeGifts,
			"travelogue_volumes":  p.TravelogueVolumes,
			"recent_matches":      p.RecentMatches,
		}
	})
	if out == nil {
		writeErr(w, http.StatusNotFound, "not_found", "player not found")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCatalog(w http.ResponseWriter, r *http.Request) {
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		platform = "pc"
	}
	items, pol := s.catalog.VisibleForPlatform(platform, s.cfg.AdRewardEnabled)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"platform":           pol.Platform,
		"policy":             pol,
		"combat_bonus_guard": 0,
		"items":              items,
	})
}

func (s *Server) handleStartTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		SKUID  string `json:"sku_id"`
		RoomID string `json:"room_id"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sku, found := s.catalog.Get(req.SKUID)
	if !found || !sku.SupportsTrial {
		writeErr(w, http.StatusBadRequest, "trial_unsupported", "sku does not support 1-match free trial")
		return
	}
	now := s.nowFn()
	var grant *store.TrialGrant
	if err := s.store.Update(func(st *store.Snapshot) error {
		p := store.GetOrCreatePlayer(st, claims.PlayerID, claims.DisplayName, claims.Channel, claims.Platform, now)
		if p.ActiveTrial != nil && p.ActiveTrial.Active {
			return errors.New("an active 1-match trial is already equipped; finish current match first")
		}
		p.ActiveTrial = &store.TrialGrant{
			SKUID:       sku.ID,
			RoomID:      req.RoomID,
			StartedUnix: now.Unix(),
			Active:      true,
		}
		cp := *p.ActiveTrial
		grant = &cp
		return nil
	}); err != nil {
		writeErr(w, http.StatusConflict, "trial_conflict", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"active_trial": grant,
		"note":         "1-match free trial active; auto-reclaimed on settlement callback",
	})
}

func (s *Server) handleBundleQuote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		BundleID string `json:"bundle_id"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var owned map[string]bool
	s.store.Read(func(st *store.Snapshot) {
		if p := st.Players[claims.PlayerID]; p != nil {
			owned = store.EffectiveOwnedMap(p)
		}
	})
	if owned == nil {
		owned = map[string]bool{}
	}
	quote, err := s.catalog.QuoteBundle(req.BundleID, claims.PlayerID, owned, s.cfg.InternalSecret, s.nowFn())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "quote_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"quote": quote,
	})
}

func (s *Server) handleCreateOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		SKUID          string               `json:"sku_id"`
		Channel        string               `json:"channel"`
		IdempotencyKey string               `json:"idempotency_key"`
		BundleQuote    *catalog.BundleQuote `json:"bundle_quote,omitempty"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.IdempotencyKey == "" {
		req.IdempotencyKey = r.Header.Get("X-Idempotency-Key")
	}
	ord, err := s.pay.CreateOrder(payment.CreateOrderInput{
		PlayerID:       claims.PlayerID,
		Platform:       claims.Platform,
		Channel:        firstNonEmpty(req.Channel, claims.Channel),
		SKUID:          req.SKUID,
		IdempotencyKey: req.IdempotencyKey,
		BundleQuote:    req.BundleQuote,
		RemoteIP:       middleware.ClientIP(r),
	}, s.nowFn())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "order_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"order": ord,
	})
}

func (s *Server) handleSendGift(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		SKUID           string `json:"sku_id"`
		RecipientID     string `json:"recipient_id"`
		IdempotencyKey  string `json:"idempotency_key"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.RecipientID == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "recipient_id is required")
		return
	}
	ord, err := s.pay.CreateOrder(payment.CreateOrderInput{
		PlayerID:        claims.PlayerID,
		Platform:        claims.Platform,
		Channel:         claims.Channel,
		SKUID:           req.SKUID,
		GiftRecipientID: req.RecipientID,
		IdempotencyKey:  firstNonEmpty(req.IdempotencyKey, r.Header.Get("X-Idempotency-Key")),
		RemoteIP:        middleware.ClientIP(r),
	}, s.nowFn())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "gift_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"order": ord,
	})
}

func (s *Server) handlePaymentWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req struct {
		OrderID       string `json:"order_id"`
		ExternalTxID  string `json:"external_tx_id"`
		Channel       string `json:"channel"`
		AmountFen     int64  `json:"amount_fen"`
		TimestampUnix int64  `json:"timestamp_unix"`
		Nonce         string `json:"nonce"`
		Signature     string `json:"signature"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sig := firstNonEmpty(req.Signature, r.Header.Get("X-Signature"))
	ord, err := s.pay.VerifyAndFulfillWebhook(payment.WebhookInput{
		OrderID:       req.OrderID,
		ExternalTxID:  req.ExternalTxID,
		Channel:       req.Channel,
		AmountFen:     req.AmountFen,
		TimestampUnix: req.TimestampUnix,
		Nonce:         req.Nonce,
		Signature:     sig,
		RemoteIP:      middleware.ClientIP(r),
	}, s.nowFn())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "webhook_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"order": ord,
	})
}

func (s *Server) handlePaymentRefund(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req struct {
		OrderID   string `json:"order_id"`
		Reason    string `json:"reason"`
		Signature string `json:"signature"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sig := firstNonEmpty(req.Signature, r.Header.Get("X-Signature"))
	ord, revoked, err := s.pay.RefundOrder(req.OrderID, req.Reason, sig, s.nowFn(), middleware.ClientIP(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "refund_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"order":         ord,
		"revoked_slots": revoked,
	})
}

func (s *Server) handleTravelogueState(w http.ResponseWriter, r *http.Request) {
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var vols []store.TravelogueProgress
	s.store.Read(func(st *store.Snapshot) {
		if p := st.Players[claims.PlayerID]; p != nil {
			vols = append([]store.TravelogueProgress(nil), p.TravelogueVolumes...)
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"volumes": vols,
	})
}

func (s *Server) handleTravelogueClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		VolumeID string `json:"volume_id"`
		Level    int    `json:"level"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.Level < 1 || req.Level > 50 {
		writeErr(w, http.StatusBadRequest, "invalid_level", "level must be 1..50")
		return
	}
	now := s.nowFn()
	var updated store.TravelogueProgress
	if err := s.store.Update(func(st *store.Snapshot) error {
		p := store.GetOrCreatePlayer(st, claims.PlayerID, claims.DisplayName, claims.Channel, claims.Platform, now)
		for i := range p.TravelogueVolumes {
			if p.TravelogueVolumes[i].VolumeID == req.VolumeID {
				v := &p.TravelogueVolumes[i]
				if req.Level > v.Level {
					return fmt.Errorf("travelogue level %d not reached yet (current %d)", req.Level, v.Level)
				}
				for _, c := range v.ClaimedLevels {
					if c == req.Level {
						return errors.New("reward already claimed")
					}
				}
				v.ClaimedLevels = append(v.ClaimedLevels, req.Level)
				updated = *v
				return nil
			}
		}
		return fmt.Errorf("travelogue volume %q not found", req.VolumeID)
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "claim_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"volume":            updated,
		"cosmetic_reward":   fmt.Sprintf("scroll_cosmetic_%s_lv%d", req.VolumeID, req.Level),
		"combat_bonus":      0,
	})
}

func SignAdRewardPayload(playerID, placement, nonce, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(playerID + "|" + placement + "|" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) handleAdRewardClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	pol := catalog.PolicyForPlatform(claims.Platform, s.cfg.AdRewardEnabled)
	if !pol.RewardedVideoAllowed {
		writeErr(w, http.StatusForbidden, "ad_reward_disabled", "rewarded video is disabled by policy on this platform")
		return
	}
	var req struct {
		Placement string `json:"placement"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	_ = s.decodeJSON(r, &req)
	if req.Placement == "" {
		req.Placement = "voluntary_festival_bonus"
	}
	now := s.nowFn()
	year, week := now.ISOWeek()
	weekKey := fmt.Sprintf("%d-W%02d", year, week)
	skippedByCard := false
	usedCount := 0
	if err := s.store.Update(func(st *store.Snapshot) error {
		p := store.GetOrCreatePlayer(st, claims.PlayerID, claims.DisplayName, claims.Channel, claims.Platform, now)
		owned := store.EffectiveOwnedMap(p)
		skippedByCard = owned["perm_no_ad_card"]
		// In prod mode, non-cardholders must present a signed ad-network callback token + fresh nonce.
		if s.cfg.PayMode != "sandbox" && !skippedByCard {
			if s.cfg.AdCallbackSecret == "" {
				return errors.New("prod ad reward misconfigured: DAO_AD_CALLBACK_SECRET required")
			}
			sig := firstNonEmpty(req.Signature, r.Header.Get("X-Ad-Signature"))
			if req.Nonce == "" || sig == "" {
				return errors.New("signed ad callback nonce and signature required")
			}
			expected := SignAdRewardPayload(claims.PlayerID, req.Placement, req.Nonce, s.cfg.AdCallbackSecret)
			if !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected)) {
				return errors.New("invalid ad reward callback signature")
			}
			nonceKey := "ad:" + req.Nonce
			if _, used := st.UsedNonces[nonceKey]; used {
				return errors.New("ad reward nonce replay detected")
			}
			st.UsedNonces[nonceKey] = now.Unix()
		}
		if p.WeeklyAdClaims == nil {
			p.WeeklyAdClaims = map[string]int{}
		}
		if p.WeeklyAdClaims[weekKey] >= pol.WeeklyRewardedVideoCap {
			return fmt.Errorf("weekly voluntary reward cap (%d) reached", pol.WeeklyRewardedVideoCap)
		}
		p.WeeklyAdClaims[weekKey]++
		usedCount = p.WeeklyAdClaims[weekKey]
		return nil
	}); err != nil {
		status := http.StatusTooManyRequests
		if strings.Contains(err.Error(), "signature") || strings.Contains(err.Error(), "nonce") || strings.Contains(err.Error(), "misconfigured") {
			status = http.StatusBadRequest
		}
		writeErr(w, status, "ad_reward_rejected", err.Error())
		return
	}
	s.store.AppendAudit(store.AuditEvent{
		Action:   "ad.reward_claimed",
		ActorID:  claims.PlayerID,
		Detail:   fmt.Sprintf("placement=%s skipped_by_card=%v weekly=%d/%d", req.Placement, skippedByCard, usedCount, pol.WeeklyRewardedVideoCap),
		RemoteIP: middleware.ClientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"skipped_by_no_ad": skippedByCard,
		"weekly_used":      usedCount,
		"weekly_cap":       pol.WeeklyRewardedVideoCap,
		"reward_cosmetic":  "festival_firework_token",
		"combat_bonus":     0,
	})
}

func (s *Server) handleTemplates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var list []*store.PVETemplate
		s.store.Read(func(st *store.Snapshot) {
			list = make([]*store.PVETemplate, 0, len(st.Templates))
			for _, t := range st.Templates {
				cp := *t
				list = append(list, &cp)
			}
		})
		sort.Slice(list, func(i, j int) bool { return list[i].CreatedUnix > list[j].CreatedUnix })
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"templates": list,
		})
	case http.MethodPost:
		claims, ok := s.requireSession(w, r)
		if !ok {
			return
		}
		var req templates.CreateRequest
		if err := s.decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		var created *store.PVETemplate
		if err := s.store.Update(func(st *store.Snapshot) error {
			tpl, err := templates.ValidateAndBuild(req, claims.PlayerID, st.Templates, s.nowFn())
			if err != nil {
				return err
			}
			st.Templates[tpl.Code] = tpl
			cp := *tpl
			created = &cp
			return nil
		}); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_template", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"template": created,
		})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
	}
}

func (s *Server) handleTemplateByCode(w http.ResponseWriter, r *http.Request) {
	code := strings.ToUpper(strings.TrimPrefix(r.URL.Path, "/api/v1/pve/templates/"))
	if len(code) != 6 {
		writeErr(w, http.StatusBadRequest, "invalid_code", "share code must be 6 characters")
		return
	}
	var found *store.PVETemplate
	s.store.Read(func(st *store.Snapshot) {
		if t, ok := st.Templates[code]; ok {
			cp := *t
			found = &cp
		}
	})
	if found == nil {
		writeErr(w, http.StatusNotFound, "not_found", "template share code not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"template": found,
	})
}

func (s *Server) handleCreateRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		Mode         string `json:"mode"`
		TemplateCode string `json:"template_code"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "pve_coop"
	}
	code := strings.ToUpper(strings.TrimSpace(req.TemplateCode))
	now := s.nowFn()
	var room *store.RoomRecord
	var trialID string
	var tplCopy *store.PVETemplate
	if err := s.store.Update(func(st *store.Snapshot) error {
		if code != "" {
			t, ok := st.Templates[code]
			if !ok {
				return fmt.Errorf("template code %q not found", code)
			}
			cp := *t
			tplCopy = &cp
		}
		host := store.GetOrCreatePlayer(st, claims.PlayerID, claims.DisplayName, claims.Channel, claims.Platform, now)
		owned := store.EffectiveOwnedMap(host)
		sharedDLCs := make([]string, 0)
		for skuID := range owned {
			if sku, ok := s.catalog.Get(skuID); ok && sku.HostShareDLC {
				sharedDLCs = append(sharedDLCs, skuID)
			}
		}
		sort.Strings(sharedDLCs)
		if host.ActiveTrial != nil && host.ActiveTrial.Active {
			trialID = host.ActiveTrial.SKUID
		}
		roomID := "room_" + auth.RandomNonce(5)
		rm := &store.RoomRecord{
			RoomID:       roomID,
			HostPlayerID: host.PlayerID,
			Mode:         mode,
			TemplateCode: code,
			HostDLCIDs:   sharedDLCs,
			MemberIDs:    []string{host.PlayerID},
			CreatedUnix:  now.Unix(),
		}
		st.Rooms[roomID] = rm
		cp := *rm
		room = &cp
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "room_create_failed", err.Error())
		return
	}
	ticket, err := auth.SignToken(auth.BattleTicket{
		RoomID:          room.RoomID,
		PlayerID:        claims.PlayerID,
		DisplayName:     claims.DisplayName,
		Role:            "host",
		Mode:            room.Mode,
		TemplateCode:    room.TemplateCode,
		Template:        toTicketTemplate(tplCopy),
		HostDLCIDs:      room.HostDLCIDs,
		TrialCosmeticID: trialID,
		Nonce:           auth.RandomNonce(6),
		ExpiresUnix:     now.Add(15 * time.Minute).Unix(),
	}, s.cfg.InternalSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ticket_sign_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"room":          room,
		"template":      tplCopy,
		"battle_ws_url": s.cfg.BattlePublicWSURL,
		"battle_ticket": ticket,
	})
}

func (s *Server) handleJoinRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	claims, ok := s.requireSession(w, r)
	if !ok {
		return
	}
	var req struct {
		RoomID string `json:"room_id"`
	}
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.nowFn()
	var room *store.RoomRecord
	var trialID string
	var tplCopy *store.PVETemplate
	if err := s.store.Update(func(st *store.Snapshot) error {
		rm, ok := st.Rooms[req.RoomID]
		if !ok {
			return fmt.Errorf("room %q not found", req.RoomID)
		}
		if len(rm.MemberIDs) >= 4 && !containsStr(rm.MemberIDs, claims.PlayerID) {
			return errors.New("room is full (max 4 players)")
		}
		if !containsStr(rm.MemberIDs, claims.PlayerID) {
			rm.MemberIDs = append(rm.MemberIDs, claims.PlayerID)
		}
		p := store.GetOrCreatePlayer(st, claims.PlayerID, claims.DisplayName, claims.Channel, claims.Platform, now)
		if p.ActiveTrial != nil && p.ActiveTrial.Active {
			trialID = p.ActiveTrial.SKUID
		}
		if rm.TemplateCode != "" {
			if t, ok2 := st.Templates[rm.TemplateCode]; ok2 {
				tc := *t
				tplCopy = &tc
			}
		}
		cp := *rm
		room = &cp
		return nil
	}); err != nil {
		writeErr(w, http.StatusBadRequest, "room_join_failed", err.Error())
		return
	}
	ticket, err := auth.SignToken(auth.BattleTicket{
		RoomID:          room.RoomID,
		PlayerID:        claims.PlayerID,
		DisplayName:     claims.DisplayName,
		Role:            "member",
		Mode:            room.Mode,
		TemplateCode:    room.TemplateCode,
		Template:        toTicketTemplate(tplCopy),
		HostDLCIDs:      room.HostDLCIDs, // Host DLC shared to all 4 room members!
		TrialCosmeticID: trialID,
		Nonce:           auth.RandomNonce(6),
		ExpiresUnix:     now.Add(15 * time.Minute).Unix(),
	}, s.cfg.InternalSecret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ticket_sign_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"room":          room,
		"battle_ws_url": s.cfg.BattlePublicWSURL,
		"battle_ticket": ticket,
	})
}

type SettlementPlayerResult struct {
	PlayerID       string `json:"player_id"`
	Won            bool   `json:"won"`
	TravelogueXP   int64  `json:"travelogue_xp"`
	FeverTriggers  int    `json:"fever_triggers"`
}

type SettlementCallbackRequest struct {
	MatchID     string                   `json:"match_id"`
	RoomID      string                   `json:"room_id"`
	Mode        string                   `json:"mode"`
	DurationSec int                      `json:"duration_sec"`
	Nonce       string                   `json:"nonce"`
	Results     []SettlementPlayerResult `json:"results"`
}

func SignSettlement(matchID, roomID, nonce, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(matchID + "|" + roomID + "|" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// handleSettlementCallback receives signed post-match settlement from server-battle,
// auto-reclaims active 1-match trial cosmetics, and awards never-expiring Travelogue XP.
func (s *Server) handleSettlementCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req SettlementCallbackRequest
	if err := s.decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sig := strings.TrimSpace(r.Header.Get("X-Signature"))
	expected := SignSettlement(req.MatchID, req.RoomID, req.Nonce, s.cfg.InternalSecret)
	if !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected)) {
		writeErr(w, http.StatusUnauthorized, "invalid_signature", "settlement signature mismatch")
		return
	}
	now := s.nowFn()
	reclaimed := make([]string, 0)
	if err := s.store.Update(func(st *store.Snapshot) error {
		nonceKey := "settle:" + req.MatchID + ":" + req.Nonce
		if _, used := st.UsedNonces[nonceKey]; used {
			return nil // Idempotent settlement
		}
		st.UsedNonces[nonceKey] = now.Unix()
		for _, res := range req.Results {
			p := store.GetOrCreatePlayer(st, res.PlayerID, "", "battle", "pc", now)
			if p.ActiveTrial != nil && p.ActiveTrial.Active {
				reclaimed = append(reclaimed, res.PlayerID+":"+p.ActiveTrial.SKUID)
				p.ActiveTrial.Active = false
				p.ActiveTrial = nil
			}
			// Grant XP to never-expiring Travelogue Volume 1
			if len(p.TravelogueVolumes) > 0 {
				xp := res.TravelogueXP
				if xp < 0 {
					xp = 0
				}
				if xp > 500 {
					xp = 500
				}
				p.TravelogueVolumes[0].XP += xp
				p.TravelogueVolumes[0].Level = 1 + int(p.TravelogueVolumes[0].XP/100)
			}
			p.RecentMatches = append([]store.MatchRecord{{
				MatchID:       req.MatchID,
				RoomID:        req.RoomID,
				Mode:          req.Mode,
				Won:           res.Won,
				DurationSec:   req.DurationSec,
				FeverTriggers: res.FeverTriggers,
				SettledUnix:   now.Unix(),
			}}, p.RecentMatches...)
			if len(p.RecentMatches) > 20 {
				p.RecentMatches = p.RecentMatches[:20]
			}
		}
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "settlement_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"match_id":         req.MatchID,
		"trials_reclaimed": reclaimed,
	})
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, code int, errCode, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":         false,
		"error_code": errCode,
		"message":    msg,
	})
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}

func toTicketTemplate(t *store.PVETemplate) *auth.PVETemplateParams {
	if t == nil {
		return nil
	}
	return &auth.PVETemplateParams{
		Code:          t.Code,
		Name:          t.Name,
		Personality:   t.Personality,
		HPMult:        t.HPMult,
		SpeedMult:     t.SpeedMult,
		SpawnRateMult: t.SpawnRateMult,
		FeintFreq:     t.FeintFreq,
		EnableLLM:     t.EnableLLM,
		EnableEaster:  t.EnableEaster,
		RewardCapMult: t.RewardCapMult,
	}
}
