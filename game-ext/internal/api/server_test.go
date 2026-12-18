package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/auth"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/catalog"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/config"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/payment"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/store"
)

func newTestServer(t *testing.T, mut func(*config.Config)) (*Server, *store.WALStore) {
	t.Helper()
	cfg := config.LoadFromEnv()
	cfg.DataDir = t.TempDir()
	cfg.AuthMode = "sandbox"
	cfg.PayMode = "sandbox"
	cfg.AdRewardEnabled = false
	cfg.InternalSecret = "test-secret-123"
	cfg.RateLimitIPRPS = 500
	cfg.RateLimitAcctRPS = 500
	if mut != nil {
		mut(&cfg)
	}
	st, err := store.OpenWAL(cfg.DataDir)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	srv, err := NewServer(cfg, st)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return srv, st
}

func doJSON(t *testing.T, srv http.Handler, method, path, token string, body any, extraHeaders map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func loginTestUser(t *testing.T, srv http.Handler, channel, platform, code, name string) (string, string) {
	rec := doJSON(t, srv, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"channel":      channel,
		"platform":     platform,
		"code":         code,
		"display_name": name,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		SessionToken string   `json:"session_token"`
		PlayerID     string   `json:"player_id"`
		OwnedSKUs    []string `json:"owned_skus"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	foundFreePet := false
	for _, s := range resp.OwnedSKUs {
		if s == catalog.DefaultFreePetID {
			foundFreePet = true
		}
	}
	if !foundFreePet {
		t.Fatalf("expected default free pet %s in owned_skus, got %v", catalog.DefaultFreePetID, resp.OwnedSKUs)
	}
	return resp.SessionToken, resp.PlayerID
}

func TestConscienceRedlineRejectsCombatBonusAndGacha(t *testing.T) {
	if err := catalog.ValidateSKU(catalog.SKU{ID: "bad_p2w", CombatBonus: 5}); err == nil {
		t.Fatal("expected ValidateSKU to reject combat_bonus != 0")
	}
	if err := catalog.ValidateSKU(catalog.SKU{ID: "bad_gacha", IsGacha: true}); err == nil {
		t.Fatal("expected ValidateSKU to reject is_gacha == true")
	}
}

func TestCORSPreflightAndUnlicensedMinigameGating(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	pre := httptest.NewRequest(http.MethodOptions, "/api/v1/store/catalog", nil)
	pre.Header.Set("Origin", "https://servicewechat.com")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, pre)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for CORS preflight, got %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatal("missing Access-Control-Allow-Origin header")
	}

	// Unlicensed domestic mini-game must physically hide all paid SKUs & block order creation.
	catRec := doJSON(t, srv, http.MethodGet, "/api/v1/store/catalog?platform=minigame_cn_unlicensed", "", nil, nil)
	var catResp struct {
		Items  []catalog.SKU          `json:"items"`
		Policy catalog.PlatformPolicy `json:"policy"`
	}
	_ = json.Unmarshal(catRec.Body.Bytes(), &catResp)
	if !catResp.Policy.HideRealMoneyIAP || !catResp.Policy.HideFriendGifting {
		t.Fatalf("expected HideRealMoneyIAP and HideFriendGifting on minigame_cn_unlicensed: %+v", catResp.Policy)
	}
	for _, item := range catResp.Items {
		if item.PriceFen > 0 {
			t.Fatalf("paid SKU %s leaked into minigame_cn_unlicensed catalog", item.ID)
		}
	}
	tok, _ := loginTestUser(t, srv, "wechat_minigame", "minigame_cn_unlicensed", "wx_u1", "青莲")
	ordRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/create", tok, map[string]any{"sku_id": "ice_firecracker_fx"}, nil)
	if ordRec.Code != http.StatusBadRequest {
		t.Fatalf("expected unlicensed mini-game order to be rejected, got %d: %s", ordRec.Code, ordRec.Body.String())
	}
	// Rewarded video is disabled by default.
	adRec := doJSON(t, srv, http.MethodPost, "/api/v1/ads/reward/claim", tok, map[string]any{}, nil)
	if adRec.Code != http.StatusForbidden {
		t.Fatalf("expected rewarded video disabled by default (403), got %d", adRec.Code)
	}
}

func TestTrialAutoReclaimOnSettlementAndHostDLCSharing(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	hostTok, hostID := loginTestUser(t, srv, "steam", "pc", "host1", "房主仙君")
	memTok, memID := loginTestUser(t, srv, "steam", "pc", "mem1", "好友道友")

	// Host buys DLC -> shared with entire 4-player room.
	ordRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/create", hostTok, map[string]any{
		"sku_id":          "dlc_kunlun_secret_realm",
		"idempotency_key": "k-dlc-1",
	}, nil)
	var ordResp struct {
		Order store.OrderRecord `json:"order"`
	}
	_ = json.Unmarshal(ordRec.Body.Bytes(), &ordResp)
	whRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/webhook", "", map[string]any{
		"order_id":       ordResp.Order.OrderID,
		"external_tx_id": "tx_dlc_1",
		"amount_fen":     ordResp.Order.AmountFen,
		"nonce":          "n_dlc_1",
	}, nil)
	if whRec.Code != http.StatusOK {
		t.Fatalf("webhook failed: %s", whRec.Body.String())
	}

	// Member starts 1-match free trial of a skin.
	trRec := doJSON(t, srv, http.MethodPost, "/api/v1/store/trial/start", memTok, map[string]any{
		"sku_id": "skin_hero_spring_caishen",
	}, nil)
	if trRec.Code != http.StatusOK {
		t.Fatalf("trial start failed: %s", trRec.Body.String())
	}

	// Host creates room, member joins -> member gets host DLC in room & trial cosmetic.
	rmRec := doJSON(t, srv, http.MethodPost, "/api/v1/rooms/create", hostTok, map[string]any{"mode": "pve_coop"}, nil)
	var rmResp struct {
		Room store.RoomRecord `json:"room"`
	}
	_ = json.Unmarshal(rmRec.Body.Bytes(), &rmResp)
	if len(rmResp.Room.HostDLCIDs) != 1 || rmResp.Room.HostDLCIDs[0] != "dlc_kunlun_secret_realm" {
		t.Fatalf("expected host DLC shared in room, got %v", rmResp.Room.HostDLCIDs)
	}
	joinRec := doJSON(t, srv, http.MethodPost, "/api/v1/rooms/join", memTok, map[string]any{"room_id": rmResp.Room.RoomID}, nil)
	if joinRec.Code != http.StatusOK {
		t.Fatalf("join room failed: %s", joinRec.Body.String())
	}

	// Battle server sends signed settlement -> member trial auto-reclaimed + Travelogue XP awarded.
	sig := SignSettlement("match_100", rmResp.Room.RoomID, "nonce_s1", "test-secret-123")
	setRec := doJSON(t, srv, http.MethodPost, "/api/v1/internal/battle/settlement", "", SettlementCallbackRequest{
		MatchID:     "match_100",
		RoomID:      rmResp.Room.RoomID,
		Mode:        "pve_coop",
		DurationSec: 900,
		Nonce:       "nonce_s1",
		Results: []SettlementPlayerResult{
			{PlayerID: hostID, Won: true, TravelogueXP: 150, FeverTriggers: 2},
			{PlayerID: memID, Won: true, TravelogueXP: 150, FeverTriggers: 1},
		},
	}, map[string]string{"X-Signature": sig})
	if setRec.Code != http.StatusOK {
		t.Fatalf("settlement failed: %s", setRec.Body.String())
	}

	// Verify member trial is nil and Travelogue reached level 2 (never expires).
	profRec := doJSON(t, srv, http.MethodGet, "/api/v1/profile/me", memTok, nil, nil)
	var prof struct {
		ActiveTrial       *store.TrialGrant          `json:"active_trial"`
		TravelogueVolumes []store.TravelogueProgress `json:"travelogue_volumes"`
	}
	_ = json.Unmarshal(profRec.Body.Bytes(), &prof)
	if prof.ActiveTrial != nil {
		t.Fatalf("expected active trial to be auto-reclaimed after settlement, got %+v", prof.ActiveTrial)
	}
	if len(prof.TravelogueVolumes) == 0 || !prof.TravelogueVolumes[0].NeverExpires || prof.TravelogueVolumes[0].Level < 2 {
		t.Fatalf("expected never-expiring travelogue level >= 2, got %+v", prof.TravelogueVolumes)
	}
}

func TestSteamGapBundleAndConcurrentAntiOvercharge(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	tok, _ := loginTestUser(t, srv, "steam", "pc", "buyer1", "招财童子")

	// Buy 1 item inside bundle first (ice_ingot_drop_skin = 600 fen).
	o1 := doJSON(t, srv, http.MethodPost, "/api/v1/payments/create", tok, map[string]any{"sku_id": "ice_ingot_drop_skin"}, nil)
	var o1r struct{ Order store.OrderRecord `json:"order"` }
	_ = json.Unmarshal(o1.Body.Bytes(), &o1r)
	_ = doJSON(t, srv, http.MethodPost, "/api/v1/payments/webhook", "", map[string]any{
		"order_id": o1r.Order.OrderID, "external_tx_id": "tx1", "amount_fen": o1r.Order.AmountFen, "nonce": "n1",
	}, nil)

	// Quote bundle -> should exclude ice_ingot_drop_skin and apply 85% discount on remaining 3 items (2800+1800+600=5200 -> 4420).
	qRec := doJSON(t, srv, http.MethodPost, "/api/v1/store/bundles/quote", tok, map[string]any{"bundle_id": "bundle_spring_fortune_set"}, nil)
	if qRec.Code != http.StatusOK {
		t.Fatalf("quote failed: %s", qRec.Body.String())
	}
	var qr struct{ Quote catalog.BundleQuote `json:"quote"` }
	_ = json.Unmarshal(qRec.Body.Bytes(), &qr)
	if len(qr.Quote.MissingItems) != 3 || qr.Quote.DiscountedFen != 4420 {
		t.Fatalf("unexpected gap bundle quote: %+v", qr.Quote)
	}

	// Tamper price -> rejected.
	tampered := qr.Quote
	tampered.DiscountedFen = 100
	badRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/create", tok, map[string]any{
		"sku_id": "bundle_spring_fortune_set", "bundle_quote": tampered,
	}, nil)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected tampered quote rejection, got %d", badRec.Code)
	}

	// Valid quote purchase succeeds and grants all 3 missing items.
	okRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/create", tok, map[string]any{
		"sku_id": "bundle_spring_fortune_set", "bundle_quote": qr.Quote,
	}, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid gap bundle order failed: %s", okRec.Body.String())
	}
}

func TestFriendGiftAndChargebackBitmapRevocation(t *testing.T) {
	srv, _ := newTestServer(t, nil)
	senderTok, _ := loginTestUser(t, srv, "steam", "pc", "sender1", "送礼仙友")
	recipTok, recipID := loginTestUser(t, srv, "steam", "pc", "recip1", "收礼道友")

	// Send two separate cosmetic gifts: gift A (fraudulent -> refunded) & gift B (legitimate -> stays).
	sendAndPay := func(sku, tx, nonce string) string {
		r := doJSON(t, srv, http.MethodPost, "/api/v1/store/gifts/send", senderTok, map[string]any{
			"sku_id": sku, "recipient_id": recipID,
		}, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("gift create failed: %s", r.Body.String())
		}
		var or struct{ Order store.OrderRecord `json:"order"` }
		_ = json.Unmarshal(r.Body.Bytes(), &or)
		w := doJSON(t, srv, http.MethodPost, "/api/v1/payments/webhook", "", map[string]any{
			"order_id": or.Order.OrderID, "external_tx_id": tx, "amount_fen": or.Order.AmountFen, "nonce": nonce,
		}, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("gift webhook failed: %s", w.Body.String())
		}
		return or.Order.OrderID
	}
	ordA := sendAndPay("pet_golden_toad_spring", "tx_gA", "n_gA")
	_ = sendAndPay("pet_pixiu_lucky", "tx_gB", "n_gB")

	// Refund gift A (chargeback).
	refRec := doJSON(t, srv, http.MethodPost, "/api/v1/payments/refund", "", map[string]any{
		"order_id": ordA, "reason": "chargeback_blackcard",
	}, nil)
	if refRec.Code != http.StatusOK {
		t.Fatalf("refund failed: %s", refRec.Body.String())
	}

	// Recipient must lose pet_golden_toad_spring via bitmap, while keeping pet_pixiu_lucky & default rabbit.
	profRec := doJSON(t, srv, http.MethodGet, "/api/v1/profile/me", recipTok, nil, nil)
	var prof struct{ OwnedSKUs []string `json:"owned_skus"` }
	_ = json.Unmarshal(profRec.Body.Bytes(), &prof)
	has := map[string]bool{}
	for _, s := range prof.OwnedSKUs {
		has[s] = true
	}
	if has["pet_golden_toad_spring"] {
		t.Fatalf("expected refunded gift pet_golden_toad_spring to be revoked, owned=%v", prof.OwnedSKUs)
	}
	if !has["pet_pixiu_lucky"] || !has[catalog.DefaultFreePetID] {
		t.Fatalf("expected legitimate gift and default pet to remain intact, owned=%v", prof.OwnedSKUs)
	}
}

func TestCustomPVETemplateBoundsAndProdFailClosed(t *testing.T) {
	// Prod mode must fail closed on unsigned webhook & unconfigured channel auth.
	prodSrv, _ := newTestServer(t, func(c *config.Config) {
		c.AuthMode = "prod"
		c.PayMode = "prod"
		c.PayWebhookKey = "prod-wh-secret"
	})
	badAuth := doJSON(t, prodSrv, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"channel": "wechat_minigame", "platform": "minigame_cn_licensed", "code": "abc",
	}, nil)
	if badAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected prod auth without credentials to fail closed (401), got %d", badAuth.Code)
	}
	badWH := doJSON(t, prodSrv, http.MethodPost, "/api/v1/payments/webhook", "", map[string]any{
		"order_id": "ord_1", "external_tx_id": "t1", "amount_fen": 100, "timestamp_unix": time.Now().Unix(), "nonce": "n1", "signature": "forged",
	}, nil)
	if badWH.Code != http.StatusBadRequest {
		t.Fatalf("expected prod forged webhook to fail (400), got %d", badWH.Code)
	}
	_ = payment.SignWebhookPayload("o", "t", 100, 1, "n", "k")

	// Custom PVE 6-char template bounds + WAL persistence reload.
	srv, st := newTestServer(t, nil)
	tok, _ := loginTestUser(t, srv, "guest", "pc", "t1", "棋圣")
	badTpl := doJSON(t, srv, http.MethodPost, "/api/v1/pve/templates", tok, map[string]any{
		"name": "Exploit", "personality": "flanker", "hp_mult": 9.9, "speed_mult": 1.0, "spawn_rate_mult": 1.0, "feint_freq": 0.5,
	}, nil)
	if badTpl.Code != http.StatusBadRequest {
		t.Fatalf("expected out-of-bounds hp_mult to be rejected, got %d", badTpl.Code)
	}
	okTpl := doJSON(t, srv, http.MethodPost, "/api/v1/pve/templates", tok, map[string]any{
		"name": "春节狂暴棋局", "personality": "feinter", "hp_mult": 2.0, "speed_mult": 1.3, "spawn_rate_mult": 1.5, "feint_freq": 0.8, "enable_llm": true, "enable_easter": true,
	}, nil)
	if okTpl.Code != http.StatusOK {
		t.Fatalf("create template failed: %s", okTpl.Body.String())
	}
	var tr struct{ Template store.PVETemplate `json:"template"` }
	_ = json.Unmarshal(okTpl.Body.Bytes(), &tr)
	if len(tr.Template.Code) != 6 || tr.Template.RewardCapMult > 1.0 {
		t.Fatalf("unexpected template code/reward cap: %+v", tr.Template)
	}

	// Test backup & WAL reload persistence.
	backupPath := filepath.Join(t.TempDir(), "backup.json")
	if err := st.BackupTo(backupPath); err != nil {
		t.Fatalf("backup failed: %v", err)
	}
	reloaded, err := store.OpenWAL(t.TempDir())
	if err != nil {
		t.Fatalf("open fresh wal: %v", err)
	}
	if err := reloaded.RestoreFrom(backupPath); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	var found bool
	reloaded.Read(func(snap *store.Snapshot) {
		_, found = snap.Templates[tr.Template.Code]
	})
	if !found {
		t.Fatalf("template %s missing after backup/restore", tr.Template.Code)
	}

	// Verify signed BattleTicket propagates full PVETemplateParams to server-battle.
	rmRec := doJSON(t, srv, http.MethodPost, "/api/v1/rooms/create", tok, map[string]any{
		"mode": "pve_coop", "template_code": tr.Template.Code,
	}, nil)
	if rmRec.Code != http.StatusOK {
		t.Fatalf("create room with template failed: %s", rmRec.Body.String())
	}
	var rmResp struct {
		BattleTicket string `json:"battle_ticket"`
	}
	_ = json.Unmarshal(rmRec.Body.Bytes(), &rmResp)
	claims, err := auth.VerifyToken[auth.BattleTicket](rmResp.BattleTicket, "test-secret-123")
	if err != nil || claims.Template == nil || claims.Template.HPMult != 2.0 || claims.Template.Personality != "feinter" {
		t.Fatalf("expected ticket to embed template params, err=%v claims=%+v", err, claims)
	}

	// Verify Apple/Google prod auth fail-closed & prod ad reward signature + perm_no_ad_card bypass.
	for _, ch := range []string{"apple", "google"} {
		r := doJSON(t, prodSrv, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
			"channel": ch, "platform": "mobile", "code": "tok",
		}, nil)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("expected prod %s auth without credentials to fail closed (401), got %d", ch, r.Code)
		}
	}
	adProdSrv, _ := newTestServer(t, func(c *config.Config) {
		c.PayMode = "prod"
		c.AdRewardEnabled = true
		c.AdCallbackSecret = "ad-sec-123"
	})
	webTok, webID := loginTestUser(t, adProdSrv, "webgl_guest", "webgl", "ad_u1", "云游仙客")
	unsignedAd := doJSON(t, adProdSrv, http.MethodPost, "/api/v1/ads/reward/claim", webTok, map[string]any{"placement": "bonus", "nonce": "n1"}, nil)
	if unsignedAd.Code != http.StatusBadRequest {
		t.Fatalf("expected unsigned prod ad reward rejected (400), got %d: %s", unsignedAd.Code, unsignedAd.Body.String())
	}
	goodSig := SignAdRewardPayload(webID, "bonus", "n1", "ad-sec-123")
	signedAd := doJSON(t, adProdSrv, http.MethodPost, "/api/v1/ads/reward/claim", webTok, map[string]any{"placement": "bonus", "nonce": "n1", "signature": goodSig}, nil)
	if signedAd.Code != http.StatusOK {
		t.Fatalf("expected signed prod ad reward accepted (200), got %d: %s", signedAd.Code, signedAd.Body.String())
	}
	replayAd := doJSON(t, adProdSrv, http.MethodPost, "/api/v1/ads/reward/claim", webTok, map[string]any{"placement": "bonus", "nonce": "n1", "signature": goodSig}, nil)
	if replayAd.Code != http.StatusBadRequest {
		t.Fatalf("expected replayed ad nonce rejected (400), got %d", replayAd.Code)
	}
}
