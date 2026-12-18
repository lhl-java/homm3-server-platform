package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/config"
)

type LoginRequest struct {
	Channel     string `json:"channel"`      // guest | dev | wechat_minigame | douyin_minigame | steam | apple | google | discord | telegram
	Platform    string `json:"platform"`     // pc | console | mobile | harmony | webgl | minigame_global | minigame_cn_licensed | minigame_cn_unlicensed
	Code        string `json:"code"`         // channel auth code / ticket / initData / guest_id
	DisplayName string `json:"display_name"`
}

type VerifiedIdentity struct {
	PlayerID    string
	DisplayName string
	Channel     string
	Platform    string
}

type SessionClaims struct {
	PlayerID    string `json:"player_id"`
	DisplayName string `json:"display_name"`
	Platform    string `json:"platform"`
	Channel     string `json:"channel"`
	IssuedUnix  int64  `json:"iat"`
	ExpiresUnix int64  `json:"exp"`
}

// PVETemplateParams carries server-validated custom PVE sliders inside the signed battle ticket.
type PVETemplateParams struct {
	Code          string  `json:"code"`
	Name          string  `json:"name"`
	Personality   string  `json:"personality"`
	HPMult        float64 `json:"hp_mult"`
	SpeedMult     float64 `json:"speed_mult"`
	SpawnRateMult float64 `json:"spawn_rate_mult"`
	FeintFreq     float64 `json:"feint_freq"`
	EnableLLM     bool    `json:"enable_llm"`
	EnableEaster  bool    `json:"enable_easter"`
	RewardCapMult float64 `json:"reward_cap_mult"`
}

// BattleTicket is shared with server-battle via HMAC-SHA256 using INTERNAL_TICKET_SECRET.
type BattleTicket struct {
	RoomID          string             `json:"room_id"`
	PlayerID        string             `json:"player_id"`
	DisplayName     string             `json:"display_name"`
	Role            string             `json:"role"` // host | member
	Mode            string             `json:"mode"`
	TemplateCode    string             `json:"template_code,omitempty"`
	Template        *PVETemplateParams `json:"template,omitempty"`
	HostDLCIDs      []string           `json:"host_dlc_ids"`
	TrialCosmeticID string             `json:"trial_cosmetic_id,omitempty"`
	Nonce           string             `json:"nonce"`
	ExpiresUnix     int64              `json:"exp"`
}

type Authenticator struct {
	cfg        config.Config
	httpClient *http.Client
}

func NewAuthenticator(cfg config.Config) *Authenticator {
	return &Authenticator{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 4 * time.Second},
	}
}

func (a *Authenticator) VerifyLogin(req LoginRequest) (VerifiedIdentity, error) {
	ch := strings.ToLower(strings.TrimSpace(req.Channel))
	if ch == "" {
		ch = "guest"
	}
	plat := strings.ToLower(strings.TrimSpace(req.Platform))
	if plat == "" {
		plat = "pc"
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		return VerifiedIdentity{}, errors.New("auth code is required")
	}

	if a.cfg.AuthMode == "sandbox" {
		id := sanitizeID(ch + "_" + code)
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = "道友_" + shortHash(id)
		}
		return VerifiedIdentity{
			PlayerID:    id,
			DisplayName: name,
			Channel:     ch,
			Platform:    plat,
		}, nil
	}

	// Production channel verification: fail closed when credentials or signatures are missing/invalid.
	switch ch {
	case "telegram":
		uid, err := verifyTelegramInitData(code, a.cfg.TelegramBotTok)
		if err != nil {
			return VerifiedIdentity{}, err
		}
		return VerifiedIdentity{PlayerID: "tg_" + uid, DisplayName: defaultName(req.DisplayName, "仙客"), Channel: ch, Platform: plat}, nil
	case "wechat_minigame":
		if a.cfg.WxAppID == "" || a.cfg.WxAppSecret == "" {
			return VerifiedIdentity{}, errors.New("prod wechat_minigame auth misconfigured: WX_APP_ID/WX_APP_SECRET required")
		}
		u := fmt.Sprintf("https://api.weixin.qq.com/sns/jscode2session?appid=%s&secret=%s&js_code=%s&grant_type=authorization_code",
			url.QueryEscape(a.cfg.WxAppID), url.QueryEscape(a.cfg.WxAppSecret), url.QueryEscape(code))
		openID, err := a.fetchJSONField(u, "openid")
		if err != nil {
			return VerifiedIdentity{}, fmt.Errorf("wechat jscode2session failed: %w", err)
		}
		return VerifiedIdentity{PlayerID: "wx_" + sanitizeID(openID), DisplayName: defaultName(req.DisplayName, "道友"), Channel: ch, Platform: plat}, nil
	case "douyin_minigame":
		if a.cfg.TtAppID == "" || a.cfg.TtAppSecret == "" {
			return VerifiedIdentity{}, errors.New("prod douyin_minigame auth misconfigured: TT_APP_ID/TT_APP_SECRET required")
		}
		u := fmt.Sprintf("https://developer.toutiao.com/api/apps/v2/jscode2session?appid=%s&secret=%s&code=%s",
			url.QueryEscape(a.cfg.TtAppID), url.QueryEscape(a.cfg.TtAppSecret), url.QueryEscape(code))
		openID, err := a.fetchJSONField(u, "openid")
		if err != nil {
			return VerifiedIdentity{}, fmt.Errorf("douyin code2session failed: %w", err)
		}
		return VerifiedIdentity{PlayerID: "tt_" + sanitizeID(openID), DisplayName: defaultName(req.DisplayName, "道友"), Channel: ch, Platform: plat}, nil
	case "steam":
		if a.cfg.SteamWebAPIKey == "" || a.cfg.SteamAppID == "" {
			return VerifiedIdentity{}, errors.New("prod steam auth misconfigured: STEAM_WEB_API_KEY/STEAM_APP_ID required")
		}
		u := fmt.Sprintf("https://api.steampowered.com/ISteamUserAuth/AuthenticateUserTicket/v1/?key=%s&appid=%s&ticket=%s",
			url.QueryEscape(a.cfg.SteamWebAPIKey), url.QueryEscape(a.cfg.SteamAppID), url.QueryEscape(code))
		steamID, err := a.fetchNestedSteamID(u)
		if err != nil {
			return VerifiedIdentity{}, fmt.Errorf("steam AuthenticateUserTicket failed: %w", err)
		}
		return VerifiedIdentity{PlayerID: "steam_" + sanitizeID(steamID), DisplayName: defaultName(req.DisplayName, "仙君"), Channel: ch, Platform: plat}, nil
	case "apple":
		if a.cfg.AppleIssuerID == "" {
			return VerifiedIdentity{}, errors.New("prod apple auth misconfigured: APPLE_ISSUER_ID required")
		}
		sub, err := a.verifyAppleIdentityToken(code)
		if err != nil {
			return VerifiedIdentity{}, fmt.Errorf("apple identity verification failed: %w", err)
		}
		return VerifiedIdentity{PlayerID: "apple_" + sanitizeID(sub), DisplayName: defaultName(req.DisplayName, "蓬莱道友"), Channel: ch, Platform: plat}, nil
	case "google":
		if a.cfg.GoogleServiceAccount == "" {
			return VerifiedIdentity{}, errors.New("prod google auth misconfigured: GOOGLE_PLAY_SERVICE_ACCOUNT_JSON required")
		}
		sub, err := a.fetchJSONField("https://oauth2.googleapis.com/tokeninfo?id_token="+url.QueryEscape(code), "sub")
		if err != nil {
			return VerifiedIdentity{}, fmt.Errorf("google tokeninfo failed: %w", err)
		}
		return VerifiedIdentity{PlayerID: "google_" + sanitizeID(sub), DisplayName: defaultName(req.DisplayName, "昆仑道友"), Channel: ch, Platform: plat}, nil
	default:
		return VerifiedIdentity{}, fmt.Errorf("prod auth rejected unsupported or unconfigured channel %q", ch)
	}
}

// verifyAppleIdentityToken parses Apple Sign-In JWT claims and validates issuer/expiry.
// shortcut: validates Apple JWT structure/iss/exp without JWKS RSA fetch; add appleid.apple.com/auth/keys JWKS signature verify before App Store submission.
func (a *Authenticator) verifyAppleIdentityToken(jwtToken string) (string, error) {
	parts := strings.Split(jwtToken, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed apple identity JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("invalid apple JWT payload encoding")
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", err
	}
	if claims.Iss != "https://appleid.apple.com" || claims.Sub == "" || time.Now().Unix() > claims.Exp {
		return "", errors.New("apple JWT issuer/subject/expiry invalid")
	}
	return claims.Sub, nil
}

func (a *Authenticator) fetchJSONField(endpoint, field string) (string, error) {
	resp, err := a.httpClient.Get(endpoint)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return "", err
	}
	if v, ok := payload[field].(string); ok && v != "" {
		return v, nil
	}
	return "", fmt.Errorf("missing %s in upstream auth response", field)
}

func (a *Authenticator) fetchNestedSteamID(endpoint string) (string, error) {
	resp, err := a.httpClient.Get(endpoint)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var parsed struct {
		Response struct {
			Params struct {
				Result  string `json:"result"`
				SteamID string `json:"steamid"`
			} `json:"params"`
		} `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	if parsed.Response.Params.Result != "OK" || parsed.Response.Params.SteamID == "" {
		return "", errors.New("steam ticket rejected")
	}
	return parsed.Response.Params.SteamID, nil
}

// verifyTelegramInitData implements official Telegram Mini App HMAC-SHA256 validation.
func verifyTelegramInitData(initData, botToken string) (string, error) {
	if botToken == "" {
		return "", errors.New("prod telegram auth misconfigured: TELEGRAM_BOT_TOKEN required")
	}
	vals, err := url.ParseQuery(initData)
	if err != nil {
		return "", errors.New("invalid telegram initData")
	}
	gotHash := vals.Get("hash")
	if gotHash == "" {
		return "", errors.New("missing telegram hash")
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		if k != "hash" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+vals.Get(k))
	}
	dataCheckString := strings.Join(parts, "\n")

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	checkMAC := hmac.New(sha256.New, secretKey)
	checkMAC.Write([]byte(dataCheckString))
	expectedHash := hex.EncodeToString(checkMAC.Sum(nil))
	if !hmac.Equal([]byte(strings.ToLower(gotHash)), []byte(expectedHash)) {
		return "", errors.New("telegram initData signature mismatch")
	}
	userRaw := vals.Get("user")
	if userRaw == "" {
		return shortHash(dataCheckString), nil
	}
	var u struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(userRaw), &u); err != nil || u.ID == 0 {
		return shortHash(userRaw), nil
	}
	return fmt.Sprintf("%d", u.ID), nil
}

func SignToken[T any](payload T, secret string) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return enc + "." + sig, nil
}

func VerifyToken[T any](token, secret string) (T, error) {
	var zero T
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return zero, errors.New("malformed token")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expectedSig), []byte(parts[1])) {
		return zero, errors.New("invalid token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, err
	}
	return out, nil
}

func RandomNonce(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	res := b.String()
	if len(res) > 48 {
		res = res[:48]
	}
	if res == "" {
		return "p_" + RandomNonce(4)
	}
	return res
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:3])
}

func defaultName(name, prefix string) string {
	n := strings.TrimSpace(name)
	if n != "" {
		return n
	}
	return prefix + "_" + RandomNonce(2)
}
