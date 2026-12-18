package config

import (
	"os"
	"strconv"
	"strings"
)

type Config struct {
	HTTPAddr           string
	AuthMode           string // sandbox | prod
	PayMode            string // sandbox | prod
	AdRewardEnabled    bool
	CORSAllowedOrigins string
	InternalSecret     string
	BattlePublicWSURL  string
	DataDir            string
	RateLimitIPRPS     float64
	RateLimitAcctRPS   float64
	MaxBodyBytes       int64
	// Real channel credentials (env-only, never committed)
	WxAppID         string
	WxAppSecret     string
	TtAppID         string
	TtAppSecret     string
	SteamWebAPIKey  string
	SteamAppID           string
	TelegramBotTok       string
	AppleIssuerID        string
	GoogleServiceAccount string
	PayWebhookKey        string
	AdCallbackSecret     string
	UpstreamRPCAddr      string // Optional bridge to xuanming-server-mmo upstream/go/login
}

func LoadFromEnv() Config {
	return Config{
		HTTPAddr:             envOr("PLATFORM_HTTP_ADDR", ":8080"),
		AuthMode:             strings.ToLower(envOr("DAO_AUTH_MODE", "sandbox")),
		PayMode:              strings.ToLower(envOr("DAO_PAY_MODE", "sandbox")),
		AdRewardEnabled:      envBool("DAO_AD_REWARD_ENABLED", false),
		CORSAllowedOrigins:   envOr("DAO_CORS_ALLOWED_ORIGINS", "*"),
		InternalSecret:       envOr("INTERNAL_TICKET_SECRET", "dev-homm3-ticket-secret-change-in-prod"),
		BattlePublicWSURL:    envOr("BATTLE_PUBLIC_WS_URL", "ws://127.0.0.1:8090/ws/battle"),
		DataDir:              envOr("DAO_DATA_DIR", "./data"),
		RateLimitIPRPS:       envFloat("RATE_LIMIT_IP_RPS", 30),
		RateLimitAcctRPS:     envFloat("RATE_LIMIT_ACCOUNT_RPS", 15),
		MaxBodyBytes:         64 * 1024,
		WxAppID:              os.Getenv("WX_APP_ID"),
		WxAppSecret:          os.Getenv("WX_APP_SECRET"),
		TtAppID:              os.Getenv("TT_APP_ID"),
		TtAppSecret:          os.Getenv("TT_APP_SECRET"),
		SteamWebAPIKey:       os.Getenv("STEAM_WEB_API_KEY"),
		SteamAppID:           os.Getenv("STEAM_APP_ID"),
		TelegramBotTok:       os.Getenv("TELEGRAM_BOT_TOKEN"),
		AppleIssuerID:        os.Getenv("APPLE_ISSUER_ID"),
		GoogleServiceAccount: os.Getenv("GOOGLE_PLAY_SERVICE_ACCOUNT_JSON"),
		PayWebhookKey:        os.Getenv("DAO_PAY_WEBHOOK_SECRET"),
		AdCallbackSecret:     envOr("DAO_AD_CALLBACK_SECRET", os.Getenv("DAO_PAY_WEBHOOK_SECRET")),
		UpstreamRPCAddr:      os.Getenv("XUANMING_LOGIN_RPC"),
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}

func envFloat(key string, fallback float64) float64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 {
		return fallback
	}
	return f
}
