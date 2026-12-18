package payment

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/auth"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/catalog"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/config"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/store"
)

type Service struct {
	cfg     config.Config
	catalog *catalog.Registry
	store   *store.WALStore
}

func NewService(cfg config.Config, reg *catalog.Registry, st *store.WALStore) *Service {
	return &Service{cfg: cfg, catalog: reg, store: st}
}

type CreateOrderInput struct {
	PlayerID        string
	Platform        string
	Channel         string
	SKUID           string
	IdempotencyKey  string
	BundleQuote     *catalog.BundleQuote
	GiftRecipientID string
	RemoteIP        string
}

func (s *Service) CreateOrder(in CreateOrderInput, now time.Time) (*store.OrderRecord, error) {
	pol := catalog.PolicyForPlatform(in.Platform, s.cfg.AdRewardEnabled)
	if pol.HideRealMoneyIAP {
		return nil, errors.New("real-money IAP is disabled on unlicensed domestic mini-game platform")
	}
	if in.GiftRecipientID != "" && pol.HideFriendGifting {
		return nil, errors.New("friend gifting is disabled on this platform")
	}
	sku, ok := s.catalog.Get(in.SKUID)
	if !ok {
		return nil, fmt.Errorf("sku %q not found", in.SKUID)
	}
	if err := catalog.ValidateSKU(sku); err != nil {
		return nil, err
	}
	if in.GiftRecipientID != "" {
		if !sku.Giftable {
			return nil, fmt.Errorf("sku %q is not giftable", sku.ID)
		}
		if in.GiftRecipientID == in.PlayerID {
			return nil, errors.New("cannot gift to self")
		}
	}

	var result *store.OrderRecord
	err := s.store.Update(func(st *store.Snapshot) error {
		if in.IdempotencyKey != "" {
			if existingID, ok := st.OrderByIdemp[in.IdempotencyKey]; ok {
				if ord, ok2 := st.Orders[existingID]; ok2 {
					cp := *ord
					result = &cp
					return nil
				}
			}
		}
		buyer := store.GetOrCreatePlayer(st, in.PlayerID, "", in.Channel, in.Platform, now)
		owned := store.EffectiveOwnedMap(buyer)

		var amountFen int64
		var grantItems []string
		if len(sku.BundleItems) > 0 {
			if in.GiftRecipientID != "" {
				return errors.New("dynamic gap bundles cannot be gifted")
			}
			if in.BundleQuote == nil {
				return errors.New("bundle_quote is required for dynamic gap bundles")
			}
			if in.BundleQuote.BundleID != sku.ID || in.BundleQuote.PlayerID != in.PlayerID {
				return errors.New("bundle quote player/sku mismatch")
			}
			if err := catalog.VerifyBundleQuote(*in.BundleQuote, owned, s.cfg.InternalSecret, now); err != nil {
				return err
			}
			amountFen = in.BundleQuote.DiscountedFen
			grantItems = append([]string(nil), in.BundleQuote.MissingItems...)
		} else {
			if in.GiftRecipientID == "" && owned[sku.ID] && sku.Category != "room_theme" {
				return fmt.Errorf("sku %q already owned", sku.ID)
			}
			amountFen = sku.PriceFen
			grantItems = []string{sku.ID}
		}

		orderID := "ord_" + auth.RandomNonce(8)
		ord := &store.OrderRecord{
			OrderID:         orderID,
			IdempotencyKey:  in.IdempotencyKey,
			PlayerID:        in.PlayerID,
			Platform:        in.Platform,
			Channel:         in.Channel,
			SKUID:           sku.ID,
			GrantItems:      grantItems,
			GiftRecipientID: in.GiftRecipientID,
			AmountFen:       amountFen,
			Status:          "pending",
			CreatedUnix:     now.Unix(),
		}
		st.Orders[orderID] = ord
		if in.IdempotencyKey != "" {
			st.OrderByIdemp[in.IdempotencyKey] = orderID
		}
		cp := *ord
		result = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.store.AppendAudit(store.AuditEvent{
		Action:   "order.created",
		ActorID:  in.PlayerID,
		TargetID: result.OrderID,
		Detail:   fmt.Sprintf("sku=%s amount_fen=%d gift_to=%s", result.SKUID, result.AmountFen, result.GiftRecipientID),
		RemoteIP: in.RemoteIP,
	})
	return result, nil
}

type WebhookInput struct {
	OrderID       string
	ExternalTxID  string
	Channel       string
	AmountFen     int64
	TimestampUnix int64
	Nonce         string
	Signature     string
	RemoteIP      string
}

func (s *Service) VerifyAndFulfillWebhook(in WebhookInput, now time.Time) (*store.OrderRecord, error) {
	if in.OrderID == "" || in.ExternalTxID == "" || in.Nonce == "" {
		return nil, errors.New("order_id, external_tx_id, and nonce are required")
	}
	if s.cfg.PayMode != "sandbox" {
		if s.cfg.PayWebhookKey == "" {
			return nil, errors.New("prod payment webhook misconfigured: DAO_PAY_WEBHOOK_SECRET required")
		}
		if math.Abs(float64(now.Unix()-in.TimestampUnix)) > 300 {
			return nil, errors.New("webhook timestamp outside 5-minute replay window")
		}
		expected := SignWebhookPayload(in.OrderID, in.ExternalTxID, in.AmountFen, in.TimestampUnix, in.Nonce, s.cfg.PayWebhookKey)
		if !hmac.Equal([]byte(strings.ToLower(in.Signature)), []byte(expected)) {
			return nil, errors.New("invalid payment webhook signature")
		}
	}

	var result *store.OrderRecord
	err := s.store.Update(func(st *store.Snapshot) error {
		ord, ok := st.Orders[in.OrderID]
		if !ok {
			return fmt.Errorf("order %q not found", in.OrderID)
		}
		if ord.Status == "paid" {
			// Idempotent retry: same tx already fulfilled.
			if ord.ExternalTxID == in.ExternalTxID {
				cp := *ord
				result = &cp
				return nil
			}
			return errors.New("order already paid with a different external_tx_id")
		}
		if ord.Status == "refunded" {
			return errors.New("cannot fulfill a refunded order")
		}
		if _, used := st.UsedNonces[in.Nonce]; used {
			return errors.New("replay detected: webhook nonce already consumed")
		}
		if in.AmountFen != ord.AmountFen {
			return fmt.Errorf("amount mismatch: expected %d, got %d", ord.AmountFen, in.AmountFen)
		}
		st.UsedNonces[in.Nonce] = now.Unix()
		ord.Status = "paid"
		ord.ExternalTxID = in.ExternalTxID
		ord.PaidUnix = now.Unix()

		if ord.GiftRecipientID != "" {
			recip := store.GetOrCreatePlayer(st, ord.GiftRecipientID, "", ord.Channel, ord.Platform, now)
			giftID := "gift_" + auth.RandomNonce(6)
			ord.GiftID = giftID
			for _, itemID := range ord.GrantItems {
				slot := st.NextGiftBit
				st.NextGiftBit++
				recip.GiftGrants = append(recip.GiftGrants, store.GiftGrant{
					GiftID:       giftID,
					OrderID:      ord.OrderID,
					SlotBit:      slot,
					FromPlayerID: ord.PlayerID,
					SKUID:        itemID,
					GrantedUnix:  now.Unix(),
					Revoked:      false,
				})
			}
		} else {
			buyer := store.GetOrCreatePlayer(st, ord.PlayerID, "", ord.Channel, ord.Platform, now)
			for _, itemID := range ord.GrantItems {
				appendUnique(&buyer.OwnedSKUs, itemID)
				if strings.HasPrefix(itemID, "travelogue_") {
					unlockTravelogueVolume(buyer, itemID)
				}
			}
		}
		cp := *ord
		result = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.store.AppendAudit(store.AuditEvent{
		Action:   "order.fulfilled",
		ActorID:  result.PlayerID,
		TargetID: result.OrderID,
		Detail:   fmt.Sprintf("tx=%s amount_fen=%d gift_id=%s", result.ExternalTxID, result.AmountFen, result.GiftID),
		RemoteIP: in.RemoteIP,
	})
	return result, nil
}

// RefundOrder handles payment chargebacks/refunds with precise friend-gift bitmap revocation.
func (s *Service) RefundOrder(orderID, reason, signature string, now time.Time, remoteIP string) (*store.OrderRecord, int, error) {
	if s.cfg.PayMode != "sandbox" {
		if s.cfg.PayWebhookKey == "" {
			return nil, 0, errors.New("prod refund misconfigured: DAO_PAY_WEBHOOK_SECRET required")
		}
		expected := SignRefundPayload(orderID, reason, s.cfg.PayWebhookKey)
		if !hmac.Equal([]byte(strings.ToLower(signature)), []byte(expected)) {
			return nil, 0, errors.New("invalid refund signature")
		}
	}
	var result *store.OrderRecord
	revokedCount := 0
	err := s.store.Update(func(st *store.Snapshot) error {
		ord, ok := st.Orders[orderID]
		if !ok {
			return fmt.Errorf("order %q not found", orderID)
		}
		if ord.Status == "refunded" {
			cp := *ord
			result = &cp
			return nil
		}
		if ord.Status != "paid" {
			return errors.New("only paid orders can be refunded")
		}
		ord.Status = "refunded"
		ord.RefundedUnix = now.Unix()

		if ord.GiftRecipientID != "" {
			if recip, ok := st.Players[ord.GiftRecipientID]; ok {
				for i := range recip.GiftGrants {
					if recip.GiftGrants[i].OrderID == ord.OrderID && !recip.GiftGrants[i].Revoked {
						recip.GiftGrants[i].Revoked = true
						store.SetGiftBitRevoked(&recip.RevokedGiftBitmap, recip.GiftGrants[i].SlotBit)
						revokedCount++
					}
				}
			}
		} else {
			if buyer, ok := st.Players[ord.PlayerID]; ok {
				toRemove := make(map[string]bool, len(ord.GrantItems))
				for _, id := range ord.GrantItems {
					toRemove[id] = true
				}
				kept := make([]string, 0, len(buyer.OwnedSKUs))
				for _, id := range buyer.OwnedSKUs {
					if toRemove[id] && id != catalog.DefaultFreePetID {
						revokedCount++
						continue
					}
					kept = append(kept, id)
				}
				buyer.OwnedSKUs = kept
			}
		}
		cp := *ord
		result = &cp
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	s.store.AppendAudit(store.AuditEvent{
		Action:   "order.refunded_revoked",
		ActorID:  result.PlayerID,
		TargetID: result.OrderID,
		Detail:   fmt.Sprintf("reason=%s gift_to=%s revoked_slots=%d", reason, result.GiftRecipientID, revokedCount),
		RemoteIP: remoteIP,
	})
	return result, revokedCount, nil
}

func SignWebhookPayload(orderID, externalTxID string, amountFen, ts int64, nonce, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(fmt.Sprintf("%s|%s|%d|%d|%s", orderID, externalTxID, amountFen, ts, nonce)))
	return hex.EncodeToString(mac.Sum(nil))
}

func SignRefundPayload(orderID, reason, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(orderID + "|" + reason))
	return hex.EncodeToString(mac.Sum(nil))
}

func appendUnique(list *[]string, item string) {
	for _, x := range *list {
		if x == item {
			return
		}
	}
	*list = append(*list, item)
}

func unlockTravelogueVolume(p *store.PlayerRecord, volID string) {
	for i := range p.TravelogueVolumes {
		if p.TravelogueVolumes[i].VolumeID == volID {
			p.TravelogueVolumes[i].UnlockedPaid = true
			p.TravelogueVolumes[i].NeverExpires = true
			return
		}
	}
	p.TravelogueVolumes = append(p.TravelogueVolumes, store.TravelogueProgress{
		VolumeID:      volID,
		UnlockedPaid:  true,
		XP:            0,
		Level:         1,
		ClaimedLevels: []int{},
		NeverExpires:  true,
	})
}
