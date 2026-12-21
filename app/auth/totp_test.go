package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/mailhook/db"
)

func TestTOTPGenerateVerifyAndURI(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	if len(secret) < 20 {
		t.Fatalf("secret too short: %d", len(secret))
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	code := totpCode(secret, now.Unix()/int64(totpPeriod.Seconds()))
	if !VerifyTOTP(secret, code, now) {
		t.Fatal("generated TOTP should verify")
	}
	if VerifyTOTP(secret, "000000", now) && code != "000000" {
		t.Fatal("incorrect TOTP should not verify")
	}
	uri := TOTPURI("MailHook Enterprise", "analyst@example.com", secret)
	for _, expected := range []string{"otpauth://totp/", "secret=", "issuer=MailHook%20Enterprise"} {
		if !strings.Contains(uri, expected) {
			t.Fatalf("TOTP URI missing %q: %s", expected, uri)
		}
	}
}

func TestVerifyTOTPStepReturnsMatchedStep(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	step := TOTPStep(now)
	code := totpCode(secret, step)

	got, ok := VerifyTOTPStep(secret, code, now)
	if !ok || got != step {
		t.Fatalf("VerifyTOTPStep = (%d, %v), want (%d, true)", got, ok, step)
	}
	// A code from the previous step is accepted for clock skew but reports its
	// own step, not the current one.
	prev := totpCode(secret, step-1)
	got, ok = VerifyTOTPStep(secret, prev, now)
	if !ok || got != step-1 {
		t.Fatalf("previous-step code = (%d, %v), want (%d, true)", got, ok, step-1)
	}
}

func TestConsumeTOTPStepRejectsReplay(t *testing.T) {
	gdb, cleanup := newTestDB(t)
	defer cleanup()

	user := db.User{OrganizationID: 1, Username: "replay-user", PasswordHash: "x", Role: db.RoleAdmin}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	step := TOTPStep(time.Now().UTC())

	if ok, err := ConsumeTOTPStep(gdb, user.ID, step); err != nil || !ok {
		t.Fatalf("first use of step: ok=%v err=%v, want ok", ok, err)
	}
	// Replaying the same code (same step) must fail.
	if ok, err := ConsumeTOTPStep(gdb, user.ID, step); err != nil || ok {
		t.Fatalf("replayed step: ok=%v err=%v, want rejection", ok, err)
	}
	// An older step must fail too.
	if ok, err := ConsumeTOTPStep(gdb, user.ID, step-1); err != nil || ok {
		t.Fatalf("older step: ok=%v err=%v, want rejection", ok, err)
	}
	// A newer step is still accepted and advances the stored value.
	if ok, err := ConsumeTOTPStep(gdb, user.ID, step+1); err != nil || !ok {
		t.Fatalf("newer step: ok=%v err=%v, want ok", ok, err)
	}

	var stored db.User
	if err := gdb.First(&stored, user.ID).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if stored.TOTPLastStep != step+1 {
		t.Fatalf("TOTPLastStep = %d, want %d", stored.TOTPLastStep, step+1)
	}
}
