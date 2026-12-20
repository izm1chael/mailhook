package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- TOTP is specified with HMAC-SHA1; not used for collision resistance.
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/izm1chael/mailhook/db"
)

const totpPeriod = 30 * time.Second

func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// TOTPStep returns the RFC 6238 time step containing now.
func TOTPStep(now time.Time) int64 {
	return now.Unix() / int64(totpPeriod.Seconds())
}

// VerifyTOTP reports whether code is valid for secret within the accepted
// ±1 step clock-skew window. Callers that must prevent code replay should use
// VerifyTOTPStep and persist the accepted step with ConsumeTOTPStep.
func VerifyTOTP(secret, code string, now time.Time) bool {
	_, ok := VerifyTOTPStep(secret, code, now)
	return ok
}

// VerifyTOTPStep validates code like VerifyTOTP and returns the matched time
// step so the caller can record it as consumed.
func VerifyTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return 0, false
	}
	current := TOTPStep(now)
	for offset := int64(-1); offset <= 1; offset++ {
		step := current + offset
		if hmac.Equal([]byte(totpCode(secret, step)), []byte(code)) {
			return step, true
		}
	}
	return 0, false
}

// ConsumeTOTPStep atomically records step as the last accepted TOTP step for
// userID. It returns false when the step was already used (or is older than the
// last accepted one), which is exactly the replay case. The compare-and-set is
// done in SQL so two concurrent logins cannot both accept the same code.
func ConsumeTOTPStep(gdb *db.DB, userID uint, step int64) (bool, error) {
	if gdb == nil || userID == 0 {
		return false, errors.New("auth: TOTP replay tracking requires a database and user")
	}
	consumed := false
	err := gdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&db.User{}).
			Where("id = ? AND totp_last_step < ?", userID, step).
			Update("totp_last_step", step)
		if res.Error != nil {
			return res.Error
		}
		consumed = res.RowsAffected > 0
		return nil
	})
	return consumed, err
}

func totpCode(secret string, counter int64) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key) // #nosec G401 -- RFC 6238 compatibility.
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binaryCode%1_000_000)
}

func TOTPURI(issuer, account, secret string) string {
	issuer = strings.ReplaceAll(issuer, " ", "%20")
	account = strings.ReplaceAll(account, " ", "%20")
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&period=30&digits=6", issuer, account, secret, issuer)
}
