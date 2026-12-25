package vault

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSecs = 30
	totpDigits     = 6
)

// ParseOTPAuthInput accepts either a raw Base32 secret or an otpauth://totp/... URI.
// Returns the normalized uppercase Base32 secret (no padding/spaces) plus optional label/issuer hints.
func ParseOTPAuthInput(raw string) (secret, labelHint, userHint string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", "", errors.New("empty TOTP secret")
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", "", fmt.Errorf("invalid otpauth URI: %w", parseErr)
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", "", "", fmt.Errorf("unsupported otpauth type %q (expected totp)", u.Host)
		}
		q := u.Query()
		sec := normalizeBase32(q.Get("secret"))
		if sec == "" {
			return "", "", "", errors.New("otpauth URI missing secret parameter")
		}
		if _, decErr := decodeBase32Secret(sec); decErr != nil {
			return "", "", "", decErr
		}
		issuer := strings.TrimSpace(q.Get("issuer"))
		pathLabel := strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
		if parts := strings.SplitN(pathLabel, ":", 2); len(parts) == 2 {
			if issuer == "" {
				issuer = strings.TrimSpace(parts[0])
			}
			userHint = strings.TrimSpace(parts[1])
		} else if pathLabel != "" {
			userHint = pathLabel
		}
		labelHint = issuer
		return sec, labelHint, userHint, nil
	}

	sec := normalizeBase32(trimmed)
	if _, decErr := decodeBase32Secret(sec); decErr != nil {
		return "", "", "", decErr
	}
	return sec, "", "", nil
}

// GenerateTOTP computes an RFC 6238 SHA-1 6-digit TOTP code and seconds remaining in the 30s step.
func GenerateTOTP(secret string, now time.Time) (code string, remainingSecs int, err error) {
	key, err := decodeBase32Secret(secret)
	if err != nil {
		return "", 0, err
	}
	unix := now.Unix()
	if unix < 0 {
		unix = 0
	}
	counter := uint64(unix / totpPeriodSecs)
	rem := totpPeriodSecs - int(unix%totpPeriodSecs)

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)

	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, binCode%mod), rem, nil
}

func normalizeBase32(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.NewReplacer(" ", "", "-", "", "\t", "", "\n", "", "\r", "", "=", "").Replace(s)
	return s
}

func decodeBase32Secret(raw string) ([]byte, error) {
	clean := normalizeBase32(raw)
	if clean == "" {
		return nil, errors.New("empty base32 secret")
	}
	dec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(dec) == 0 {
		return nil, fmt.Errorf("invalid base32 TOTP secret: %w", err)
	}
	return dec, nil
}
