package forvalte

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

var (
	ErrMalformedLicense = errors.New("forvalte: malformed license")
	ErrInvalidHeader    = errors.New("forvalte: license is not an EdDSA forvalte-license+jwt")
	ErrInvalidPublicKey = errors.New("forvalte: invalid public key")
	ErrInvalidSignature = errors.New("forvalte: invalid license signature")
	ErrInvalidIssuer    = errors.New("forvalte: invalid license issuer")
	ErrLicenseExpired   = errors.New("forvalte: license expired")

	ErrMalformedWebhook = errors.New("forvalte: malformed webhook signature header")
	ErrWebhookTimestamp = errors.New("forvalte: webhook timestamp outside tolerance")
	ErrWebhookSignature = errors.New("forvalte: webhook signature mismatch")
)

// LicenseClaims are the verified claims of a Forvalte license.
type LicenseClaims struct {
	Iss          string   `json:"iss"`
	App          string   `json:"app"`
	JTI          string   `json:"jti"`
	Plan         string   `json:"plan"`
	Entitlements []string `json:"entitlements"`
	Capacity     *int     `json:"capacity,omitempty"`
	Label        string   `json:"label,omitempty"`
	IAT          int64    `json:"iat"`
	Exp          *int64   `json:"exp,omitempty"`
}

// VerifyLicense checks an Ed25519 license token offline against one public key
// (base64url, as served by /v1/apps/{app}/license-keys). Callers must also
// check claims.App is their own app.
func VerifyLicense(token, publicKeyBase64URL string, now time.Time) (*LicenseClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrMalformedLicense
	}
	var hdr struct{ Alg, Typ string }
	if err := decodeJSON(parts[0], &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "EdDSA" || hdr.Typ != "forvalte-license+jwt" {
		return nil, ErrInvalidHeader
	}
	pub, err := base64.RawURLEncoding.DecodeString(publicKeyBase64URL)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2]) // a bad signature fails Verify
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrInvalidSignature
	}
	var c LicenseClaims
	if err := decodeJSON(parts[1], &c); err != nil {
		return nil, err
	}
	if c.Iss != "forvalte" {
		return nil, ErrInvalidIssuer
	}
	if c.Exp != nil && now.Unix() >= *c.Exp {
		return nil, ErrLicenseExpired
	}
	return &c, nil
}

func decodeJSON(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil || json.Unmarshal(b, v) != nil {
		return ErrMalformedLicense
	}
	return nil
}

// VerifyWebhook checks a Forvalte-Signature header ("t=<unix>,v1=<hex>[,v1=<hex>]")
// over the raw body. tolerance 0 means 300 seconds.
func VerifyWebhook(header string, body []byte, secret string, now time.Time, tolerance time.Duration) error {
	if tolerance == 0 {
		tolerance = 300 * time.Second
	}
	stamp, sigs := "", [][]byte(nil)
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if s, err := hex.DecodeString(v); k == "v1" && err == nil {
			sigs = append(sigs, s)
		} else if k == "t" {
			stamp = v
		}
	}
	ts, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil || len(sigs) == 0 {
		return ErrMalformedWebhook
	}
	if d := now.Sub(time.Unix(ts, 0)); d > tolerance || d < -tolerance {
		return ErrWebhookTimestamp
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(append([]byte(stamp+"."), body...))
	want := mac.Sum(nil)
	for _, s := range sigs {
		if hmac.Equal(s, want) {
			return nil
		}
	}
	return ErrWebhookSignature
}
