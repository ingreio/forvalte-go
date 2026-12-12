package forvalte

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestLicenseVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/license-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PublicKey        string `json:"publicKey"`
		VerificationTime int64  `json:"verificationTime"`
		Cases            []struct {
			Name, License string
			Valid         bool
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 4 {
		t.Fatalf("want 4 cases, got %d", len(v.Cases))
	}
	now := time.Unix(v.VerificationTime, 0)
	want := map[string]error{"tampered": ErrInvalidSignature, "expired": ErrLicenseExpired}
	for _, tc := range v.Cases {
		c, err := VerifyLicense(tc.License, v.PublicKey, now)
		if tc.Valid != (err == nil) {
			t.Fatalf("%s: valid=%v err=%v", tc.Name, tc.Valid, err)
		}
		if w := want[tc.Name]; w != nil && !errors.Is(err, w) {
			t.Fatalf("%s: got %v want %v", tc.Name, err, w)
		}
		if tc.Valid && (c.Iss != "forvalte" || c.App != "vector-app" || len(c.Entitlements) == 0) {
			t.Fatalf("%s: claims %+v", tc.Name, c)
		}
	}
	if _, err := VerifyLicense("a.b", v.PublicKey, now); !errors.Is(err, ErrMalformedLicense) {
		t.Fatalf("malformed: %v", err)
	}
	if _, err := VerifyLicense(v.Cases[0].License, "short", now); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("bad key: %v", err)
	}
}

func sign(secret, stamp string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(stamp + "."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func TestVerifyWebhook(t *testing.T) {
	now := time.Unix(1796572800, 0)
	body := []byte(`{"type":"entitlement.updated"}`)
	st := strconv.FormatInt(now.Unix(), 10)
	good := "t=" + st + ",v1=" + sign("whsec", st, body)
	old := strconv.FormatInt(now.Add(-301*time.Second).Unix(), 10)
	future := strconv.FormatInt(now.Add(301*time.Second).Unix(), 10)
	cases := []struct {
		name, header, secret string
		body                 []byte
		want                 error
	}{
		{"valid", good, "whsec", body, nil},
		{"rotated", "t=" + st + ",v1=" + sign("old", st, body) + ",v1=" + sign("whsec", st, body), "whsec", body, nil},
		{"tampered", good, "whsec", []byte(`{"type":"x"}`), ErrWebhookSignature},
		{"wrong secret", good, "other", body, ErrWebhookSignature},
		{"expired", "t=" + old + ",v1=" + sign("whsec", old, body), "whsec", body, ErrWebhookTimestamp},
		{"future", "t=" + future + ",v1=" + sign("whsec", future, body), "whsec", body, ErrWebhookTimestamp},
		{"empty", "", "whsec", body, ErrMalformedWebhook},
		{"no v1", "t=" + st, "whsec", body, ErrMalformedWebhook},
		{"no t", "v1=" + sign("whsec", st, body), "whsec", body, ErrMalformedWebhook},
		{"bad t", "t=abc,v1=00", "whsec", body, ErrMalformedWebhook},
		{"bad hex", "t=" + st + ",v1=zz", "whsec", body, ErrMalformedWebhook},
		{"no equals", "t=" + st + ",garbage", "whsec", body, ErrMalformedWebhook},
	}
	for _, tc := range cases {
		if err := VerifyWebhook(tc.header, tc.body, tc.secret, now, 0); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, err, tc.want)
		}
	}
	if err := VerifyWebhook("t="+old+",v1="+sign("whsec", old, body), body, "whsec", now, time.Hour); err != nil {
		t.Errorf("custom tolerance: %v", err)
	}
}
