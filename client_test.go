package forvalte

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type seen struct {
	method, path, auth, user, idem, body string
}

func server(t *testing.T, status int, resp string, got *seen) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = seen{r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), r.Header.Get("X-Forvalte-User-Token"), r.Header.Get("Idempotency-Key"), string(b)}
		w.Header().Set("X-Request-Id", "req_hdr")
		w.WriteHeader(status)
		io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.URL+"/", "fvt_pub_test", WithUserToken("user.jwt"), WithHTTPClient(srv.Client()))
}

func TestClientMethods(t *testing.T) {
	ctx := context.Background()
	var got seen

	c := server(t, 200, `{"offerings":[{"id":"team_monthly","plan":"team","interval":"month","trialDays":7}]}`, &got)
	offs, err := c.Offerings(ctx)
	if err != nil || len(offs) != 1 || offs[0].ID != "team_monthly" || offs[0].TrialDays != 7 {
		t.Fatalf("offerings: %+v %v", offs, err)
	}
	if got.method != "GET" || got.path != "/v1/offerings" || got.auth != "Bearer fvt_pub_test" || got.user != "user.jwt" {
		t.Fatalf("offerings request: %+v", got)
	}

	c = server(t, 200, `{"provider":"stripe","url":"https://checkout.example.test/x"}`, &got)
	link, err := c.CreateCheckout(ctx, "cust/1", CheckoutRequest{OfferingID: "team_monthly", Quantity: 3, IdempotencyKey: "k1"})
	if err != nil || link.Provider != "stripe" {
		t.Fatalf("checkout: %+v %v", link, err)
	}
	if got.method != "POST" || got.path != "/v1/customers/cust%2F1/checkout" || got.idem != "k1" || got.body != `{"offeringId":"team_monthly","quantity":3}` {
		t.Fatalf("checkout request: %+v", got)
	}

	c = server(t, 200, `{"provider":"paypal","url":"https://paypal.example.test/checkout"}`, &got)
	ppLink, err := c.CreateCheckout(ctx, "cust/1", CheckoutRequest{OfferingID: "team_monthly", Quantity: 2, Provider: "paypal", IdempotencyKey: "k2"})
	if err != nil || ppLink.Provider != "paypal" {
		t.Fatalf("paypal checkout: %+v %v", ppLink, err)
	}
	if got.body != `{"offeringId":"team_monthly","quantity":2,"provider":"paypal"}` {
		t.Fatalf("paypal checkout request: %+v", got)
	}

	for _, p := range []string{"polar", "paddle", "square"} {
		c = server(t, 200, `{"provider":"`+p+`","url":"https://`+p+`.example.test/checkout"}`, &got)
		l, err := c.CreateCheckout(ctx, "cust/1", CheckoutRequest{OfferingID: "team_monthly", Quantity: 2, Provider: p, IdempotencyKey: "k-" + p})
		if err != nil || l.Provider != p || got.body != `{"offeringId":"team_monthly","quantity":2,"provider":"`+p+`"}` {
			t.Fatalf("%s checkout: %+v %v %+v", p, l, err, got)
		}
	}

	c = server(t, 200, `{"provider":"stripe","url":"https://portal.example.test/x"}`, &got)
	if _, err := c.CreatePortal(ctx, "cust1"); err != nil {
		t.Fatal(err)
	}
	if got.path != "/v1/customers/cust1/portal" || got.body != `{}` || len(got.idem) != 32 {
		t.Fatalf("portal request: %+v", got)
	}

	c = server(t, 200, `{"plan":"team","status":"active","capacity":4,"grants":{"sync":true},"accessUntil":"2027-01-01T00:00:00Z"}`, &got)
	ent, err := c.GetEntitlement(ctx, "cust1")
	if err != nil || ent.Status != "active" || ent.Capacity != 4 || ent.AccessUntil == nil || ent.EndsAt != nil {
		t.Fatalf("entitlement: %+v %v", ent, err)
	}
	if got.method != "GET" || got.path != "/v1/customers/cust1/entitlement" || got.idem != "" {
		t.Fatalf("entitlement request: %+v", got)
	}

	c = server(t, 200, `{"license":"a.b.c","licenseKey":"lk_x","keyId":"k1"}`, &got)
	lic, err := c.ExchangeLicense(ctx, "my-app", ExchangeLicenseRequest{Evidence: Evidence{Provider: "google", PurchaseToken: "tok"}})
	if err != nil || lic.LicenseKey != "lk_x" || lic.ExpiresAt != nil {
		t.Fatalf("exchange: %+v %v", lic, err)
	}
	if got.path != "/v1/apps/my-app/licenses/exchange" || got.auth != "" || got.user != "" || got.body != `{"evidence":{"provider":"google","purchaseToken":"tok"}}` {
		t.Fatalf("exchange request: %+v", got)
	}
}

func TestSecretKeyWithoutUserToken(t *testing.T) {
	var got seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.auth, got.user = r.Header.Get("Authorization"), r.Header.Get("X-Forvalte-User-Token")
		io.WriteString(w, `{"offerings":[]}`)
	}))
	defer srv.Close()
	if _, err := NewClient(srv.URL, "fvt_sec_test", WithTimeout(5e9)).Offerings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer fvt_sec_test" || got.user != "" {
		t.Fatalf("headers: %+v", got)
	}
}

func TestDirectLicenseMethods(t *testing.T) {
	ctx := context.Background()
	var got seen
	check := func(method, path, body string) {
		t.Helper()
		if got.method != method || got.path != path || got.body != body || got.auth != "Bearer server-key" {
			t.Fatalf("incorrect %s license request", method)
		}
	}
	client := func(response string) *Client {
		c := server(t, 200, response, &got)
		c.apiKey, c.userToken = "server-key", ""
		return c
	}
	expiry, capacity := "2030-01-01T00:00:00Z", int64(3)
	c := client(`{"id":"lic/1","license":"fixture","licenseKey":"fixture-key","keyId":"k1","expiresAt":"2030-01-01T00:00:00Z"}`)
	issued, err := c.IssueDirectLicense(ctx, IssueDirectLicenseRequest{
		PlanID: "pro", CustomerID: "buyer", IdempotencyKey: "retry-key",
		LicenseChanges: LicenseChanges{ExpiresAt: &expiry, Capacity: &capacity},
	})
	if err != nil || issued.ID != "lic/1" || issued.ExpiresAt == nil || got.idem != "retry-key" {
		t.Fatal("direct issuance did not carry the retry key or decode the license")
	}
	check("POST", "/v1/licenses", `{"planId":"pro","customerId":"buyer","expiresAt":"2030-01-01T00:00:00Z","capacity":3}`)

	c = client(`{"id":"lic/1","license":"fixture","keyId":"k1"}`)
	expiry = ""
	extended, err := c.ExtendLicense(ctx, issued.ID, LicenseChanges{ExpiresAt: &expiry})
	if err != nil || extended.ID != issued.ID || extended.LicenseKey != "" || extended.ExpiresAt != nil {
		t.Fatal("incorrect extended license response")
	}
	check("PATCH", "/v1/licenses/lic%2F1", `{"expiresAt":""}`)

	c = client(`{"id":"lic/1","revoked":true}`)
	revoked, err := c.RevokeLicense(ctx, issued.ID)
	if err != nil || revoked.ID != issued.ID || !revoked.Revoked {
		t.Fatal("incorrect revoke response")
	}
	check("DELETE", "/v1/licenses/lic%2F1", "")
}

func TestIdentify(t *testing.T) {
	ctx := context.Background()
	var got seen

	c := server(t, 200, `{"id":"cust/1"}`, &got)
	c.apiKey, c.userToken = "fvt_sec_test", ""
	res, err := c.Identify(ctx, "cust/1", IdentifyRequest{})
	if err != nil || res.ID != "cust/1" {
		t.Fatalf("identify empty: %+v %v", res, err)
	}
	if got.method != "PUT" || got.path != "/v1/customers/cust%2F1" || got.auth != "Bearer fvt_sec_test" || got.user != "" || got.idem != "" || got.body != `{}` {
		t.Fatalf("identify empty request: %+v", got)
	}

	name, empty, email := "Ada", "", "ada@example.test"
	c = server(t, 200, `{"id":"cust/1"}`, &got)
	if _, err := c.Identify(ctx, "cust/1", IdentifyRequest{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if got.auth != "Bearer fvt_pub_test" || got.user != "user.jwt" || got.idem != "" || got.body != `{"name":"Ada"}` {
		t.Fatalf("identify name request: %+v", got)
	}

	if _, err := c.Identify(ctx, "cust/1", IdentifyRequest{Name: &empty, Email: &email}); err != nil {
		t.Fatal(err)
	}
	if got.body != `{"name":"","email":"ada@example.test"}` || got.idem != "" {
		t.Fatalf("identify clear request: %+v", got)
	}
}

func TestAPIErrors(t *testing.T) {
	var got seen
	cases := []struct {
		status          int
		body            string
		code, req, next string
		retry           bool
	}{
		{409, `{"error":{"code":"already_subscribed","message":"m","requestId":"req_1","nextAction":"change_capacity"}}`, "already_subscribed", "req_1", "change_capacity", false},
		{503, `{"error":{"code":"provider_unavailable","message":"m","requestId":"req_2","nextAction":"retry"}}`, "provider_unavailable", "req_2", "retry", true},
		{503, `upstream down`, "http_503", "req_hdr", "", true},
		{401, ``, "http_401", "req_hdr", "", false},
	}
	for _, tc := range cases {
		c := server(t, tc.status, tc.body, &got)
		_, err := c.GetEntitlement(context.Background(), "c")
		var e *APIError
		if !errors.As(err, &e) || e.Status != tc.status || e.Code != tc.code || e.RequestID != tc.req || e.NextAction != tc.next || e.Retryable() != tc.retry {
			b, _ := json.Marshal(e)
			t.Fatalf("%d %q: %s %v", tc.status, tc.body, b, err)
		}
	}
	_, err := NewClient("http://127.0.0.1:1", "k").Offerings(context.Background())
	var e *APIError
	if !errors.As(err, &e) || e.Status != 0 || !e.Retryable() {
		t.Fatalf("network error: %v", err)
	}
}
