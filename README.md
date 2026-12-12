# forvalte-go

Zero-dependency (stdlib only) Go client for the Forvalte billing API.

## Install

```sh
go get github.com/ingreio/forvalte-go@v1.1.0
```

Go modules are git-native; no registry is involved.

```go
import forvalte "github.com/ingreio/forvalte-go"

// Server key, or a publishable key acting for one signed-in user:
c := forvalte.NewClient("https://api.forvalte.com", "fvt_sec_...")
u := forvalte.NewClient(base, "fvt_pub_...", forvalte.WithUserToken(userJWT), forvalte.WithTimeout(10*time.Second))

offerings, err := c.Offerings(ctx)
name, email := "Ada Lovelace", "ada@example.com"
customer, err := c.Identify(ctx, customerID, forvalte.IdentifyRequest{Name: &name, Email: &email})
link, err := c.CreateCheckout(ctx, customerID, forvalte.CheckoutRequest{OfferingID: "team_monthly", Quantity: 3})
portal, err := c.CreatePortal(ctx, customerID)
ent, err := c.GetEntitlement(ctx, customerID)
lic, err := c.ExchangeLicense(ctx, "my-app", forvalte.ExchangeLicenseRequest{
	Evidence: forvalte.Evidence{Provider: "google", PurchaseToken: token},
})
```

The app is the one the API key belongs to; only the public license routes take
an app ID. `Identify` calls `PUT /v1/customers/{customerId}` with no
`Idempotency-Key` required: `nil` fields preserve existing metadata and a
pointer to `""` clears a field. Other writes send an `Idempotency-Key`: a
random one, or `CheckoutRequest.IdempotencyKey` when you set it to retry the
same checkout.

Refusals are `*forvalte.APIError` with `Status`, `Code`, `Message`, `RequestID`
and `NextAction`. `Retryable()` is true for network errors, 503 and
`nextAction: "retry"`. A 503 never means access is inactive.

## Offline license verification

```go
claims, err := forvalte.VerifyLicense(token, publicKeyBase64URL, time.Now())
if err == nil && claims.App != "my-app" { /* reject: license is for another app */ }
```

Checks `alg` EdDSA, `typ` forvalte-license+jwt, the Ed25519 signature, `iss`
forvalte and `exp` when present. Get the public key from
`GET /v1/apps/{app}/license-keys` and pick it by the token's `kid`. **Check
`claims.App` yourself.**

## Webhooks

```go
body, _ := io.ReadAll(r.Body)
err := forvalte.VerifyWebhook(r.Header.Get("Forvalte-Signature"), body, secret, time.Now(), 0)
```

Verifies `t=<unix>,v1=<hex hmac-sha256(secret, t + "." + body)>` in constant
time, accepts any matching `v1` (secret rotation), and rejects timestamps more
than the tolerance (default 300s) in the past or future.

## Tests

```sh
go test -race ./...   # includes testdata/license-vectors.json conformance
```
