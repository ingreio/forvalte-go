// Package forvalte is a zero-dependency Go client for the Forvalte billing API.
package forvalte

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client calls the Forvalte API with a server key (fvt_sec_...) or, together
// with WithUserToken, an app's publishable key (fvt_pub_...).
type Client struct {
	baseURL, apiKey, userToken string
	http                       *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithUserToken sends X-Forvalte-User-Token so a publishable key acts for one signed-in user.
func WithUserToken(jwt string) Option { return func(c *Client) { c.userToken = jwt } }

// WithHTTPClient replaces the default HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.http = h } }

// WithTimeout sets the HTTP client timeout (applied after WithHTTPClient).
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { h := *c.http; h.Timeout = d; c.http = &h }
}

// NewClient returns a Client for baseURL authenticated with apiKey.
func NewClient(baseURL, apiKey string, opts ...Option) *Client {
	c := &Client{baseURL: strings.TrimRight(baseURL, "/"), apiKey: apiKey, http: &http.Client{Timeout: 30 * time.Second}}
	for _, o := range opts {
		o(c)
	}
	return c
}

// APIError is a structured Forvalte refusal. Status 0 means a network failure.
type APIError struct {
	Status     int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RequestID  string `json:"requestId"`
	NextAction string `json:"nextAction,omitempty"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("forvalte: %d %s: %s", e.Status, e.Code, e.Message)
}

// Retryable reports whether the same request may be repeated later.
func (e *APIError) Retryable() bool {
	return e.Status == 0 || e.Status == 503 || e.NextAction == "retry"
}

type Link struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
}

type Offering struct {
	ID           string   `json:"id"`
	Active       bool     `json:"active"`
	Plan         string   `json:"plan"`
	Interval     string   `json:"interval"`
	TrialDays    int      `json:"trialDays"`
	Entitlements []string `json:"entitlements"`
	UnitPrice    *int64   `json:"unitPrice,omitempty"`
	Currency     string   `json:"currency,omitempty"`
}

type Entitlement struct {
	Plan          string            `json:"plan"`
	Status        string            `json:"status"`
	Grants        map[string]any    `json:"grants"`
	Capacity      int               `json:"capacity"`
	EndsAt        *time.Time        `json:"endsAt"`
	AccessUntil   *time.Time        `json:"accessUntil"`
	TrialEligible bool              `json:"trialEligible"`
	NextActions   []string          `json:"nextActions"`
	Subscriptions []json.RawMessage `json:"subscriptions"`
}

// CheckoutRequest starts Stripe, PayPal, Polar, Paddle or Square Checkout. IdempotencyKey is generated when empty;
// set it to retry the same logical write.
type CheckoutRequest struct {
	OfferingID     string `json:"offeringId"`
	Quantity       int    `json:"quantity,omitempty"`
	Email          string `json:"email,omitempty"`
	Provider       string `json:"provider,omitempty"`
	IdempotencyKey string `json:"-"`
}

// Evidence is a store's signed one-time purchase: Provider "apple" with
// SignedTransaction, or "google" with PurchaseToken.
type Evidence struct {
	Provider          string `json:"provider"`
	SignedTransaction string `json:"signedTransaction,omitempty"`
	PurchaseToken     string `json:"purchaseToken,omitempty"`
}

type ExchangeLicenseRequest struct {
	Evidence Evidence `json:"evidence"`
	Label    string   `json:"label,omitempty"`
}

type IssuedLicense struct {
	ID         string     `json:"id,omitempty"`
	License    string     `json:"license"`
	LicenseKey string     `json:"licenseKey,omitempty"`
	KeyID      string     `json:"keyId"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
}

// LicenseChanges contains the fields to update. An empty ExpiresAt sets a perpetual license.
type LicenseChanges struct {
	ExpiresAt *string `json:"expiresAt,omitempty"`
	Capacity  *int64  `json:"capacity,omitempty"`
	Label     *string `json:"label,omitempty"`
}

type IssueDirectLicenseRequest struct {
	PlanID         string `json:"planId"`
	CustomerID     string `json:"customerId,omitempty"`
	IdempotencyKey string `json:"-"`
	LicenseChanges
}

type RevokedLicense struct {
	ID      string `json:"id"`
	Revoked bool   `json:"revoked"`
}

// IdentifyRequest updates optional customer metadata. Nil fields preserve the
// stored value; pointers to "" clear it.
type IdentifyRequest struct {
	Name  *string `json:"name,omitempty"`
	Email *string `json:"email,omitempty"`
}

// IdentifiedCustomer is returned by Identify.
type IdentifiedCustomer struct {
	ID string `json:"id"`
}

// Offerings lists the offerings of the app that owns the API key.
func (c *Client) Offerings(ctx context.Context) ([]Offering, error) {
	out, err := call[struct{ Offerings []Offering }](ctx, c, http.MethodGet, "/v1/offerings", nil, "", true)
	if err != nil {
		return nil, err
	}
	return out.Offerings, nil
}

// Identify registers or updates optional metadata for customerID without an Idempotency-Key.
func (c *Client) Identify(ctx context.Context, customerID string, req IdentifyRequest) (*IdentifiedCustomer, error) {
	return call[IdentifiedCustomer](ctx, c, http.MethodPut, customerPath(customerID, ""), req, "", true)
}

// CreateCheckout returns a Stripe, PayPal, Polar, Paddle or Square Checkout link for customerID.
func (c *Client) CreateCheckout(ctx context.Context, customerID string, req CheckoutRequest) (*Link, error) {
	return call[Link](ctx, c, http.MethodPost, customerPath(customerID, "/checkout"), req, req.IdempotencyKey, true)
}

// CreatePortal returns a Stripe billing portal link for customerID.
func (c *Client) CreatePortal(ctx context.Context, customerID string) (*Link, error) {
	return call[Link](ctx, c, http.MethodPost, customerPath(customerID, "/portal"), struct{}{}, "", true)
}

// GetEntitlement reads the derived access view for customerID.
func (c *Client) GetEntitlement(ctx context.Context, customerID string) (*Entitlement, error) {
	return call[Entitlement](ctx, c, http.MethodGet, customerPath(customerID, "/entitlement"), nil, "", true)
}

// ExchangeLicense trades a store one-time purchase for a signed license. Public: no API key is sent.
func (c *Client) ExchangeLicense(ctx context.Context, app string, req ExchangeLicenseRequest) (*IssuedLicense, error) {
	return call[IssuedLicense](ctx, c, http.MethodPost, "/v1/apps/"+url.PathEscape(app)+"/licenses/exchange", req, "", false)
}

func (c *Client) IssueDirectLicense(ctx context.Context, req IssueDirectLicenseRequest) (*IssuedLicense, error) {
	return call[IssuedLicense](ctx, c, http.MethodPost, "/v1/licenses", req, req.IdempotencyKey, true)
}

func (c *Client) ExtendLicense(ctx context.Context, id string, changes LicenseChanges) (*IssuedLicense, error) {
	return call[IssuedLicense](ctx, c, http.MethodPatch, "/v1/licenses/"+url.PathEscape(id), changes, "", true)
}

func (c *Client) RevokeLicense(ctx context.Context, id string) (*RevokedLicense, error) {
	return call[RevokedLicense](ctx, c, http.MethodDelete, "/v1/licenses/"+url.PathEscape(id), nil, "", true)
}

func customerPath(id, suffix string) string { return "/v1/customers/" + url.PathEscape(id) + suffix }

func call[T any](ctx context.Context, c *Client, method, path string, body any, idem string, auth bool) (*T, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body) // request types are plain structs and always marshal
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
		if c.userToken != "" {
			req.Header.Set("X-Forvalte-User-Token", c.userToken)
		}
		if method != http.MethodGet && (method != http.MethodPut || idem != "") { // non-PUT authenticated writes carry an Idempotency-Key
			if idem == "" {
				b := make([]byte, 16)
				_, _ = rand.Read(b)
				idem = hex.EncodeToString(b)
			}
			req.Header.Set("Idempotency-Key", idem)
		}
	}
	resp, err := c.http.Do(req)
	var data []byte
	if err == nil {
		data, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
	}
	if err != nil {
		return nil, &APIError{Code: "network_error", Message: err.Error(), NextAction: "retry"}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		out := new(T)
		return out, json.Unmarshal(data, out)
	}
	var env struct{ Error *APIError }
	e := &APIError{Code: fmt.Sprintf("http_%d", resp.StatusCode), Message: strings.TrimSpace(string(data))}
	if json.Unmarshal(data, &env) == nil && env.Error != nil && env.Error.Code != "" {
		e = env.Error
	}
	e.Status = resp.StatusCode
	if e.RequestID == "" {
		e.RequestID = resp.Header.Get("X-Request-Id")
	}
	return nil, e
}
