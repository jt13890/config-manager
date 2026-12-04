// Package oidc signs administrators in through an OpenID Connect provider,
// using the authorization code flow with PKCE. It accepts only ID tokens
// signed with RS256 or ES256.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jt13890/config-manager/internal/server/auth"
)

type Config struct {
	Issuer       string // exactly as the provider states it
	ClientID     string
	ClientSecret string // empty for a public client
	RedirectURL  string // https://<admin address>/api/oidc/callback
	Name         string // shown on the sign-in page
	Scopes       []string
	// UsernameClaim and GroupsClaim name claims in the ID token.
	UsernameClaim, GroupsClaim string
	// Groups lists, per role, the provider groups that grant it.
	Groups map[string][]string
	Client *http.Client // trusts the provider's certificate
}

type Provider struct {
	Config
	mu       sync.Mutex
	meta     *metadata
	metaTime time.Time
	keys     []jwk
	keysTime time.Time
	now      func() time.Time
}

// Identity is what a verified ID token says about the person.
type Identity struct {
	Subject, Username string
	Groups            []string
}

type metadata struct {
	Issuer      string   `json:"issuer"`
	Auth        string   `json:"authorization_endpoint"`
	Token       string   `json:"token_endpoint"`
	JWKS        string   `json:"jwks_uri"`
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

const (
	skew        = time.Minute
	metaLife    = time.Hour
	keyCooldown = time.Minute // between refetches for an unknown key
)

func secure(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("%q is not an https URL", raw)
	}
	return nil
}

// New checks the configuration. It does not contact the provider, so the
// server starts, and local sign-in works, while the provider is down.
func New(c Config) (*Provider, error) {
	if c.ClientID == "" {
		return nil, errors.New("a client ID is required")
	}
	for _, u := range []string{c.Issuer, c.RedirectURL} {
		if err := secure(u); err != nil {
			return nil, err
		}
	}
	mapped := 0
	for role, groups := range c.Groups {
		if !auth.ValidRole(role) {
			return nil, fmt.Errorf("unknown role %q", role)
		}
		mapped += len(groups)
	}
	if mapped == 0 {
		return nil, errors.New("map at least one provider group to a role")
	}
	if c.Name == "" {
		c.Name = "single sign-on"
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid", "profile", "email"}
	}
	if !slices.Contains(c.Scopes, "openid") {
		c.Scopes = append([]string{"openid"}, c.Scopes...)
	}
	if c.UsernameClaim == "" {
		c.UsernameClaim = "preferred_username"
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	base := http.Client{}
	if c.Client != nil {
		base = *c.Client
	}
	base.Timeout = 10 * time.Second
	// A redirect could send the client secret or the code somewhere else.
	base.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }
	c.Client = &base
	return &Provider{Config: c, now: time.Now}, nil
}

// Role is the highest role any of the groups grants, or "".
func (p *Provider) Role(groups []string) string {
	for _, role := range []string{auth.Admin, auth.Operator, auth.ReadOnly} {
		for _, g := range p.Groups[role] {
			if slices.Contains(groups, g) {
				return role
			}
		}
	}
	return ""
}

// Challenge is the PKCE S256 challenge for a verifier.
func Challenge(verifier string) string {
	s := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func (p *Provider) fetch(req *http.Request, v any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		// Only the standard error code: bodies may repeat what was sent.
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e) // not every error body is JSON
		return fmt.Errorf("%s: %s %.60q", req.URL.Path, resp.Status, e.Error)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%s: invalid JSON", req.URL.Path)
	}
	return nil
}

func (p *Provider) get(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	return p.fetch(req, v)
}

func (p *Provider) discover(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.meta != nil && p.now().Sub(p.metaTime) < metaLife {
		return p.meta, nil
	}
	var m metadata
	if err := p.get(ctx, strings.TrimSuffix(p.Issuer, "/")+"/.well-known/openid-configuration", &m); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if m.Issuer != p.Issuer {
		return nil, fmt.Errorf("discovery: the provider calls itself %q, not %q", m.Issuer, p.Issuer)
	}
	for _, u := range []string{m.Auth, m.Token, m.JWKS} {
		if err := secure(u); err != nil {
			return nil, fmt.Errorf("discovery: %w", err)
		}
	}
	p.meta, p.metaTime = &m, p.now()
	return p.meta, nil
}

// AuthURL is where to send the browser.
func (p *Provider) AuthURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	m, err := p.discover(ctx)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(m.Auth)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": p.ClientID, "redirect_uri": p.RedirectURL,
		"scope": strings.Join(p.Scopes, " "), "state": state, "nonce": nonce,
		"code_challenge": Challenge(verifier), "code_challenge_method": "S256"} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Exchange trades an authorization code for a verified identity.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Identity, error) {
	var id Identity
	m, err := p.discover(ctx)
	if err != nil {
		return id, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.RedirectURL}, "code_verifier": {verifier}}
	// client_secret_basic is the default; use the body only if it is all there is.
	post := len(m.AuthMethods) > 0 && !slices.Contains(m.AuthMethods, "client_secret_basic") &&
		slices.Contains(m.AuthMethods, "client_secret_post")
	if p.ClientSecret == "" || post {
		form.Set("client_id", p.ClientID)
		if post {
			form.Set("client_secret", p.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return id, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p.ClientSecret != "" && !post {
		req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(p.ClientSecret))
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := p.fetch(req, &tok); err != nil {
		return id, fmt.Errorf("token request: %w", err)
	}
	return p.verify(ctx, tok.IDToken, nonce)
}

func (p *Provider) key(ctx context.Context, kid, kty string) (jwk, error) {
	m, err := p.discover(ctx)
	if err != nil {
		return jwk{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	find := func() (jwk, bool) {
		var found []jwk
		for _, k := range p.keys {
			if k.Kty == kty && (k.Use == "" || k.Use == "sig") && (kid == "" || k.Kid == kid) {
				found = append(found, k)
			}
		}
		if len(found) != 1 {
			return jwk{}, false
		}
		return found[0], true
	}
	if k, ok := find(); ok && p.now().Sub(p.keysTime) < metaLife {
		return k, nil
	}
	if p.keys == nil || p.now().Sub(p.keysTime) >= keyCooldown {
		var set struct {
			Keys []jwk `json:"keys"`
		}
		if err := p.get(ctx, m.JWKS, &set); err != nil {
			return jwk{}, fmt.Errorf("signing keys: %w", err)
		}
		p.keys, p.keysTime = set.Keys, p.now()
	}
	if k, ok := find(); ok {
		return k, nil
	}
	return jwk{}, errors.New("the provider has no single matching signing key")
}

func number(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("damaged signing key")
	}
	return new(big.Int).SetBytes(b), nil
}

func checkSignature(alg string, k jwk, digest, sig []byte) error {
	switch alg {
	case "RS256":
		n, err1 := number(k.N)
		e, err2 := number(k.E)
		if err := errors.Join(err1, err2); err != nil {
			return err
		}
		if n.BitLen() < 2048 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return errors.New("unacceptable RSA key")
		}
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: n, E: int(e.Int64())}, crypto.SHA256, digest, sig)
	case "ES256":
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err := errors.Join(err1, err2); err != nil || k.Crv != "P-256" || len(x) != 32 || len(y) != 32 || len(sig) != 64 {
			return errors.New("unacceptable EC key or signature")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pub, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("bad signature")
		}
		return nil
	}
	return fmt.Errorf("ID tokens signed with %.20q are not accepted; use RS256 or ES256", alg)
}

// audience is a string or a list of strings.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

func (p *Provider) verify(ctx context.Context, token, nonce string) (Identity, error) {
	var id Identity
	bad := func(format string, a ...any) (Identity, error) {
		return id, fmt.Errorf("ID token: "+format, a...)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return bad("not a signed token")
	}
	decoded := make([][]byte, 3)
	for i, s := range parts {
		var err error
		if decoded[i], err = base64.RawURLEncoding.DecodeString(s); err != nil {
			return bad("not base64url")
		}
	}
	var head struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(decoded[0], &head); err != nil || head.Crit != nil {
		return bad("unsupported header")
	}
	kty := map[string]string{"RS256": "RSA", "ES256": "EC"}[head.Alg]
	if kty == "" {
		return bad("signed with %.20q; only RS256 and ES256 are accepted", head.Alg)
	}
	k, err := p.key(ctx, head.Kid, kty)
	if err != nil {
		return bad("%w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := checkSignature(head.Alg, k, digest[:], decoded[2]); err != nil {
		return bad("%w", err)
	}
	var c struct {
		Iss   string   `json:"iss"`
		Sub   string   `json:"sub"`
		Aud   audience `json:"aud"`
		Azp   string   `json:"azp"`
		Exp   float64  `json:"exp"`
		Iat   float64  `json:"iat"`
		Nbf   float64  `json:"nbf"`
		Nonce string   `json:"nonce"`
	}
	var all map[string]any
	if err := errors.Join(json.Unmarshal(decoded[1], &c), json.Unmarshal(decoded[1], &all)); err != nil {
		return bad("unreadable claims")
	}
	now := p.now()
	at := func(f float64) time.Time { return time.Unix(int64(f), 0) }
	switch {
	case c.Iss != p.Issuer:
		return bad("wrong issuer")
	case !slices.Contains(c.Aud, p.ClientID):
		return bad("issued for another client")
	case (len(c.Aud) > 1 || c.Azp != "") && c.Azp != p.ClientID:
		return bad("authorized party is another client")
	case c.Exp == 0 || !now.Before(at(c.Exp).Add(skew)):
		return bad("expired")
	case c.Iat == 0 || at(c.Iat).After(now.Add(skew)):
		return bad("issued in the future, or without an issue time")
	case c.Nbf != 0 && at(c.Nbf).After(now.Add(skew)):
		return bad("not yet valid")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return bad("wrong nonce")
	case c.Sub == "":
		return bad("no subject")
	}
	id.Subject = c.Sub
	id.Username, _ = all[p.UsernameClaim].(string)
	switch g := all[p.GroupsClaim].(type) {
	case string:
		id.Groups = []string{g}
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok {
				id.Groups = append(id.Groups, s)
			}
		}
	}
	return id, nil
}
