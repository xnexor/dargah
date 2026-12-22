// Package acme is a minimal ACME v2 (RFC 8555) client built only on
// the Go standard library: ES256 JWS signing, account creation, orders,
// dns-01 and http-01 challenges (via a Solver), finalization and
// certificate download. It deliberately implements just what Dargah
// needs — single-domain orders, no revocation, no ARI.
package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	StagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
)

// Solver presents a challenge proof and cleans it up. Present is
// called before the challenge is triggered; Cleanup always runs.
type Solver interface {
	// Type is "dns-01" or "http-01".
	Type() string
	Present(domain, token, keyAuthorization string) error
	Cleanup(domain, token, keyAuthorization string) error
}

// Client is an ACME client bound to one directory and account key.
type Client struct {
	DirectoryURL string
	Email        string
	AccountKey   *ecdsa.PrivateKey
	HTTPClient   *http.Client
	// PollInterval and Timeout bound order/authz polling.
	PollInterval time.Duration
	Timeout      time.Duration

	directory  *directory
	nonce      string
	accountURL string
}

type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
}

// NewClient builds a client. caFile, when set, adds a PEM CA to trust
// (for local test servers such as Pebble).
func NewClient(directoryURL, email string, accountKey *ecdsa.PrivateKey, caFile string) (*Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read ACME CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("ACME CA file %s contains no certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		DirectoryURL: directoryURL,
		Email:        email,
		AccountKey:   accountKey,
		HTTPClient:   &http.Client{Transport: transport, Timeout: 60 * time.Second},
		PollInterval: 2 * time.Second,
		Timeout:      5 * time.Minute,
	}, nil
}

// LoadOrCreateAccountKey reads an ECDSA P-256 key from path (PEM),
// creating it with mode 0600 when absent.
func LoadOrCreateAccountKey(path string) (*ecdsa.PrivateKey, error) {
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		// Never silently use an account key others can read.
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("account key %s has mode %o and cannot be tightened: %w", path, info.Mode().Perm(), err)
		}
	}
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("account key %s is not PEM", path)
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			// Try PKCS#8.
			parsed, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err2 != nil {
				return nil, fmt.Errorf("parse account key %s: %w", path, err)
			}
			ec, ok := parsed.(*ecdsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("account key %s is not ECDSA", path)
			}
			return ec, nil
		}
		return key, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// --- JWS ------------------------------------------------------------------

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// jwk returns the public JWK for the account key.
func (c *Client) jwk() map[string]string {
	pub := c.AccountKey.PublicKey
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   b64(pub.X.FillBytes(make([]byte, 32))),
		"y":   b64(pub.Y.FillBytes(make([]byte, 32))),
	}
}

// thumbprint is the RFC 7638 JWK thumbprint used in key authorizations.
func (c *Client) thumbprint() string {
	// Required members in lexicographic order, no whitespace.
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`,
		c.jwk()["x"], c.jwk()["y"])
	sum := sha256.Sum256([]byte(canonical))
	return b64(sum[:])
}

// KeyAuthorization is token + "." + thumbprint.
func (c *Client) KeyAuthorization(token string) string {
	return token + "." + c.thumbprint()
}

// DNSTXTValue is the dns-01 TXT record content for a key authorization.
func DNSTXTValue(keyAuthorization string) string {
	sum := sha256.Sum256([]byte(keyAuthorization))
	return b64(sum[:])
}

// signJWS produces a flattened JWS JSON serialization. payload may be
// nil for POST-as-GET (empty payload).
func (c *Client) signJWS(url string, payload []byte, useJWK bool) ([]byte, error) {
	protected := map[string]any{
		"alg":   "ES256",
		"nonce": c.nonce,
		"url":   url,
	}
	if useJWK {
		protected["jwk"] = c.jwk()
	} else {
		protected["kid"] = c.accountURL
	}
	protectedJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	payloadB64 := ""
	if payload != nil {
		payloadB64 = b64(payload)
	}
	signingInput := b64(protectedJSON) + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.AccountKey, digest[:])
	if err != nil {
		return nil, err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	body := map[string]string{
		"protected": b64(protectedJSON),
		"payload":   payloadB64,
		"signature": b64(signature),
	}
	return json.Marshal(body)
}

// --- HTTP plumbing ----------------------------------------------------------

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (p *problem) Error() string {
	if p.Detail != "" {
		return fmt.Sprintf("ACME error %s: %s", p.Type, p.Detail)
	}
	return fmt.Sprintf("ACME error %s (status %d)", p.Type, p.Status)
}

func (c *Client) fetchDirectory() error {
	if c.directory != nil {
		return nil
	}
	resp, err := c.HTTPClient.Get(c.DirectoryURL)
	if err != nil {
		return fmt.Errorf("fetch ACME directory: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch ACME directory: status %d", resp.StatusCode)
	}
	var dir directory
	if err := json.NewDecoder(resp.Body).Decode(&dir); err != nil {
		return fmt.Errorf("parse ACME directory: %w", err)
	}
	c.directory = &dir
	return c.fetchNonce()
}

func (c *Client) fetchNonce() error {
	resp, err := c.HTTPClient.Head(c.directory.NewNonce)
	if err != nil {
		return fmt.Errorf("fetch ACME nonce: %w", err)
	}
	resp.Body.Close()
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return fmt.Errorf("ACME server returned no replay nonce")
	}
	c.nonce = nonce
	return nil
}

// post sends a signed POST, retrying once on a badNonce error.
func (c *Client) post(url string, payload any, useJWK bool) (int, http.Header, []byte, error) {
	var payloadBytes []byte
	if payload != nil {
		var err error
		payloadBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		body, err := c.signJWS(url, payloadBytes, useJWK)
		if err != nil {
			return 0, nil, nil, err
		}
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if nonce := resp.Header.Get("Replay-Nonce"); nonce != "" {
			c.nonce = nonce
		}
		if resp.StatusCode >= 400 {
			var prob problem
			if err := json.Unmarshal(respBody, &prob); err == nil && prob.Type != "" {
				if strings.HasSuffix(prob.Type, ":badNonce") && attempt == 0 {
					if err := c.fetchNonce(); err != nil {
						return 0, nil, nil, err
					}
					continue
				}
				return resp.StatusCode, resp.Header, respBody, &prob
			}
			return resp.StatusCode, resp.Header, respBody,
				fmt.Errorf("ACME POST %s: status %d: %s", url, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		return resp.StatusCode, resp.Header, respBody, nil
	}
	return 0, nil, nil, fmt.Errorf("ACME POST %s: repeated badNonce", url)
}

// --- account, order, challenge ---------------------------------------------

func (c *Client) ensureAccount() error {
	if c.accountURL != "" {
		return nil
	}
	if err := c.fetchDirectory(); err != nil {
		return err
	}
	payload := map[string]any{"termsOfServiceAgreed": true}
	if c.Email != "" {
		payload["contact"] = []string{"mailto:" + c.Email}
	}
	_, header, _, err := c.post(c.directory.NewAccount, payload, true)
	if err != nil {
		return fmt.Errorf("create ACME account: %w", err)
	}
	c.accountURL = header.Get("Location")
	if c.accountURL == "" {
		return fmt.Errorf("ACME account creation returned no account URL")
	}
	return nil
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Status string   `json:"status"`
	Token  string   `json:"token"`
	Error  *problem `json:"error,omitempty"`
}

type authorization struct {
	Identifier identifier  `json:"identifier"`
	Status     string      `json:"status"`
	Wildcard   bool        `json:"wildcard,omitempty"`
	Challenges []challenge `json:"challenges"`
}

type order struct {
	Status         string       `json:"status"`
	Identifiers    []identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate,omitempty"`
	Error          *problem     `json:"error,omitempty"`
}

// Obtain issues a certificate for one domain using solver. It returns
// the PEM chain and the freshly generated certificate private key.
func (c *Client) Obtain(domain string, solver Solver) (chainPEM []byte, certKey *ecdsa.PrivateKey, err error) {
	if err := c.ensureAccount(); err != nil {
		return nil, nil, err
	}
	_, header, body, err := c.post(c.directory.NewOrder, map[string]any{
		"identifiers": []identifier{{Type: "dns", Value: domain}},
	}, false)
	if err != nil {
		return nil, nil, fmt.Errorf("create ACME order: %w", err)
	}
	orderURL := header.Get("Location")
	var ord order
	if err := json.Unmarshal(body, &ord); err != nil {
		return nil, nil, err
	}

	for _, authzURL := range ord.Authorizations {
		if err := c.solveAuthorization(authzURL, domain, solver); err != nil {
			return nil, nil, err
		}
	}

	certKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, certKey)
	if err != nil {
		return nil, nil, err
	}
	if _, _, _, err := c.post(ord.Finalize, map[string]string{"csr": b64(csrDER)}, false); err != nil {
		return nil, nil, fmt.Errorf("finalize ACME order: %w", err)
	}

	deadline := time.Now().Add(c.Timeout)
	for {
		_, _, body, err := c.post(orderURL, nil, false)
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal(body, &ord); err != nil {
			return nil, nil, err
		}
		switch ord.Status {
		case "valid":
			_, _, certBody, err := c.post(ord.Certificate, nil, false)
			if err != nil {
				return nil, nil, fmt.Errorf("download certificate: %w", err)
			}
			return certBody, certKey, nil
		case "invalid":
			if ord.Error != nil {
				return nil, nil, ord.Error
			}
			return nil, nil, fmt.Errorf("ACME order became invalid")
		}
		if time.Now().After(deadline) {
			return nil, nil, fmt.Errorf("timed out waiting for ACME order (status %s)", ord.Status)
		}
		time.Sleep(c.PollInterval)
	}
}

func (c *Client) solveAuthorization(authzURL, domain string, solver Solver) error {
	_, _, body, err := c.post(authzURL, nil, false)
	if err != nil {
		return err
	}
	var authz authorization
	if err := json.Unmarshal(body, &authz); err != nil {
		return err
	}
	if authz.Status == "valid" {
		return nil
	}
	var chosen *challenge
	for i := range authz.Challenges {
		if authz.Challenges[i].Type == solver.Type() {
			chosen = &authz.Challenges[i]
			break
		}
	}
	if chosen == nil {
		return fmt.Errorf("ACME server offered no %s challenge for %s", solver.Type(), domain)
	}
	keyAuth := c.KeyAuthorization(chosen.Token)
	if err := solver.Present(domain, chosen.Token, keyAuth); err != nil {
		return fmt.Errorf("present %s challenge: %w", solver.Type(), err)
	}
	defer solver.Cleanup(domain, chosen.Token, keyAuth)

	if _, _, _, err := c.post(chosen.URL, map[string]any{}, false); err != nil {
		return fmt.Errorf("trigger %s challenge: %w", solver.Type(), err)
	}
	deadline := time.Now().Add(c.Timeout)
	for {
		_, _, body, err := c.post(authzURL, nil, false)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(body, &authz); err != nil {
			return err
		}
		switch authz.Status {
		case "valid":
			return nil
		case "invalid":
			for _, ch := range authz.Challenges {
				if ch.Error != nil {
					return ch.Error
				}
			}
			return fmt.Errorf("ACME authorization for %s became invalid", domain)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s validation of %s", solver.Type(), domain)
		}
		time.Sleep(c.PollInterval)
	}
}
