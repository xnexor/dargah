package certmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xnexor/dargah/internal/acme"
)

// cloudflareSolver implements dns-01 via the Cloudflare API. The TXT
// record is always deleted in Cleanup, success or failure.
type cloudflareSolver struct {
	apiBase string
	token   string
	client  *http.Client
	// PropagationWait polls public DNS for the TXT record before
	// returning from Present. Zero disables waiting (tests).
	PropagationWait time.Duration
	Resolver        *net.Resolver

	zoneID   string
	recordID string
}

func (s *cloudflareSolver) Type() string { return "dns-01" }

type cfResponse struct {
	Success bool            `json:"success"`
	Errors  []cfError       `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type cfError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *cloudflareSolver) call(method, path string, payload any) (json.RawMessage, error) {
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, strings.TrimRight(s.apiBase, "/")+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	client := s.client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare API: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var cf cfResponse
	if err := json.Unmarshal(data, &cf); err != nil {
		return nil, fmt.Errorf("cloudflare API: status %d, unparseable response", resp.StatusCode)
	}
	if !cf.Success {
		var msgs []string
		for _, e := range cf.Errors {
			msgs = append(msgs, fmt.Sprintf("%d: %s", e.Code, e.Message))
		}
		return nil, fmt.Errorf("cloudflare API: %s", strings.Join(msgs, "; "))
	}
	return cf.Result, nil
}

// findZone locates the Cloudflare zone for domain by trying suffixes
// from longest to shortest.
func (s *cloudflareSolver) findZone(domain string) (string, error) {
	name := strings.TrimPrefix(domain, "*.")
	labels := strings.Split(name, ".")
	for i := 0; i+1 < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		result, err := s.call(http.MethodGet, "/zones?name="+candidate, nil)
		if err != nil {
			return "", err
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(result, &zones); err != nil {
			return "", err
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("no Cloudflare zone found for %s; is the domain on this Cloudflare account?", domain)
}

func (s *cloudflareSolver) Present(domain, token, keyAuthorization string) error {
	zoneID, err := s.findZone(domain)
	if err != nil {
		return err
	}
	s.zoneID = zoneID
	recordName := "_acme-challenge." + strings.TrimPrefix(domain, "*.")
	result, err := s.call(http.MethodPost, "/zones/"+zoneID+"/dns_records", map[string]any{
		"type":    "TXT",
		"name":    recordName,
		"content": acme.DNSTXTValue(keyAuthorization),
		"ttl":     120,
	})
	if err != nil {
		return err
	}
	var record struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(result, &record); err != nil || record.ID == "" {
		return fmt.Errorf("cloudflare API: created TXT record but got no record id")
	}
	s.recordID = record.ID
	if s.PropagationWait > 0 {
		s.waitPropagation(recordName, acme.DNSTXTValue(keyAuthorization))
	}
	return nil
}

// waitPropagation polls DNS until the TXT value is visible or the wait
// expires. Expiry is not fatal: the ACME server may still see it, and
// its error is clearer than ours.
func (s *cloudflareSolver) waitPropagation(name, want string) {
	resolver := s.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	deadline := time.Now().Add(s.PropagationWait)
	for time.Now().Before(deadline) {
		records, err := resolver.LookupTXT(context.Background(), name)
		if err == nil {
			for _, r := range records {
				if r == want {
					return
				}
			}
		}
		time.Sleep(5 * time.Second)
	}
}

func (s *cloudflareSolver) Cleanup(domain, token, keyAuthorization string) error {
	if s.zoneID == "" || s.recordID == "" {
		return nil
	}
	_, err := s.call(http.MethodDelete, "/zones/"+s.zoneID+"/dns_records/"+s.recordID, nil)
	s.recordID = ""
	return err
}

// httpSolver implements http-01 via a webroot directory served by
// whatever already owns port 80.
type httpSolver struct {
	webroot string
}

func (s *httpSolver) Type() string { return "http-01" }

func (s *httpSolver) challengePath(token string) string {
	return s.webroot + "/.well-known/acme-challenge/" + token
}

func (s *httpSolver) Present(domain, token, keyAuthorization string) error {
	dir := s.webroot + "/.well-known/acme-challenge"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(s.challengePath(token), []byte(keyAuthorization), 0o644)
}

func (s *httpSolver) Cleanup(domain, token, keyAuthorization string) error {
	err := os.Remove(s.challengePath(token))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
