package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SES sends through the Amazon SES v2 API (SendEmail), signed with SigV4
// (sigv4.go). Credentials come from either:
//
//   - KESTON_ID_SES_ROLE_ARN: no stored secret. Keston ID's Azure managed
//     identity gets a token, and AWS STS swaps it for short-lived
//     credentials for that role (AssumeRoleWithWebIdentity). AWS must trust
//     the Azure tenant as an identity provider (see the README).
//   - AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY: an IAM user's access key.
//
// To leave Amazon, set KESTON_ID_MAIL=smtp with another provider's details.
type SES struct {
	Region           string
	From             string
	ReplyTo          string
	ConfigurationSet string // optional: bounce/complaint tracking in SES

	client *http.Client
	creds  credentialSource
	// Endpoint override for tests (default https://email.<region>.amazonaws.com).
	endpoint string
}

type credentialSource interface {
	get(ctx context.Context) (awsCredentials, error)
}

func sesFromEnv(c Config) (*SES, error) {
	s := &SES{
		Region:           envOr("KESTON_ID_SES_REGION", envOr("AWS_REGION", "")),
		From:             c.From,
		ReplyTo:          c.ReplyTo,
		ConfigurationSet: os.Getenv("KESTON_ID_SES_CONFIGURATION_SET"),
		client:           &http.Client{Timeout: 30 * time.Second},
	}
	if s.Region == "" {
		return nil, errors.New("KESTON_ID_MAIL=ses needs KESTON_ID_SES_REGION (e.g. eu-west-2)")
	}
	if role := os.Getenv("KESTON_ID_SES_ROLE_ARN"); role != "" {
		s.creds = &webIdentity{
			roleARN:  role,
			region:   s.Region,
			audience: envOr("KESTON_ID_SES_TOKEN_AUDIENCE", "api://AzureADTokenExchange"),
			clientID: os.Getenv("AZURE_CLIENT_ID"),
			client:   s.client,
		}
	} else if id, key := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); id != "" && key != "" {
		s.creds = staticCreds{awsCredentials{AccessKeyID: id, SecretAccessKey: key, SessionToken: os.Getenv("AWS_SESSION_TOKEN")}}
	} else {
		return nil, errors.New("KESTON_ID_MAIL=ses needs KESTON_ID_SES_ROLE_ARN, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	}
	return s, nil
}

type sesContent struct {
	Data    string `json:"Data"`
	Charset string `json:"Charset"`
}

func (s *SES) Send(ctx context.Context, m Message) error {
	if err := check(m); err != nil {
		return err
	}
	creds, err := s.creds.get(ctx)
	if err != nil {
		return fmt.Errorf("ses: credentials: %w", err)
	}
	body := map[string]any{
		"FromEmailAddress": s.From,
		"Destination":      map[string]any{"ToAddresses": []string{m.To}},
	}
	if s.ReplyTo != "" {
		body["ReplyToAddresses"] = []string{s.ReplyTo}
	}
	if s.ConfigurationSet != "" {
		body["ConfigurationSetName"] = s.ConfigurationSet
	}
	content := map[string]any{"Text": sesContent{m.Text, "UTF-8"}}
	if m.HTML != "" {
		content["Html"] = sesContent{m.HTML, "UTF-8"}
	}
	body["Content"] = map[string]any{"Simple": map[string]any{
		"Subject": sesContent{m.Subject, "UTF-8"},
		"Body":    content,
	}}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	endpoint := s.endpoint
	if endpoint == "" {
		endpoint = "https://email." + s.Region + ".amazonaws.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v2/email/outbound-emails", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	signV4(req, raw, creds, s.Region, "ses", time.Now())
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("ses: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("ses: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// ── Credentials ──────────────────────────────────────────────────────────

type staticCreds struct{ c awsCredentials }

func (s staticCreds) get(context.Context) (awsCredentials, error) { return s.c, nil }

// webIdentity: the Azure managed identity's token, swapped at AWS STS for
// temporary credentials, kept until five minutes before they expire.
type webIdentity struct {
	roleARN, region, audience, clientID string
	client                              *http.Client

	mu     sync.Mutex
	cached awsCredentials
	// Overrides for tests.
	tokenFn     func(ctx context.Context) (string, error)
	stsEndpoint string
}

func (w *webIdentity) get(ctx context.Context) (awsCredentials, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cached.AccessKeyID != "" && time.Until(w.cached.Expires) > 5*time.Minute {
		return w.cached, nil
	}
	tokenFn := w.tokenFn
	if tokenFn == nil {
		tokenFn = w.azureToken
	}
	token, err := tokenFn(ctx)
	if err != nil {
		return awsCredentials{}, err
	}
	c, err := w.assumeRole(ctx, token)
	if err != nil {
		return awsCredentials{}, err
	}
	w.cached = c
	return c, nil
}

// azureToken asks the Azure Container Apps (or App Service) managed identity
// endpoint for a token for the audience AWS trusts.
func (w *webIdentity) azureToken(ctx context.Context) (string, error) {
	endpoint, header := os.Getenv("IDENTITY_ENDPOINT"), os.Getenv("IDENTITY_HEADER")
	if endpoint == "" || header == "" {
		return "", errors.New("no Azure managed identity here (IDENTITY_ENDPOINT is not set)")
	}
	q := url.Values{"resource": {w.audience}, "api-version": {"2019-08-01"}}
	if w.clientID != "" {
		q.Set("client_id", w.clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-IDENTITY-HEADER", header)
	resp, err := w.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<10))
		return "", fmt.Errorf("managed identity: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessToken == "" {
		return "", errors.New("managed identity: no token in the response")
	}
	return out.AccessToken, nil
}

// assumeRole: STS AssumeRoleWithWebIdentity (no signature needed: the token
// is the proof).
func (w *webIdentity) assumeRole(ctx context.Context, token string) (awsCredentials, error) {
	endpoint := w.stsEndpoint
	if endpoint == "" {
		endpoint = "https://sts." + w.region + ".amazonaws.com/"
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {w.roleARN},
		"RoleSessionName":  {"keston-id"},
		"WebIdentityToken": {token},
		"DurationSeconds":  {strconv.Itoa(3600)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return awsCredentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := w.client.Do(req)
	if err != nil {
		return awsCredentials{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return awsCredentials{}, fmt.Errorf("sts: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var out struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(raw, &out); err != nil || out.Credentials.AccessKeyID == "" {
		return awsCredentials{}, errors.New("sts: no credentials in the response")
	}
	c := out.Credentials
	return awsCredentials{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken,
		Expires: c.Expiration}, nil
}
