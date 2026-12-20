package mail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// AWS's published SigV4 test case "get-vanilla".
func TestSignV4Vanilla(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	now, _ := time.Parse("20060102T150405Z", "20150830T123600Z")
	signV4(req, nil, awsCredentials{AccessKeyID: "AKIDEXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "service", now)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("signature:\n got %s\nwant %s", got, want)
	}
}

func TestSESSend(t *testing.T) {
	var got map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/email/outbound-emails" {
			http.NotFound(w, r)
			return
		}
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &got)
		w.Write([]byte(`{"MessageId":"x"}`))
	}))
	defer srv.Close()
	s := &SES{Region: "eu-west-2", From: "Keston ID <no-reply@id.keston.co>", ConfigurationSet: "keston-id",
		client: srv.Client(), endpoint: srv.URL,
		creds: staticCreds{awsCredentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}}}
	if err := s.Send(context.Background(), SignUpCode("jo@example.com", "123456", "https://id.keston.co")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auth, "/eu-west-2/ses/aws4_request") {
		t.Fatalf("not signed for SES: %q", auth)
	}
	if got["FromEmailAddress"] != "Keston ID <no-reply@id.keston.co>" || got["ConfigurationSetName"] != "keston-id" {
		t.Fatalf("body: %v", got)
	}
	subject := got["Content"].(map[string]any)["Simple"].(map[string]any)["Subject"].(map[string]any)["Data"]
	if subject != "123456 is your Keston ID code" {
		t.Fatalf("subject: %v", subject)
	}
}

func TestWebIdentityCredentials(t *testing.T) {
	calls := 0
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		r.ParseForm()
		if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("WebIdentityToken") != "azure-token" ||
			r.Form.Get("RoleArn") != "arn:aws:iam::1:role/keston-id-email" {
			http.Error(w, "bad request", 400)
			return
		}
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
			<AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken>
			<Expiration>` + exp + `</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
	}))
	defer sts.Close()
	w := &webIdentity{roleARN: "arn:aws:iam::1:role/keston-id-email", region: "eu-west-2", client: sts.Client(),
		stsEndpoint: sts.URL, tokenFn: func(context.Context) (string, error) { return "azure-token", nil }}
	for range 3 {
		c, err := w.get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if c.AccessKeyID != "ASIA1" || c.SessionToken != "t" {
			t.Fatalf("credentials: %+v", c)
		}
	}
	if calls != 1 {
		t.Fatalf("STS called %d times; credentials should be cached", calls)
	}
}

func TestMIMEAndHeaderInjection(t *testing.T) {
	m := ResetCode("jo@example.com", "654321", "https://id.keston.co")
	raw := string(buildMIME("Keston ID <no-reply@id.keston.co>", "", m, time.Now()))
	for _, want := range []string{"From: Keston ID <no-reply@id.keston.co>", "To: jo@example.com",
		"multipart/alternative", "text/plain", "text/html", "654321"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("MIME is missing %q:\n%s", want, raw)
		}
	}
	r := &Recorder{}
	if err := r.Send(context.Background(), Message{To: "jo@example.com\r\nBcc: x@evil.test", Subject: "x", Text: "x"}); err != ErrInvalidAddress {
		t.Fatalf("header injection accepted: %v", err)
	}
}

func TestTemplatesEscapeHTML(t *testing.T) {
	m := AlreadyRegistered("jo@example.com", "https://id.keston.co/<script>")
	if strings.Contains(m.HTML, "<script>") {
		t.Fatal("HTML not escaped")
	}
}

func TestSecurityAlertEmails(t *testing.T) {
	issuer := "https://id.keston.co"
	cases := []Message{
		MFAEnabledAlert("jo@example.com", issuer),
		MFADisabledAlert("jo@example.com", issuer),
		BackupCodesRegeneratedAlert("jo@example.com", issuer),
		PasskeyAddedAlert("jo@example.com", "MacBook <Pro>", issuer),
		PasskeyRemovedAlert("jo@example.com", "YubiKey", issuer),
		NewDeviceSignInAlert("jo@example.com", "Chrome on Mac", "203.0.113.5", issuer),
	}
	for _, m := range cases {
		if m.Subject == "" || m.Text == "" || m.HTML == "" {
			t.Fatalf("empty message fields: %+v", m)
		}
		if !strings.Contains(m.HTML, "font-family:Lato") || !strings.Contains(m.HTML, "Keston ID · "+issuer) {
			t.Errorf("alert %q does not use shared MFA/code template styling", m.Subject)
		}
		if !strings.Contains(m.HTML, "url("+FontsURL+"/lato-400.woff2)") || !strings.Contains(m.HTML, "@media screen{") || !strings.Contains(m.HTML, "<!--[if mso]>") {
			t.Errorf("alert %q does not load the brand font", m.Subject)
		}
		if strings.Contains(m.HTML, "<Pro>") {
			t.Errorf("alert %q did not escape HTML in passkey name", m.Subject)
		}
	}
}
