package samlidp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/thekestongroup/id/internal/config"
	"github.com/thekestongroup/id/internal/store"
)

func testCertPair(t *testing.T, cn string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestMetadataIncludesSLOAndRolloverCerts(t *testing.T) {
	activeCert, activeKey := testCertPair(t, "active")
	retiredCert, _ := testCertPair(t, "retired")

	metaURL, _ := url.Parse("https://id.keston.co/saml/app1/metadata")
	ssoURL, _ := url.Parse("https://id.keston.co/saml/app1/sso")
	sloURL, _ := url.Parse("https://id.keston.co/saml/app1/slo")

	idp := &saml.IdentityProvider{
		Key:            activeKey,
		Certificate:    activeCert,
		MetadataURL:    *metaURL,
		SSOURL:         *ssoURL,
		LogoutURL:      *sloURL,
		LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding},
	}
	p := New(nil, &config.Config{Issuer: "https://id.keston.co"}, nil)
	retiredAt := time.Now().Add(-24 * time.Hour)
	certs := []store.SAMLCertificate{
		{ID: "new", Certificate: activeCert.Raw},
		{ID: "old", Certificate: retiredCert.Raw, RetiredAt: &retiredAt},
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/saml/app1/metadata", nil)
	p.writeMetadata(rec, req, idp, certs)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(rec.Body.Bytes(), &ed); err != nil {
		t.Fatalf("unmarshal metadata: %v", err)
	}
	if len(ed.IDPSSODescriptors) != 1 {
		t.Fatalf("IDPSSODescriptors = %d", len(ed.IDPSSODescriptors))
	}
	desc := ed.IDPSSODescriptors[0]
	if len(desc.SingleLogoutServices) != 2 {
		t.Fatalf("SingleLogoutServices = %d, want 2", len(desc.SingleLogoutServices))
	}
	for _, ep := range desc.SingleLogoutServices {
		if ep.Location != sloURL.String() {
			t.Errorf("SLO endpoint location = %q, want %q", ep.Location, sloURL.String())
		}
	}
	var signingCerts []string
	for _, kd := range desc.KeyDescriptors {
		if kd.Use == "signing" {
			for _, xc := range kd.KeyInfo.X509Data.X509Certificates {
				signingCerts = append(signingCerts, strings.TrimSpace(xc.Data))
			}
		}
	}
	if len(signingCerts) != 2 {
		t.Fatalf("signing KeyDescriptors count = %d, want 2", len(signingCerts))
	}
	if signingCerts[0] != base64.StdEncoding.EncodeToString(activeCert.Raw) ||
		signingCerts[1] != base64.StdEncoding.EncodeToString(retiredCert.Raw) {
		t.Errorf("rollover signing certs mismatch")
	}
}
