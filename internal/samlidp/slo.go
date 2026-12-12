package samlidp

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"strings"

	"github.com/crewjam/saml"

	"github.com/thekestongroup/id/internal/store"
)

// metadataDescriptor returns idp.Metadata() augmented with any recently retired
// signing certificates so connected apps can trust both keys during rollover.
func (p *IdP) metadataDescriptor(idp *saml.IdentityProvider, certs []store.SAMLCertificate) *saml.EntityDescriptor {
	ed := idp.Metadata()
	if len(ed.IDPSSODescriptors) == 0 || len(certs) == 0 {
		return ed
	}
	desc := &ed.IDPSSODescriptors[0]
	var active string
	if idp.Certificate != nil {
		active = base64.StdEncoding.EncodeToString(idp.Certificate.Raw)
	}
	for _, c := range certs {
		encoded := base64.StdEncoding.EncodeToString(c.Certificate)
		if encoded == "" || encoded == active {
			continue
		}
		desc.KeyDescriptors = append(desc.KeyDescriptors, saml.KeyDescriptor{
			Use: "signing",
			KeyInfo: saml.KeyInfo{
				X509Data: saml.X509Data{
					X509Certificates: []saml.X509Certificate{{Data: encoded}},
				},
			},
		})
	}
	return ed
}

func (p *IdP) writeMetadata(w http.ResponseWriter, r *http.Request, idp *saml.IdentityProvider, certs []store.SAMLCertificate) {
	ed := p.metadataDescriptor(idp, certs)
	buf, err := xml.MarshalIndent(ed, "", "  ")
	if err != nil {
		serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(bytes.TrimSpace(buf))
}

// slo handles SAML 2.0 Single Logout requests (HTTP-Redirect and HTTP-POST).
// It validates the SP's LogoutRequest, ends the caller's active Keston ID
// browser session (including back-channel OIDC logouts), and answers the SP
// with a signed LogoutResponse or redirects to /signed-out when the SP metadata
// does not advertise a SingleLogoutService endpoint.
func (p *IdP) slo(w http.ResponseWriter, r *http.Request) {
	c := p.app(w, r)
	if c == nil {
		return
	}
	idp, err := p.provider(r.Context(), c)
	if err != nil {
		serverError(w, r, err)
		return
	}
	req, err := saml.NewIdpLogoutRequest(idp, r)
	if err != nil {
		fail(w, http.StatusBadRequest, "That SAML logout request wasn't valid.")
		return
	}
	noEndpoint := false
	if err := req.Validate(); err != nil {
		if strings.Contains(err.Error(), "SingleLogoutService endpoint") && req.Request.ID != "" {
			noEndpoint = true
		} else {
			fail(w, http.StatusBadRequest, "That SAML logout request wasn't valid.")
			return
		}
	}
	if p.endSession != nil {
		p.endSession(w, r)
	}
	if noEndpoint || req.SLOEndpoint == nil {
		http.Redirect(w, r, p.cfg.Issuer+"/signed-out", http.StatusFound)
		return
	}
	resp := req.MakeLogoutResponse(saml.StatusSuccess)
	if err := req.WriteLogoutResponse(w, resp); err != nil {
		serverError(w, r, err)
	}
}
