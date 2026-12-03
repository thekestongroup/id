package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/thekestongroup/id/internal/clientip"
	"github.com/thekestongroup/id/internal/legal"
)

// The Keston Group's terms and privacy policy: everyone agrees to both
// before using Keston's software, and again when either changes (a required
// action, "terms"). The current versions are cfg.TermsVersion and
// cfg.PrivacyVersion (package legal).

type legalPending struct {
	// Never agreed to either: their first time.
	firstTime bool
	terms     bool
	privacy   bool
}

func (p legalPending) any() bool { return p.terms || p.privacy }

func (a *API) legalPending(ctx context.Context, userID string) (legalPending, error) {
	if a.cfg.TermsVersion == "" && a.cfg.PrivacyVersion == "" {
		return legalPending{}, nil
	}
	accepted, err := a.store.AcceptedLegal(ctx, userID)
	if err != nil {
		return legalPending{}, err
	}
	return legalPending{
		firstTime: len(accepted) == 0,
		terms:     a.cfg.TermsVersion != "" && !slices.Contains(accepted[legal.Terms], a.cfg.TermsVersion),
		privacy:   a.cfg.PrivacyVersion != "" && !slices.Contains(accepted[legal.Privacy], a.cfg.PrivacyVersion),
	}, nil
}

type legalDoc struct {
	URL string `json:"url"`
	// Its "Last updated" date, e.g. "2026-11-24".
	Updated string `json:"updated"`
	// Needs agreeing to now (new to them, or changed since they agreed).
	Changed bool `json:"changed"`
}

type legalView struct {
	// Never agreed to either before: the first time they use Keston.
	FirstTime bool     `json:"firstTime"`
	Terms     legalDoc `json:"terms"`
	Privacy   legalDoc `json:"privacy"`
}

// legalFor: what the "terms" page shows, when it's one of the actions.
func (a *API) legalFor(ctx context.Context, cur *current, actions []string) *legalView {
	if !slices.Contains(actions, ActionTerms) {
		return nil
	}
	p, err := a.legalPending(ctx, cur.user.ID)
	if err != nil {
		return nil
	}
	return &legalView{
		FirstTime: p.firstTime,
		Terms:     legalDoc{URL: legal.TermsURL, Updated: a.cfg.TermsVersion, Changed: p.terms},
		Privacy:   legalDoc{URL: legal.PrivacyURL, Updated: a.cfg.PrivacyVersion, Changed: p.privacy},
	}
}

// POST /api/required/terms {authRequestID}: they agree to the current terms
// and privacy policy. Recorded with the time and their address.
func (a *API) requiredTerms(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AuthRequestID string `json:"authRequestID"`
	}
	if !decode(w, r, &body) {
		return
	}
	cur := a.inActions(w, r, ActionTerms)
	if cur == nil {
		return
	}
	versions := map[string]string{}
	if a.cfg.TermsVersion != "" {
		versions[legal.Terms] = a.cfg.TermsVersion
	}
	if a.cfg.PrivacyVersion != "" {
		versions[legal.Privacy] = a.cfg.PrivacyVersion
	}
	if err := a.store.AcceptLegal(r.Context(), cur.user.ID, versions, clientip.From(r)); err != nil {
		serverError(w, r, err)
		return
	}
	a.respondNext(w, r, a.reload(r, cur), body.AuthRequestID)
}
