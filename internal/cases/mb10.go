package cases

import (
	"context"
	"errors"
	"fmt"

	"github.com/dyokto/mustbreak/internal/check"
	"github.com/dyokto/mustbreak/internal/oauth"
)

var mb10 = check.Case{
	ID:    "MB-10",
	Role:  check.RoleAS,
	Title: "Wrong, missing or unsolicited code_verifier",
	Spec:  "RFC 7636 §4.6; RFC 9700 §2.1.1, §4.8.2",
	Level: check.MUST,
	Run:   runMB10,
}

// RFC 7636 §4.6 names invalid_grant for a mismatch. RFC 9700 §2.1.1 and
// §4.8.2 require rejecting a missing or unsolicited verifier but name no
// error code, so any error response passes those two.
func runMB10(ctx context.Context, t *check.Target) check.Result {
	var r check.Recorder
	c := anyClient(t.P)
	if c == nil {
		return r.Skip("the profile has no client (public_client or confidential_client)")
	}
	_, authz, token, err := endpoints(ctx, t)
	if err != nil {
		return r.Error("metadata: %v", err)
	}

	// Control: the honest exchange must work, or nothing below means anything.
	code, verifier, _, err := codeFor(ctx, t, authz, c, "S256", nil)
	if err != nil {
		return r.Error("could not get a code with S256: %v", err)
	}
	tr, err := redeem(ctx, t, token, c, code, verifier)
	if err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("control, right verifier: %s", tr)
	if !tr.OK() {
		return r.Error("the exchange with the right code_verifier failed (%s); check the client in the profile", tr)
	}

	failed := 0
	// Wrong verifier: invalid_grant is mandated.
	if code, _, _, err = codeFor(ctx, t, authz, c, "S256", nil); err != nil {
		return r.Error("could not get a second code: %v", err)
	}
	wrong, _ := oauth.PKCE()
	if tr, err = redeem(ctx, t, token, c, code, wrong); err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("wrong code_verifier: %s", tr)
	wrongCode := ""
	switch {
	case !refused(tr):
		failed++
	case tr.Error != "invalid_grant":
		wrongCode = fmt.Sprintf("HTTP %d error=%s", tr.Status, tr.Error)
		r.Add("refused, but RFC 7636 §4.6 names invalid_grant for a mismatch")
	}

	// Missing verifier for a code issued with a challenge.
	if code, _, _, err = codeFor(ctx, t, authz, c, "S256", nil); err != nil {
		return r.Error("could not get a third code: %v", err)
	}
	if tr, err = redeem(ctx, t, token, c, code, ""); err != nil {
		return r.Error("token request: %v", err)
	}
	r.Add("no code_verifier: %s", tr)
	if !refused(tr) {
		failed++
	}

	// Verifier for a code issued without a challenge (PKCE downgrade). An AS
	// that refuses to issue such a code has nothing to downgrade.
	code, _, res, err := codeFor(ctx, t, authz, c, "", nil)
	if err != nil && !errors.Is(err, errNoCode) {
		return r.Error("authorization request without code_challenge: %v", err)
	}
	if err != nil {
		r.Add("code without code_challenge: not issued (%s), downgrade not possible", res.Summary())
	} else {
		v, _ := oauth.PKCE()
		if tr, err = redeem(ctx, t, token, c, code, v); err != nil {
			return r.Error("token request: %v", err)
		}
		r.Add("code_verifier for a code issued without code_challenge: %s", tr)
		if !refused(tr) {
			failed++
		}
	}

	if failed > 0 {
		return r.Fail("%d of the token requests were not refused as required", failed)
	}
	if wrongCode != "" {
		return r.Fail("every bad code_verifier was refused, but the wrong one with %s instead of invalid_grant", wrongCode)
	}
	return r.Pass("every bad code_verifier was refused")
}
