package check

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dyokto/mustbreak/internal/hostile"
	"github.com/dyokto/mustbreak/internal/listen"
	"github.com/dyokto/mustbreak/internal/oauth"
	"github.com/dyokto/mustbreak/internal/profile"
)

// Target is everything a case can reach: the profile, an HTTP client that
// never follows redirects, mustbreak's own listener, and in client mode the
// hostile server plus a way to make the client under test connect.
type Target struct {
	P    *profile.Profile
	HTTP *http.Client

	// Listener is mustbreak's own listener (as, rs). PublicURL is how the
	// target reaches it; PrivateURL is the same listener under a host that
	// resolves to a special-use address, "" if there is none.
	Listener   *listen.Server
	PublicURL  string
	PrivateURL string

	// Hostile and Driver are set in client mode.
	Hostile *hostile.Server
	Driver  hostile.Driver

	// Wait is how long to give a target to do something asynchronously
	// (fetch a document, call the token endpoint) before deciding it did not.
	Wait time.Duration

	Now func() time.Time

	metaOnce sync.Once
	meta     oauth.Metadata
	metaErr  error
}

func (t *Target) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Time is the current time as the cases should see it.
func (t *Target) Time() time.Time { return t.now() }

// Metadata reads the authorization server's metadata once per run.
func (t *Target) Metadata(ctx context.Context) (oauth.Metadata, error) {
	t.metaOnce.Do(func() {
		t.meta, t.metaErr = oauth.Discover(ctx, t.HTTP, t.P.Issuer)
	})
	return t.meta, t.metaErr
}

// Browser is a fresh user agent with its own cookie jar.
func (t *Target) Browser() *oauth.Browser { return oauth.NewBrowser(t.HTTP) }

// AuthzParams builds an authorization request for client c with the
// profile's extra parameters.
func (t *Target) AuthzParams(c *profile.Client) url.Values {
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", c.ID)
	if c.RedirectURI != "" {
		v.Set("redirect_uri", c.RedirectURI)
	}
	scope := t.P.Authorize.Scope
	if scope == "" {
		scope = "openid"
	}
	v.Set("scope", scope)
	v.Set("state", oauth.Random(12))
	v.Set("nonce", oauth.Random(12))
	for k, val := range t.P.Authorize.Params {
		v.Set(k, val)
	}
	return v
}

// Authorize sends an authorization request through a fresh browser. When
// the AS answers with a page, or sends the browser somewhere other than the
// client (a login app), and the profile has a login command, the command
// logs in and its answer replaces where the walk ended.
func (t *Target) Authorize(ctx context.Context, endpoint string, params url.Values) (oauth.AuthzResult, error) {
	res, err := t.Browser().Authorize(ctx, oauth.AuthzRequest{
		Endpoint: endpoint, Params: params, FollowHosts: t.P.Authorize.FollowHosts,
	})
	l := t.P.Authorize.Login
	if err != nil || l == nil || l.Run == "" || len(res.Walk.Hops) == 0 {
		return res, err
	}
	page := res.RedirectedTo == "" && res.Walk.Status >= 200 && res.Walk.Status < 300
	elsewhere := res.RedirectedTo != "" && !res.ReachedRedirect(params.Get("redirect_uri"))
	if !page && !elsewhere {
		return res, nil
	}
	return t.login(ctx, l, res)
}

// login runs the profile's login command for an authorization request that
// ended on a page, and reads where the AS sent it after the login.
func (t *Target) login(ctx context.Context, l *profile.Login, res oauth.AuthzResult) (oauth.AuthzResult, error) {
	timeout := l.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := res.Walk.Hops[0].URL
	line := strings.ReplaceAll(l.Run, "{url}", shellQuote(start))
	var stderr strings.Builder
	out, err := hostile.Shell(ctx, line, &stderr)
	if err != nil {
		return res, fmt.Errorf("login command: %w: %s", err, lastLine(stderr.String()))
	}
	last := lastLine(out)
	hop := oauth.Hop{URL: "login: " + l.Run}
	switch {
	case strings.HasPrefix(last, "http://") || strings.HasPrefix(last, "https://"):
		hop.Status, hop.Location = http.StatusFound, last
		res.Walk.Hops = append(res.Walk.Hops, hop)
		res.Walk.Status, res.Walk.Stopped = http.StatusFound, last
		res.RedirectedTo, res.Params = last, oauth.ResponseParams(last)
	case strings.HasPrefix(last, "HTTP "):
		code, cerr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(last, "HTTP ")))
		if cerr != nil {
			return res, fmt.Errorf("login command printed %q", last)
		}
		hop.Status = code
		res.Walk.Hops = append(res.Walk.Hops, hop)
		res.Walk.Status, res.Walk.Body, res.Walk.Stopped = code, out, ""
		res.RedirectedTo, res.Params = "", url.Values{}
	default:
		return res, fmt.Errorf("login command printed %q, not a URL or HTTP <status>", last)
	}
	return res, nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Auth is the token endpoint authentication for c.
func Auth(c *profile.Client) oauth.ClientAuth {
	return oauth.ClientAuth{ID: c.ID, Secret: c.Secret, Method: c.AuthMethod}
}

// Sleep waits for d or until ctx ends.
func Sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// WaitFor polls cond until it holds or the target's Wait runs out.
func (t *Target) WaitFor(ctx context.Context, cond func() bool) bool {
	deadline := time.Now().Add(t.Wait)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		Sleep(ctx, 50*time.Millisecond)
	}
}
