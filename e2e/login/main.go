// Command login is the authorize.login helper for the e2e targets whose
// login page a redirect walk cannot get through. It takes the whole
// authorization request, logs in as the test user and prints where the
// authorization server finally sent the browser: the Location of the first
// redirect that leaves the AS, or "HTTP <status>" for a response that is not
// a redirect.
//
//	login -user u -password p form <url>        an HTML login form, one or more pages (Keycloak)
//	login -user u -password p rauthy <url>      rauthy's JSON login (session, proof of work)
//	login -user u -password p ferriskey <url>   ferriskey's JSON login
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func main() {
	user := flag.String("user", "", "test user")
	password := flag.String("password", "", "test user's password")
	flag.Parse()
	if flag.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: login -user u -password p form|rauthy|ferriskey <authorization request URL>")
		os.Exit(2)
	}
	start, err := url.Parse(flag.Arg(1))
	if err != nil {
		fail(err)
	}
	jar, _ := cookiejar.New(nil)
	b := &browser{
		hc:   &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		host: start.Host,
	}
	var out string
	switch flag.Arg(0) {
	case "form":
		out, err = b.form(start.String(), *user, *password)
	case "rauthy":
		out, err = b.rauthy(start, *user, *password)
	case "ferriskey":
		out, err = b.ferriskey(start, *user, *password)
	default:
		err = fmt.Errorf("unknown login kind %q", flag.Arg(0))
	}
	if err != nil {
		fail(err)
	}
	fmt.Println(out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "login:", err)
	os.Exit(1)
}

type browser struct {
	hc   *http.Client
	host string // the AS: redirects to it are followed, others are the answer
}

type page struct {
	url    *url.URL
	status int
	body   string
}

// follow sends req and follows redirects while they stay on the AS. It
// returns the Location that leaves the AS, or the page it ended on.
func (b *browser) follow(req *http.Request) (string, page, error) {
	for i := 0; i < 15; i++ {
		resp, err := b.hc.Do(req)
		if err != nil {
			return "", page{}, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode < 300 || resp.StatusCode >= 400 || resp.Header.Get("Location") == "" {
			return "", page{url: req.URL, status: resp.StatusCode, body: string(body)}, nil
		}
		loc, err := req.URL.Parse(resp.Header.Get("Location"))
		if err != nil {
			return "", page{}, err
		}
		if loc.Host != b.host {
			return loc.String(), page{}, nil
		}
		req, _ = http.NewRequest(http.MethodGet, loc.String(), nil)
	}
	return "", page{}, errors.New("too many redirects")
}

var (
	formRe   = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe  = regexp.MustCompile(`(?is)<input\b([^>]*)>`)
	attrRe   = regexp.MustCompile(`(?is)([a-z_:-]+)\s*=\s*("([^"]*)"|'([^']*)')`)
	userKeys = map[string]bool{"username": true, "loginname": true, "email": true, "login": true}
)

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRe.FindAllStringSubmatch(s, -1) {
		v := a[3]
		if v == "" {
			v = a[4]
		}
		m[strings.ToLower(a[1])] = html.UnescapeString(v)
	}
	return m
}

// form logs in through server-rendered HTML forms: on each page it fills
// the form that has a user or password field and submits it, until the AS
// redirects away or shows a page without such a form.
func (b *browser) form(start, user, password string) (string, error) {
	req, _ := http.NewRequest(http.MethodGet, start, nil)
	for step := 0; step < 5; step++ {
		loc, p, err := b.follow(req)
		if err != nil || loc != "" {
			return loc, err
		}
		action, values, ok := loginForm(p.body, user, password)
		if os.Getenv("MB_LOGIN_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "page %s %d: form %q %v\n", p.url, p.status, action, values)
		}
		if !ok {
			return "HTTP " + strconv.Itoa(p.status), nil
		}
		target, err := p.url.Parse(action)
		if err != nil {
			return "", err
		}
		req, _ = http.NewRequest(http.MethodPost, target.String(), strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return "", errors.New("still on a login form after five pages")
}

func loginForm(body, user, password string) (string, url.Values, bool) {
	for _, f := range formRe.FindAllStringSubmatch(body, -1) {
		values := url.Values{}
		login := false
		for _, in := range inputRe.FindAllStringSubmatch(f[2], -1) {
			a := attrs(in[1])
			name := a["name"]
			if name == "" {
				continue
			}
			switch {
			case strings.EqualFold(a["type"], "password"):
				values.Set(name, password)
				login = true
			case userKeys[strings.ToLower(name)]:
				values.Set(name, user)
				login = true
			case strings.EqualFold(a["type"], "checkbox"), strings.EqualFold(a["type"], "submit"):
			default:
				values.Set(name, a["value"])
			}
		}
		if login {
			return attrs(f[1])["action"], values, true
		}
	}
	return "", nil, false
}

// rauthy logs in the way its login page does: a session, a solved proof of
// work, then the credentials and the authorization request as JSON. A 202
// carries the authorization response in Location.
func (b *browser) rauthy(start *url.URL, user, password string) (string, error) {
	base := strings.TrimSuffix(start.Scheme+"://"+start.Host+start.Path, "/oidc/authorize")
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	if _, err := b.json(http.MethodPost, base+"/oidc/session", nil, nil, &session); err != nil {
		return "", fmt.Errorf("session: %w", err)
	}
	q := start.Query()
	body := map[string]any{
		"email": user, "password": password, "client_id": q.Get("client_id"), "redirect_uri": q.Get("redirect_uri"),
	}
	for _, k := range []string{"state", "nonce", "code_challenge", "code_challenge_method"} {
		if v := q.Get(k); v != "" {
			body[k] = v
		}
	}
	if s := q.Get("scope"); s != "" {
		body["scopes"] = strings.Fields(s)
	}
	h := http.Header{"X-Csrf-Token": {session.CSRF}}
	for attempt := 0; attempt < 2; attempt++ {
		pow, err := b.raw(http.MethodPost, base+"/pow", nil, nil)
		if err != nil {
			return "", fmt.Errorf("pow: %w", err)
		}
		body["pow"] = solvePow(pow.body)
		resp, err := b.do(http.MethodPost, start.String(), h, body)
		if err != nil {
			return "", err
		}
		if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode < 400 {
			return loc, nil
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		// A first login to a client asks for consent: accept what it lists.
		var consent struct {
			Consent json.RawMessage `json:"consent"`
		}
		if resp.StatusCode == http.StatusBadRequest && json.Unmarshal(raw, &consent) == nil && len(consent.Consent) > 0 && attempt == 0 {
			body["consent"] = acceptAll(consent.Consent)
			continue
		}
		fmt.Fprintf(os.Stderr, "rauthy answered %d: %s\n", resp.StatusCode, bytes.TrimSpace(raw))
		return "HTTP " + strconv.Itoa(resp.StatusCode), nil
	}
	return "", errors.New("consent loop")
}

// acceptAll turns a consent request into an answer that grants everything:
// every list in it is kept as the granted list.
func acceptAll(raw json.RawMessage) any {
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

// solvePow solves an spow challenge: the first counter for which
// sha256(challenge + counter) starts with difficulty zero bits.
func solvePow(challenge string) string {
	challenge = strings.Trim(strings.TrimSpace(challenge), `"`)
	difficulty, _ := strconv.Atoi(challenge[2:4])
	for counter := 0; ; counter++ {
		c := strconv.Itoa(counter)
		sum := sha256.Sum256([]byte(challenge + c))
		if leadingZeros(sum[:]) >= difficulty {
			return challenge + c
		}
	}
}

func leadingZeros(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && x&mask == 0; mask >>= 1 {
			n++
		}
		return n
	}
	return n
}

// ferriskey logs in the way its web app does: the authorization request
// sets a login session cookie and sends the browser to the web app, the
// credentials go to the realm's login endpoint, and the answer names the URL
// that carries the code.
func (b *browser) ferriskey(start *url.URL, user, password string) (string, error) {
	loc, p, err := b.follow(mustGet(start.String()))
	if err != nil {
		return "", err
	}
	if loc == "" && p.status >= 400 {
		return "HTTP " + strconv.Itoa(p.status), nil
	}
	base := strings.TrimSuffix(start.Scheme+"://"+start.Host+start.Path, "/protocol/openid-connect/auth")
	var out struct {
		URL    string `json:"url"`
		Status string `json:"status"`
	}
	auth := base + "/login-actions/authenticate?client_id=" + url.QueryEscape(start.Query().Get("client_id"))
	status, err := b.json(http.MethodPost, auth, nil,
		map[string]string{"username": user, "password": password}, &out)
	if err != nil {
		return "", err
	}
	if status >= 400 || out.URL == "" {
		return "HTTP " + strconv.Itoa(status), nil
	}
	// A client that needs consent (every CIMD client) goes to the consent
	// screen first: approve what it asks for.
	u, err := url.Parse(out.URL)
	if err != nil || !strings.Contains(u.Path, "/authentication/consent") {
		return out.URL, err
	}
	var view struct {
		Awaiting []struct {
			Name string `json:"name"`
		} `json:"awaiting_decision"`
	}
	ct := u.Query().Get("consent_token")
	if status, err = b.json(http.MethodGet, base+"/auth/consent?consent_token="+url.QueryEscape(ct), nil, nil, &view); err != nil || status >= 400 {
		return "HTTP " + strconv.Itoa(status), err
	}
	approved := []string{}
	for _, s := range view.Awaiting {
		approved = append(approved, s.Name)
	}
	var decision struct {
		RedirectURL string `json:"redirect_url"`
	}
	status, err = b.json(http.MethodPost, base+"/auth/consent", nil,
		map[string]any{"consent_token": ct, "approved_scopes": approved}, &decision)
	if err != nil || status >= 400 || decision.RedirectURL == "" {
		return "HTTP " + strconv.Itoa(status), err
	}
	return decision.RedirectURL, nil
}

func mustGet(u string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	return req
}

func (b *browser) do(method, u string, h http.Header, body any) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(buf)
	}
	req, err := http.NewRequest(method, u, r)
	if err != nil {
		return nil, err
	}
	for k, vs := range h {
		req.Header[k] = vs
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	return b.hc.Do(req)
}

func (b *browser) raw(method, u string, h http.Header, body any) (page, error) {
	resp, err := b.do(method, u, h, body)
	if err != nil {
		return page{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return page{}, fmt.Errorf("%s %s: %d %s", method, u, resp.StatusCode, bytes.TrimSpace(raw))
	}
	return page{url: resp.Request.URL, status: resp.StatusCode, body: string(raw)}, nil
}

func (b *browser) json(method, u string, h http.Header, body, out any) (int, error) {
	resp, err := b.do(method, u, h, body)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "%s %s: %d %s\n", method, u, resp.StatusCode, bytes.TrimSpace(raw))
		return resp.StatusCode, nil
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: %w", method, u, err)
		}
	}
	return resp.StatusCode, nil
}
