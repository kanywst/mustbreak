package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/profile"
)

// An AS that shows a login page: the login command gets the whole
// authorization request and its last line decides where the request ended.
func TestAuthorizeLogin(t *testing.T) {
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<form>login</form>"))
	}))
	defer as.Close()

	params := url.Values{"client_id": {"c"}, "redirect_uri": {"https://client.example/cb"}, "state": {"it's"}}
	for _, tc := range []struct {
		name, run  string
		redirected string
		status     int
		wantErr    bool
	}{
		{name: "redirect", run: `case {url} in *state=it%27s*) echo noise; echo "https://client.example/cb?code=x&state=s";; *) exit 3;; esac`,
			redirected: "https://client.example/cb?code=x&state=s", status: 302},
		{name: "status", run: `echo "HTTP 400"`, status: 400},
		{name: "garbage", run: `echo hello`, wantErr: true},
		{name: "fails", run: `echo boom >&2; exit 1`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tg := &Target{P: &profile.Profile{Authorize: profile.Authorize{Login: &profile.Login{Run: tc.run}}}, HTTP: as.Client()}
			res, err := tg.Authorize(context.Background(), as.URL+"/authorize", params)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %+v", res)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if res.RedirectedTo != tc.redirected || res.Walk.Status != tc.status {
				t.Fatalf("got redirect %q status %d", res.RedirectedTo, res.Walk.Status)
			}
			if tc.redirected != "" && (res.Code() != "x" || !res.ReachedRedirect("https://client.example/cb")) {
				t.Fatalf("response params %v", res.Params)
			}
			if !strings.HasPrefix(res.Walk.Last().URL, "login: ") {
				t.Fatalf("last hop %v", res.Walk.Last())
			}
		})
	}
}

// An AS that sends the browser to a separate login app: the login command
// runs too.
func TestAuthorizeLoginApp(t *testing.T) {
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://login.example/?session=1", http.StatusFound)
	}))
	defer as.Close()
	tg := &Target{P: &profile.Profile{Authorize: profile.Authorize{Login: &profile.Login{Run: `echo "https://client.example/cb?code=y"`}}}, HTTP: as.Client()}
	res, err := tg.Authorize(context.Background(), as.URL, url.Values{"redirect_uri": {"https://client.example/cb"}})
	if err != nil || res.Code() != "y" {
		t.Fatalf("%v %+v", err, res)
	}
}

// Without a login command, or when the AS already redirected to the client,
// the walk is left as it is.
func TestAuthorizeNoLogin(t *testing.T) {
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://client.example/cb?error=access_denied", http.StatusFound)
	}))
	defer as.Close()
	tg := &Target{P: &profile.Profile{Authorize: profile.Authorize{Login: &profile.Login{Run: "exit 1"}}}, HTTP: as.Client()}
	res, err := tg.Authorize(context.Background(), as.URL, url.Values{"redirect_uri": {"https://client.example/cb"}})
	if err != nil || res.Params.Get("error") != "access_denied" {
		t.Fatalf("%v %+v", err, res)
	}
}
