// Package profile reads the target-specific setup: which test clients exist,
// how to get a code or a token, where mustbreak's own listener is reachable.
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

type Profile struct {
	// Authorization server under test (as, rs).
	Issuer string `yaml:"issuer"`

	PublicClient       *Client `yaml:"public_client"`
	ConfidentialClient *Client `yaml:"confidential_client"`

	// Authorize says how to get a code without a human: extra query
	// parameters and which hosts the login may redirect through.
	Authorize Authorize `yaml:"authorize"`

	// Listen is mustbreak's own listener: CIMD documents, the canary for
	// fetches, the ID-JAG issuer's JWKS, the upstream API for MB-04, and the
	// hostile server in client mode.
	Listen string `yaml:"listen"`
	// PublicURL is how the target reaches Listen. Defaults to http(s)://Listen.
	PublicURL string `yaml:"public_url"`
	// PrivateURL is a URL on Listen whose host resolves to a special-use
	// address from the target's point of view (MB-05).
	PrivateURL string `yaml:"private_url"`
	TLS        *TLS   `yaml:"tls"`

	IDJAG *IDJAG `yaml:"idjag"`

	Registration Registration `yaml:"registration"`

	// Resource server under test (rs).
	Resource string `yaml:"resource"`
	RS       RS     `yaml:"rs"`

	// Client under test (client).
	Client ClientUnderTest `yaml:"client"`

	PDP PDP `yaml:"pdp"`
}

type Client struct {
	ID          string `yaml:"id"`
	Secret      string `yaml:"secret"`
	RedirectURI string `yaml:"redirect_uri"`
	// AuthMethod is client_secret_basic (default) or client_secret_post.
	AuthMethod string `yaml:"auth_method"`
}

type Authorize struct {
	Params      map[string]string `yaml:"params"`
	Scope       string            `yaml:"scope"`
	FollowHosts []string          `yaml:"follow_hosts"`
	// Login logs in when the AS answers with a page, or sends the browser
	// somewhere other than the client, instead of redirecting to it.
	Login *Login `yaml:"login"`
}

// Login is a command for an AS whose login a redirect walk cannot get
// through (a form, a single-page app). {url} is the whole authorization
// request. The command logs in as a test user and prints, as its last line,
// the Location the AS finally redirected to, or "HTTP <status>" if it ended
// on another response.
type Login struct {
	Run     string        `yaml:"run"`
	Timeout time.Duration `yaml:"timeout"`
}

type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

type IDJAG struct {
	// Issuer is the IdP the AS trusts. mustbreak signs as it. Defaults to the
	// public URL; the JWKS is served at {public_url}/jwks.
	Issuer string `yaml:"issuer"`
	// Key is a PEM private key (RSA or EC P-256) the AS already trusts. When
	// empty, mustbreak generates one and serves it at {public_url}/jwks.
	Key      string `yaml:"key"`
	KeyID    string `yaml:"key_id"`
	Subject  string `yaml:"subject"`
	Audience string `yaml:"audience"` // defaults to the issuer under test
	Resource string `yaml:"resource"`
	Scope    string `yaml:"scope"`
}

type Registration struct {
	InitialAccessToken string `yaml:"initial_access_token"`
}

type RS struct {
	Tokens Tokens `yaml:"tokens"`
	// OtherResource is the resource a wrong-audience token is requested for.
	OtherResource string `yaml:"other_resource"`
	// Request is "mcp" (an MCP initialize, the default) or "get".
	Request  string    `yaml:"request"`
	Upstream *Upstream `yaml:"upstream"`
	// Scope asked for with client_credentials.
	Scope string `yaml:"scope"`
}

type Tokens struct {
	Valid         string `yaml:"valid"`
	OtherResource string `yaml:"other_resource"`
}

// Upstream configures MB-04: a tool that makes the server call an API, which
// the server under test must be configured to find at {public_url}/upstream.
type Upstream struct {
	Tool      string         `yaml:"tool"`
	Arguments map[string]any `yaml:"arguments"`
}

type ClientUnderTest struct {
	// LoginURL starts a login at a web client; mustbreak acts as the browser.
	LoginURL string `yaml:"login_url"`
	// Run is a command run once per attempt; {url} is the hostile MCP URL.
	Run  string        `yaml:"run"`
	Wait time.Duration `yaml:"wait"`
	// RFC9207 says the client implements RFC 9207, so MB-13 applies to a
	// web client too. MCP clients are bound by it regardless.
	RFC9207 bool `yaml:"rfc9207"`
	// Downstream is a client of the client under test, for a client that is
	// itself an AS (dex). MB-17 reads the UserInfo values from the ID Token
	// it gets.
	Downstream *Downstream `yaml:"downstream"`
}

type Downstream struct {
	TokenURL    string `yaml:"token_url"`
	ID          string `yaml:"id"`
	Secret      string `yaml:"secret"`
	RedirectURI string `yaml:"redirect_uri"`
}

type PDP struct {
	URL      string         `yaml:"url"`
	Token    string         `yaml:"token"`
	Subject  map[string]any `yaml:"subject"`
	Resource map[string]any `yaml:"resource"`
	Action   map[string]any `yaml:"action"`
}

func Load(path string) (*Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func Parse(b []byte) (*Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("profile: %w", err)
	}
	return &p, nil
}
