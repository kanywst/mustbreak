package main

import (
	"crypto/sha256"
	"testing"
)

func TestSolvePow(t *testing.T) {
	challenge := "1:10:1796476790:Rhs5wflYb9mpiDQX:F+CSBSpalGG6FvfSUYjN8zw95z/LYd7jnnu+lYhA3wI:"
	got := solvePow(`"` + challenge + `"`)
	sum := sha256.Sum256([]byte(got))
	if got[:len(challenge)] != challenge || leadingZeros(sum[:]) < 10 {
		t.Fatalf("%s has %d leading zero bits", got, leadingZeros(sum[:]))
	}
}

func TestLoginForm(t *testing.T) {
	page := `<form action="/search"><input name="q"></form>
<form action="/ui/login/password" method="POST">
  <input type="hidden" name="gorilla.csrf.Token" value="a&amp;b">
  <input
      class="lgn-input" type="text" name="loginName" value="">
  <input type='password' name='password'>
  <input type="checkbox" name="remember" value="on">
</form>`
	action, v, ok := loginForm(page, "alice", "s3cret")
	if !ok || action != "/ui/login/password" {
		t.Fatalf("form %q %v", action, ok)
	}
	if v.Get("loginName") != "alice" || v.Get("password") != "s3cret" || v.Get("gorilla.csrf.Token") != "a&b" || v.Has("remember") || v.Has("q") {
		t.Fatalf("values %v", v)
	}
	if _, _, ok := loginForm(`<form action="/consent"><input name="ok" type="hidden"></form>`, "a", "b"); ok {
		t.Fatal("a form without credentials is not a login form")
	}
}
