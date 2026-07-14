package internal

import (
	"reflect"
	"testing"
)

func TestSelectChangedServers(t *testing.T) {
	local := []Server{
		{Domain: "a.com", Snippet: "foo", Cert: Cert{Certificate: "certA", PrivateKey: "keyA"}},
		{Domain: "b.com", Snippet: "bar", Cert: Cert{Certificate: "certB", PrivateKey: "keyB"}},
	}
	remote := []Server{
		{Domain: "a.com", Snippet: "foo", Cert: Cert{Certificate: "certA", PrivateKey: "keyA"}}, // unchanged
		{Domain: "b.com", Snippet: "baz", Cert: Cert{Certificate: "certB", PrivateKey: "keyB"}}, // changed
		{Domain: "c.com", Snippet: "qux", Cert: Cert{Certificate: "certC", PrivateKey: "keyC"}}, // new
	}

	expected := []Server{
		{Domain: "b.com", Snippet: "baz", Cert: Cert{Certificate: "certB", PrivateKey: "keyB"}},
		{Domain: "c.com", Snippet: "qux", Cert: Cert{Certificate: "certC", PrivateKey: "keyC"}},
	}

	changed := SelectChangedServers(local, remote)
	if !reflect.DeepEqual(changed, expected) {
		t.Errorf("Expected %v, got %v", expected, changed)
	}
}

func TestSelectRemovedServers(t *testing.T) {
	local := []Server{
		{Domain: "a.com"},
		{Domain: "b.com"},
		{Domain: "c.com"},
	}
	remote := []Server{
		{Domain: "a.com"},
		{Domain: "c.com"},
	}

	expected := []Server{
		{Domain: "b.com"},
	}

	removed := SelectRemovedServers(local, remote)
	if !reflect.DeepEqual(removed, expected) {
		t.Errorf("Expected %v, got %v", expected, removed)
	}
}

func TestFillTemplateVars(t *testing.T) {
	s := Server{
		Domain:  "*.example.site",
		Snippet: "cert={{ .CertFile }} key={{ .KeyFile }} dir={{ .CertsPath }} domain={{ .Domain }}",
	}
	if err := s.FillTemplate("/etc/nginx/certs"); err != nil {
		t.Fatalf("FillTemplate: %v", err)
	}
	want := "cert=/etc/nginx/certs/example.site.crt key=/etc/nginx/certs/example.site.key dir=/etc/nginx/certs domain=*.example.site"
	if s.Snippet != want {
		t.Errorf("got %q, want %q", s.Snippet, want)
	}
}
