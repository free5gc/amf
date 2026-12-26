package consumer

import (
	"net/url"
	"testing"
)

func TestAusfAuthCtxID(t *testing.T) {
	const root = "/nausf-auth/v1/ue-authentications/"
	for _, op := range []string{"5g-aka-confirmation", "eap-session"} {
		for _, prefix := range []string{"", "/operator-a", "/region/operator-a"} {
			t.Run(op+prefix, func(t *testing.T) {
				uri, err := url.Parse("https://ausf.example.com" + prefix + root + "ctx-42/" + op + "?next=/a/b")
				if err != nil {
					t.Fatal(err)
				}
				id, err := ausfAuthCtxID(uri, op)
				if err != nil || id != "ctx-42" {
					t.Fatalf("got (%q, %v), want (ctx-42, nil)", id, err)
				}
			})
		}
	}
}

func TestAusfAuthCtxIDInvalidPath(t *testing.T) {
	for _, path := range []string{
		"/eap-session",
		"/ue-authentications//eap-session",
		"/other/ctx-42/eap-session",
		"/ue-authentications/ctx-42/5g-aka-confirmation",
		"/ue-authentications/ctx-42/eap-session/",
	} {
		if _, err := ausfAuthCtxID(&url.URL{Path: path}, "eap-session"); err == nil {
			t.Errorf("expected an error for %q", path)
		}
	}
}
