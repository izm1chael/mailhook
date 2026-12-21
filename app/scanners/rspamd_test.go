package scanners

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izm1chael/mailhook/pipeline"
)

func TestActionToVerdict(t *testing.T) {
	cases := map[string]string{
		"":                 "clean",
		"no action":        "clean",
		"accept":           "clean",
		"reject":           "malicious",
		"soft reject":      "suspicious",
		"add header":       "suspicious",
		"rewrite subject":  "suspicious",
		"greylist":         "suspicious",
		"future action xy": "suspicious", // unknown must never map to clean
	}
	for action, want := range cases {
		if got := actionToVerdict(action); got != want {
			t.Errorf("actionToVerdict(%q) = %q, want %q", action, got, want)
		}
	}
}

func TestRspamd_NonOKStatusIsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Valid JSON with a 500 status: without the status check this would
		// decode and be reported as clean.
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"score": 0, "action": "no action", "symbols": {}}`)
	}))
	defer srv.Close()

	r := NewRspamd(srv.URL, newTestLogger())
	res := r.Scan(context.Background(), &pipeline.Email{Raw: []byte("Subject: x\r\n\r\nbody")})
	if res.Verdict != "error" {
		t.Errorf("Verdict = %q, want \"error\" for HTTP 500", res.Verdict)
	}
}

func TestRspamd_SoftRejectIsSuspicious(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"score": 12, "action": "soft reject", "symbols": {}}`)
	}))
	defer srv.Close()

	r := NewRspamd(srv.URL, newTestLogger())
	res := r.Scan(context.Background(), &pipeline.Email{Raw: []byte("Subject: x\r\n\r\nbody")})
	if res.Verdict != "suspicious" {
		t.Errorf("Verdict = %q, want \"suspicious\" for soft reject", res.Verdict)
	}
}
