package authentication

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	setupSecretPlaceholder = "setup-secret-placeholder"
	storedAccessToken      = "stored-access-placeholder"
)

// fakeS3 answers the S3 PutObject and GetObject calls the vendored SDK sends
// through http.DefaultTransport; other hosts go to the real transport.
type fakeS3 struct {
	base    http.RoundTripper
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
}

func (s *fakeS3) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.Contains(req.URL.Host, "amazonaws.com") {
		return s.base.RoundTrip(req)
	}
	key := req.URL.Host + strings.SplitN(req.URL.RequestURI(), "?", 2)[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	status, body := http.StatusOK, []byte(nil)
	switch req.Method {
	case http.MethodPut:
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		s.objects[key] = data
		s.puts++
	case http.MethodGet:
		data, ok := s.objects[key]
		if !ok {
			status, data = http.StatusNotFound, []byte(`<Error><Code>NoSuchKey</Code></Error>`)
		}
		body = data
	default:
		status = http.StatusMethodNotAllowed
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

func (s *fakeS3) putCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.puts
}

// setup points the Google token endpoint and S3 at local fakes. The token
// endpoint issues an access token named after the authorization code.
func setup(t *testing.T, params Parameters) *fakeS3 {
	t.Helper()
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "authorization_code" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token":  "access-for-" + r.Form.Get("code"),
			"refresh_token": "refresh-for-" + r.Form.Get("code"),
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	t.Cleanup(tokenServer.Close)

	origEndpoint := google.Endpoint
	google.Endpoint = oauth2.Endpoint{AuthURL: tokenServer.URL + "/auth", TokenURL: tokenServer.URL + "/token"}
	t.Cleanup(func() { google.Endpoint = origEndpoint })

	base := http.DefaultTransport
	store := &fakeS3{base: base, objects: map[string][]byte{}}
	http.DefaultTransport = store
	t.Cleanup(func() { http.DefaultTransport = base })

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	for key, value := range map[string]string{
		"OAUTH_REDIRECT_URL":    "https://app.example/authenticate/callback",
		"CLIENT_ID":             "placeholder-client-id",
		"CLIENT_SECRET":         "placeholder-client-secret",
		"OAUTH_SETUP_SECRET":    setupSecretPlaceholder,
		"AWS_S3_BUCKET":         "careaxiom-test",
		"AWS_S3_FOLDER":         "google",
		"CREDENTIALS_FILE_NAME": "credentials",
		"AWS_REGION":            "us-east-1",
		"AWS_ACCESS_KEY_ID":     "placeholder-access-key",
		"AWS_SECRET_ACCESS_KEY": "placeholder-secret-key",
	} {
		t.Setenv(key, value)
	}

	params.BaseURL = "/authenticate"
	params.OAuthScopes = []string{"https://www.googleapis.com/auth/spreadsheets"}
	New(params)

	if err := saveToken(&oauth2.Token{AccessToken: storedAccessToken, TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("storing initial credential: %v", err)
	}
	store.puts = 0
	return store
}

// login runs LoginHandler and returns its response and the state it sent to Google.
func login(t *testing.T, password string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/authenticate/login", nil)
	if password != "" {
		req.SetBasicAuth("operator", password)
	}
	rec := httptest.NewRecorder()
	LoginHandler(rec, req)
	res := rec.Result()
	state := ""
	if loc, err := url.Parse(res.Header.Get("Location")); err == nil {
		state = loc.Query().Get("state")
	}
	return res, state
}

func callback(state, code string, cookies []*http.Cookie) {
	req := httptest.NewRequest(http.MethodGet, "/authenticate/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code), nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	RedirectHandler(httptest.NewRecorder(), req)
}

func clientAccessToken(t *testing.T) string {
	t.Helper()
	var header string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("Authorization")
	}))
	defer api.Close()
	client, err := GetClient()
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	resp, err := client.Get(api.URL)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()
	return strings.TrimPrefix(header, "Bearer ")
}

func assertCredentialUnchanged(t *testing.T, store *fakeS3) {
	t.Helper()
	if n := store.putCount(); n != 0 {
		t.Fatalf("callback wrote the stored credential %d time(s)", n)
	}
	if got := clientAccessToken(t); got != storedAccessToken {
		t.Fatalf("client uses %q, want the original credential", got)
	}
}

func TestOperatorLoginStoresCredential(t *testing.T) {
	setup(t, Parameters{})

	res, state := login(t, setupSecretPlaceholder)
	if res.StatusCode != http.StatusTemporaryRedirect || state == "" {
		t.Fatalf("operator login: status %d, state %q", res.StatusCode, state)
	}
	callback(state, "operator-code", res.Cookies())

	if got := clientAccessToken(t); got != "access-for-operator-code" {
		t.Fatalf("client uses %q, want the newly authorized credential", got)
	}
}

func TestOperatorLoginUsesAuthorizeOperator(t *testing.T) {
	setup(t, Parameters{AuthorizeOperator: func(req *http.Request) bool {
		return req.Header.Get("X-Operator") == "yes"
	}})

	if res, _ := login(t, setupSecretPlaceholder); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login without operator session: status %d, want 401", res.StatusCode)
	}

	req := httptest.NewRequest(http.MethodGet, "/authenticate/login", nil)
	req.Header.Set("X-Operator", "yes")
	rec := httptest.NewRecorder()
	LoginHandler(rec, req)
	loc, _ := url.Parse(rec.Result().Header.Get("Location"))
	callback(loc.Query().Get("state"), "operator-code", rec.Result().Cookies())

	if got := clientAccessToken(t); got != "access-for-operator-code" {
		t.Fatalf("client uses %q, want the newly authorized credential", got)
	}
}

func TestLoginRequiresOperator(t *testing.T) {
	for name, password := range map[string]string{"no credentials": "", "wrong secret": "wrong-secret"} {
		t.Run(name, func(t *testing.T) {
			store := setup(t, Parameters{})

			res, state := login(t, password)
			if res.StatusCode != http.StatusUnauthorized || state != "" || len(res.Cookies()) != 0 {
				t.Fatalf("login: status %d, state %q", res.StatusCode, state)
			}
			callback(state, "other-code", res.Cookies())
			assertCredentialUnchanged(t, store)
		})
	}
}

func TestCallbackRejectsExpiredState(t *testing.T) {
	store := setup(t, Parameters{})
	res, state := login(t, setupSecretPlaceholder)

	pendingLoginsMu.Lock()
	expired := pendingLogins[state]
	expired.expires = time.Now().Add(-time.Second)
	pendingLogins[state] = expired
	pendingLoginsMu.Unlock()

	callback(state, "other-code", res.Cookies())
	assertCredentialUnchanged(t, store)
}

func TestLoginRefusedWithoutSetupSecret(t *testing.T) {
	store := setup(t, Parameters{})
	t.Setenv("OAUTH_SETUP_SECRET", "")

	res, state := login(t, "")
	if res.StatusCode != http.StatusUnauthorized || state != "" {
		t.Fatalf("login with no setup secret configured: status %d", res.StatusCode)
	}
	callback(state, "other-code", res.Cookies())
	assertCredentialUnchanged(t, store)
}

func TestCallbackRejectsStateNotBoundToBrowser(t *testing.T) {
	store := setup(t, Parameters{})
	res, state := login(t, setupSecretPlaceholder)

	callback(state, "other-code", nil)
	callback(state, "other-code", []*http.Cookie{{Name: loginCookieName, Value: "guessed"}})
	callback("why do i need you??", "other-code", res.Cookies())
	callback("", "other-code", res.Cookies())
	assertCredentialUnchanged(t, store)
}

func TestCallbackStateIsSingleUse(t *testing.T) {
	store := setup(t, Parameters{})
	res, state := login(t, setupSecretPlaceholder)

	callback(state, "operator-code", res.Cookies())
	callback(state, "other-code", res.Cookies())

	if n := store.putCount(); n != 1 {
		t.Fatalf("credential written %d times, want 1", n)
	}
	if got := clientAccessToken(t); got != "access-for-operator-code" {
		t.Fatalf("client uses %q, want the operator's credential", got)
	}
}
