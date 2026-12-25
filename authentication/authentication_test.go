package authentication_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/umar-muneer/go-careaxiom-utilities/authentication"
	"golang.org/x/oauth2"
)

const (
	testAccessToken  = "test-access-token"
	testRefreshToken = "test-refresh-token"
)

func TestGetClientDoesNotLogTokens(t *testing.T) {
	body, err := json.Marshal(&oauth2.Token{
		AccessToken:  testAccessToken,
		TokenType:    "Bearer",
		RefreshToken: testRefreshToken,
		Expiry:       time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("marshal token: %v", err)
	}
	stubStoredCredential(t, body)

	var client *http.Client
	output := captureOutput(t, func() {
		client, err = authentication.GetClient()
	})
	if err != nil {
		t.Fatalf("GetClient: %v\noutput:\n%s", err, output)
	}

	if got, want := authorizationHeader(t, client), "Bearer "+testAccessToken; got != want {
		t.Fatalf("client sent Authorization %q, want %q", got, want)
	}
	assertNoTokens(t, output)
}

func TestGetClientDoesNotLogTokensFromInvalidCredential(t *testing.T) {
	stubStoredCredential(t, []byte(`{"access_token":"`+testAccessToken+`","refresh_token":"`+testRefreshToken+`","expiry":"`+testRefreshToken+`"}`))

	var err error
	output := captureOutput(t, func() {
		_, err = authentication.GetClient()
	})
	if err == nil {
		t.Fatal("GetClient succeeded with an invalid stored credential")
	}
	assertNoTokens(t, output)
}

func assertNoTokens(t *testing.T, output string) {
	t.Helper()
	if strings.Contains(output, testAccessToken) {
		t.Errorf("GetClient output contains the access token:\n%s", output)
	}
	if strings.Contains(output, testRefreshToken) {
		t.Errorf("GetClient output contains the refresh token:\n%s", output)
	}
}

func stubStoredCredential(t *testing.T, body []byte) {
	t.Helper()
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test-aws-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-aws-secret-key")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_S3_BUCKET", "test-bucket")
	t.Setenv("AWS_S3_FOLDER", "test-folder")
	t.Setenv("CREDENTIALS_FILE_NAME", "test-credentials")
	t.Setenv("CLIENT_ID", "test-client-id")
	t.Setenv("CLIENT_SECRET", "test-client-secret")
	t.Setenv("OAUTH_REDIRECT_URL", "http://127.0.0.1/redirect")

	// filetransfer.S3IO reads through http.DefaultClient.
	originalTransport := http.DefaultClient.Transport
	http.DefaultClient.Transport = &s3StubTransport{base: http.DefaultTransport, body: body}
	t.Cleanup(func() { http.DefaultClient.Transport = originalTransport })

	authentication.New(authentication.Parameters{
		OAuthScopes: []string{"https://www.googleapis.com/auth/spreadsheets"},
	})
}

type s3StubTransport struct {
	base http.RoundTripper
	body []byte
}

func (s *s3StubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.Contains(req.URL.Host, "amazonaws.com") {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          io.NopCloser(bytes.NewReader(s.body)),
			ContentLength: int64(len(s.body)),
			Request:       req,
		}, nil
	}
	return s.base.RoundTrip(req)
}

func authorizationHeader(t *testing.T, client *http.Client) string {
	t.Helper()
	var header string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("GET with Google client: %v", err)
	}
	resp.Body.Close()
	return header
}

func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	oldStdout, oldStderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	defer func() { os.Stdout, os.Stderr = oldStdout, oldStderr }()

	done := make(chan []byte)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	fn()
	w.Close()
	return string(<-done)
}
