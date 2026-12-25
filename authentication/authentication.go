package authentication

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"encoding/json"
	"errors"

	"github.com/umar-muneer/go-careaxiom-utilities/filetransfer"

	"golang.org/x/net/context"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	html = `<html>
            <body>
              <a href="/authenticate/login">Log in with Google</a>
            </body>
          </html>`
	baseURL         = "/authenticate"
	credentialsFile = "lunch.credentials"
)

var oauthConfig = &oauth2.Config{}

/*Parameters authentication parameters to use this package with multiple different projects*/
type Parameters struct {
	LoginPageHTML string
	OAuthScopes   []string
	BaseURL       string
	// AuthorizeOperator reports whether a login request comes from an operator
	// allowed to replace the stored Google credential. When nil, LoginHandler
	// requires HTTP basic auth with the OAUTH_SETUP_SECRET password, and refuses
	// every login if that variable is empty.
	AuthorizeOperator func(req *http.Request) bool
}

var parameters = Parameters{}

/*New set authentication parameters*/
func New(params Parameters) {
	parameters = params
	oauthConfig = &oauth2.Config{
		RedirectURL:  os.Getenv("OAUTH_REDIRECT_URL"),
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		Scopes:       parameters.OAuthScopes,
		Endpoint:     google.Endpoint,
	}
}

const (
	loginCookieName = "google_login"
	loginTTL        = 10 * time.Minute
)

type pendingLogin struct {
	binding string
	expires time.Time
}

// pendingLogins holds the state of each operator-authorized login until its
// callback consumes it.
var (
	pendingLoginsMu sync.Mutex
	pendingLogins   = map[string]pendingLogin{}
)

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func operatorAuthorized(req *http.Request) bool {
	if parameters.AuthorizeOperator != nil {
		return parameters.AuthorizeOperator(req)
	}
	secret := os.Getenv("OAUTH_SETUP_SECRET")
	if secret == "" {
		return false
	}
	_, password, ok := req.BasicAuth()
	return ok && subtle.ConstantTimeCompare([]byte(password), []byte(secret)) == 1
}

func beginLogin() (state string, binding string, err error) {
	if state, err = randomToken(); err != nil {
		return "", "", err
	}
	if binding, err = randomToken(); err != nil {
		return "", "", err
	}
	now := time.Now()
	pendingLoginsMu.Lock()
	defer pendingLoginsMu.Unlock()
	for key, login := range pendingLogins {
		if now.After(login.expires) {
			delete(pendingLogins, key)
		}
	}
	pendingLogins[state] = pendingLogin{binding: binding, expires: now.Add(loginTTL)}
	return state, binding, nil
}

// consumeLogin removes the pending login for state and reports whether it was
// issued to the browser presenting binding and has not expired.
func consumeLogin(state, binding string) bool {
	if state == "" || binding == "" {
		return false
	}
	pendingLoginsMu.Lock()
	login, ok := pendingLogins[state]
	if ok {
		delete(pendingLogins, state)
	}
	pendingLoginsMu.Unlock()
	return ok && time.Now().Before(login.expires) &&
		subtle.ConstantTimeCompare([]byte(login.binding), []byte(binding)) == 1
}

func saveToken(token *oauth2.Token) error {
	fmt.Println("saving token to file")
	file, err := os.Create(credentialsFile)
	if err != nil {
		errorText := "cannot create token credentials file"
		fmt.Println(errorText)
		return errors.New(errorText)
	}
	defer file.Close()
	s3Folder := os.Getenv("AWS_S3_FOLDER")
	credentialFileName := os.Getenv("CREDENTIALS_FILE_NAME")

	if s3Folder == "" || credentialFileName == "" {
		return errors.New("credential file name or folder key missing")
	}
	s3Writer := &filetransfer.S3IO{
		Bucket: os.Getenv("AWS_S3_BUCKET"),
		Key:    s3Folder + "/" + credentialFileName,
	}
	writeError := json.NewEncoder(s3Writer).Encode(token)
	if writeError != nil {
		return writeError
	}
	return nil
}

func loadToken() (*oauth2.Token, error) {
	fmt.Println("loading token from file")

	s3Folder := os.Getenv("AWS_S3_FOLDER")
	credentialFileName := os.Getenv("CREDENTIALS_FILE_NAME")

	if s3Folder == "" || credentialFileName == "" {
		return nil, errors.New("credential file name or folder key missing")
	}
	s3Reader := &filetransfer.S3IO{
		Bucket: os.Getenv("AWS_S3_BUCKET"),
		// Key:    "whats-for-lunch/lunch.credentials",
		Key: s3Folder + "/" + credentialFileName,
	}
	token := &oauth2.Token{}
	decodeErr := json.NewDecoder(s3Reader).Decode(token)
	return token, decodeErr
}

/*GetClient get an http client to talk to google spreadsheets*/
func GetClient() (*http.Client, error) {
	token, err := loadToken()
	if err != nil {
		fmt.Println("error while loading token", err.Error())
		return nil, errors.New("refresh token not found, cannot proceed further")
	}
	client := oauthConfig.Client(context.Background(), token)
	fmt.Println("RT:", token.RefreshToken, ", AT:", token.AccessToken, ", Expiry:", token.Expiry)
	return client, nil
}

/*LoginHandler main controller method which redirects the browser to a page to authorize the app*/
func LoginHandler(res http.ResponseWriter, req *http.Request) {
	if !operatorAuthorized(req) {
		fmt.Println("refusing google login from unauthorized caller")
		if parameters.AuthorizeOperator == nil {
			res.Header().Set("WWW-Authenticate", `Basic realm="google-login"`)
		}
		http.Error(res, "unauthorized", http.StatusUnauthorized)
		return
	}
	state, binding, err := beginLogin()
	if err != nil {
		http.Error(res, "cannot start login", http.StatusInternalServerError)
		return
	}
	http.SetCookie(res, &http.Cookie{
		Name:     loginCookieName,
		Value:    binding,
		Path:     "/",
		MaxAge:   int(loginTTL / time.Second),
		HttpOnly: true,
		Secure:   strings.HasPrefix(oauthConfig.RedirectURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	url := oauthConfig.AuthCodeURL(state)
	http.Redirect(res, req, url, http.StatusTemporaryRedirect)
}

/*RedirectHandler this is where the google page redirects to send the token information*/
func RedirectHandler(res http.ResponseWriter, req *http.Request) {
	binding := ""
	if cookie, err := req.Cookie(loginCookieName); err == nil {
		binding = cookie.Value
	}
	http.SetCookie(res, &http.Cookie{Name: loginCookieName, Value: "", Path: "/", MaxAge: -1})
	if !consumeLogin(req.FormValue("state"), binding) {
		fmt.Println("invalid state variable received")
		http.Redirect(res, req, parameters.BaseURL, http.StatusTemporaryRedirect)
		return
	}
	token, err := oauthConfig.Exchange(context.Background(), req.FormValue("code"))
	if err != nil {
		fmt.Println("failed to receive token")
		http.Error(res, "failed to receive token", http.StatusInternalServerError)
		return
	}
	saveErr := saveToken(token)
	if saveErr != nil {
		fmt.Println(saveErr)
		http.Error(res, "cannot save token to file", http.StatusInternalServerError)
	}
}

/*BaseHandler used to launch the entire authentication process*/
func BaseHandler(res http.ResponseWriter, req *http.Request) {
	fmt.Println("printing base authentication page")
	fmt.Fprintf(res, parameters.LoginPageHTML)
}
