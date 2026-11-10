package main

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Pass/fail plus a short line for the UI. Never carries secret material.
type TestResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

func pass(f string, a ...any) TestResult { return TestResult{true, fmt.Sprintf(f, a...)} }
func fail(f string, a ...any) TestResult { return TestResult{false, fmt.Sprintf(f, a...)} }

// Same idea as Anvil's TestCredential.ps1 - plain REST against each provider,
// no CLIs. Credentials have no target (that's on the context) so this only
// proves the principal authenticates.
func TestCredential(v *Vault, id string) TestResult {
	c, f, err := v.CredentialFields(id)
	if err != nil {
		return fail("%v", err)
	}
	hc := &http.Client{Timeout: 20 * time.Second}

	switch c.Provider {
	case "azurerm":
		if c.Kind == KindUser {
			return testAzureTenant(hc, f["tenant_id"])
		}
		return testAzure(hc, f)
	case "aws":
		if c.Kind == KindUser {
			return fail("SSO credentials sign in at launch - nothing stored to test.")
		}
		return testAWS(hc, f)
	case "google":
		if c.Kind == KindUser {
			return fail("User credentials sign in at launch - nothing stored to test.")
		}
		return testGoogle(hc, f)
	case "kubernetes":
		return testKube(f)
	}
	return fail("testing isn't supported for %q credentials", c.Provider)
}

// User principal only stores a tenant, so check the tenant exists.
func testAzureTenant(hc *http.Client, tenant string) TestResult {
	if tenant == "" {
		return fail("Tenant ID is required")
	}
	r, err := hc.Get("https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/v2.0/.well-known/openid-configuration")
	if err != nil {
		return fail("could not reach Entra ID: %v", err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		return fail("tenant %s not found: %s", tenant, errText(body))
	}
	return pass("Tenant %s exists. Sign-in happens at launch.", tenant)
}

func testAzure(hc *http.Client, f map[string]string) TestResult {
	switch {
	case f["tenant_id"] == "":
		return fail("Tenant ID is required")
	case f["client_id"] == "":
		return fail("Client ID is required")
	case f["client_secret"] == "" && f["client_certificate_path"] != "":
		return fail("Certificate auth can't be tested here yet - only client secrets.")
	case f["client_secret"] == "":
		return fail("Client Secret is required")
	}

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {f["client_id"]},
		"client_secret": {f["client_secret"]},
		"scope":         {"https://management.azure.com/.default"},
	}
	r, err := hc.PostForm("https://login.microsoftonline.com/"+url.PathEscape(f["tenant_id"])+"/oauth2/v2.0/token", form)
	if err != nil {
		return fail("could not reach Entra ID: %v", err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		return fail("Azure login failed: %s", errText(body))
	}
	return pass("Service principal %s authenticated against tenant %s.", f["client_id"], f["tenant_id"])
}

// sts:GetCallerIdentity, sigv4 by hand so there's no sdk dependency.
func testAWS(hc *http.Client, f map[string]string) TestResult {
	akid, sk, stok := f["access_key_id"], f["secret_access_key"], f["session_token"]
	if akid == "" || sk == "" {
		return fail("Access Key ID and Secret Access Key are both required")
	}

	const host, region = "sts.amazonaws.com", "us-east-1"
	payload := "Action=GetCallerIdentity&Version=2011-06-15"
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")

	canonHeaders := "host:" + host + "\nx-amz-date:" + amzDate + "\n"
	signed := "host;x-amz-date"
	if stok != "" {
		canonHeaders += "x-amz-security-token:" + stok + "\n"
		signed += ";x-amz-security-token"
	}
	canonReq := "POST\n/\n\n" + canonHeaders + "\n" + signed + "\n" + sha256hex(payload)
	scope := day + "/" + region + "/sts/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256hex(canonReq)

	k := hmacSHA256([]byte("AWS4"+sk), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "sts")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))

	req, _ := http.NewRequest("POST", "https://"+host+"/", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+akid+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
	if stok != "" {
		req.Header.Set("X-Amz-Security-Token", stok)
	}

	r, err := hc.Do(req)
	if err != nil {
		return fail("could not reach AWS STS: %v", err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		return fail("AWS auth failed: %s", errText(body))
	}

	var out struct {
		Arn     string `xml:"GetCallerIdentityResult>Arn"`
		Account string `xml:"GetCallerIdentityResult>Account"`
	}
	xml.Unmarshal(body, &out)
	return pass("Authenticated as %s (account %s).", out.Arn, out.Account)
}

// signed jwt -> token exchange, same flow gcloud uses for a key file
func testGoogle(hc *http.Client, f map[string]string) TestResult {
	var sa struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if f["credentials"] == "" {
		return fail("Service Account JSON is required")
	}
	if err := json.Unmarshal([]byte(f["credentials"]), &sa); err != nil {
		return fail("Service Account JSON isn't valid JSON")
	}
	if sa.ClientEmail == "" || sa.PrivateKey == "" {
		return fail("JSON is missing client_email/private_key - paste the whole key file")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token"
	}

	key, err := parseRSAKey(sa.PrivateKey)
	if err != nil {
		return fail("private_key: %v", err)
	}

	iat := time.Now().Unix()
	b64 := base64.RawURLEncoding.EncodeToString
	claims, _ := json.Marshal(map[string]any{
		"iss":   sa.ClientEmail,
		"scope": "https://www.googleapis.com/auth/cloud-platform",
		"aud":   sa.TokenURI,
		"iat":   iat,
		"exp":   iat + 3600,
	})
	input := b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		return fail("signing failed: %v", err)
	}

	r, err := hc.PostForm(sa.TokenURI, url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {input + "." + b64(sig)},
	})
	if err != nil {
		return fail("could not reach Google: %v", err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 {
		return fail("GCP auth failed: %s", errText(body))
	}
	return pass("Authenticated as %s.", sa.ClientEmail)
}

// Unlike Anvil this can pin the stored CA. No CA = system roots, so a private
// cluster CA fails loudly instead of the token going to an unverified host.
func testKube(f map[string]string) TestResult {
	khost, tok := strings.TrimRight(f["host"], "/"), f["token"]
	if khost == "" || tok == "" {
		return fail("API Server and Token are both required")
	}

	tr := &http.Transport{}
	pinned := false
	if ca := f["cluster_ca_certificate"]; ca != "" {
		pemData := []byte(ca)
		// kubeconfig hands out certificate-authority-data as base64
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ca)); err == nil {
			pemData = dec
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return fail("Cluster CA Cert isn't a valid PEM or base64 PEM")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		pinned = true
	}
	hc := &http.Client{Timeout: 20 * time.Second, Transport: tr}

	req, _ := http.NewRequest("GET", khost+"/api/v1/namespaces?limit=1", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	r, err := hc.Do(req)
	if err != nil {
		return fail("could not reach %s: %v", khost, err)
	}
	r.Body.Close()

	note := " TLS verified against the stored CA."
	if !pinned {
		note = " TLS verified against system roots."
	}
	switch {
	case r.StatusCode >= 200 && r.StatusCode < 300:
		return pass("Authenticated to %s.%s", khost, note)
	case r.StatusCode == 403:
		// token was accepted, it just can't list namespaces
		return pass("Token accepted by %s but it can't list namespaces (RBAC).%s", khost, note)
	case r.StatusCode == 401:
		return fail("%s rejected the token (401).", khost)
	}
	return fail("%s returned HTTP %d.", khost, r.StatusCode)
}

func parseRSAKey(p string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("not an RSA key")
	}
	return x509.ParsePKCS1PrivateKey(blk.Bytes)
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// Providers put the real reason in the body. json for azure/google, xml for aws.
func errText(body []byte) string {
	var j struct {
		Desc  string `json:"error_description"`
		Error any    `json:"error"`
	}
	if json.Unmarshal(body, &j) == nil {
		if j.Desc != "" {
			// entra appends trace/correlation ids on new lines, first line is enough
			return strings.SplitN(j.Desc, "\r\n", 2)[0]
		}
		if s, ok := j.Error.(string); ok && s != "" {
			return s
		}
	}
	var x struct {
		Message string `xml:"Error>Message"`
	}
	if xml.Unmarshal(body, &x) == nil && x.Message != "" {
		return x.Message
	}
	s := strings.Join(strings.Fields(string(body)), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
