package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// AWS SSO user principals only need the portal url. After sign-in the account
// and role get picked from what the portal says you have, same list the portal
// web page shows.

type SSOAccount struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Email string   `json:"email"`
	Roles []string `json:"roles"`
}

// one per credential, the cli keys its token cache off this name so two orgs
// can't overwrite each other
func ssoSessionName(c *Credential) string { return "credenza-" + c.ID }

// portal urls get pasted straight from the address bar, #/ and all
func normStartURL(u string) string {
	u, _, _ = strings.Cut(strings.TrimSpace(u), "#")
	return strings.TrimRight(u, "/")
}

var portalRegionRe = regexp.MustCompile(`\.portal\.([a-z0-9-]+)\.app\.aws`)

// new style portal urls carry the region, the awsapps.com ones don't
func ssoRegionFor(f map[string]string) string {
	if r := strings.TrimSpace(f["sso_region"]); r != "" {
		return r
	}
	if m := portalRegionRe.FindStringSubmatch(f["sso_start_url"]); m != nil {
		return m[1]
	}
	return "us-east-1"
}

func isAWSSSO(c *Credential, f map[string]string) bool {
	return c.Provider == "aws" && c.Kind == KindUser && f["sso_start_url"] != ""
}

// where the aws cli writes its sso cache for this context
func ssoHome(ctx *Context) string {
	if ctx.Strict {
		return filepath.Join(contextDir(ctx.ID), "home")
	}
	return homeDir()
}

// Live access token out of the cli's cache. Matched on start url rather than
// the cache file name so it doesn't depend on how the cli hashes it.
func ssoToken(home, startURL string) (string, error) {
	dir := filepath.Join(home, ".aws", "sso", "cache")
	entries, _ := os.ReadDir(dir)
	want := normStartURL(startURL)
	best, bestExp := "", time.Time{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var t struct {
			StartURL    string `json:"startUrl"`
			AccessToken string `json:"accessToken"`
			ExpiresAt   string `json:"expiresAt"`
		}
		if json.Unmarshal(raw, &t) != nil || t.AccessToken == "" || normStartURL(t.StartURL) != want {
			continue
		}
		exp, err := time.Parse(time.RFC3339, t.ExpiresAt)
		if err != nil {
			exp, err = time.Parse("2006-01-02T15:04:05UTC", t.ExpiresAt)
		}
		if err != nil || time.Until(exp) < time.Minute || exp.Before(bestExp) {
			continue
		}
		best, bestExp = t.AccessToken, exp
	}
	if best == "" {
		return "", errors.New("no live AWS SSO session - sign in first")
	}
	return best, nil
}

// portal api, plain bearer token, no sigv4
func ssoGet(hc *http.Client, region, token, path string, q url.Values, out any) error {
	u := fmt.Sprintf("https://portal.sso.%s.amazonaws.com%s?%s", region, path, q.Encode())
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("x-amz-sso_bearer_token", token)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("AWS SSO %s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func listSSOAccounts(region, token string) ([]SSOAccount, error) {
	hc := &http.Client{Timeout: 20 * time.Second}
	var out []SSOAccount
	next := ""
	for {
		q := url.Values{"max_result": {"100"}}
		if next != "" {
			q.Set("next_token", next)
		}
		var page struct {
			AccountList []struct {
				AccountID    string `json:"accountId"`
				AccountName  string `json:"accountName"`
				EmailAddress string `json:"emailAddress"`
			} `json:"accountList"`
			NextToken string `json:"nextToken"`
		}
		if err := ssoGet(hc, region, token, "/assignment/accounts", q, &page); err != nil {
			return nil, err
		}
		for _, a := range page.AccountList {
			out = append(out, SSOAccount{ID: a.AccountID, Name: a.AccountName, Email: a.EmailAddress})
		}
		if next = page.NextToken; next == "" {
			break
		}
	}

	for i := range out {
		next = ""
		for {
			q := url.Values{"account_id": {out[i].ID}, "max_result": {"100"}}
			if next != "" {
				q.Set("next_token", next)
			}
			var page struct {
				RoleList []struct {
					RoleName string `json:"roleName"`
				} `json:"roleList"`
				NextToken string `json:"nextToken"`
			}
			if err := ssoGet(hc, region, token, "/assignment/roles", q, &page); err != nil {
				return nil, err
			}
			for _, r := range page.RoleList {
				out[i].Roles = append(out[i].Roles, r.RoleName)
			}
			if next = page.NextToken; next == "" {
				break
			}
		}
	}
	return out, nil
}

// Accounts and roles to pick from, or nil when the context already has one
// picked (or isn't aws sso). A single role gets picked without asking.
func (a *App) SSOChoices(id string) ([]SSOAccount, error) {
	v, err := a.vault()
	if err != nil {
		return nil, err
	}
	ctx, err := v.FindContext(id)
	if err != nil {
		return nil, err
	}
	cred, f, err := v.CredentialFields(ctx.CredentialID)
	if err != nil {
		return nil, err
	}
	if !isAWSSSO(cred, f) || (ctx.SSOAccountID != "" && ctx.SSORoleName != "") {
		return nil, nil
	}
	token, err := ssoToken(ssoHome(ctx), f["sso_start_url"])
	if err != nil {
		return nil, err
	}
	accts, err := listSSOAccounts(ssoRegionFor(f), token)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, ac := range accts {
		n += len(ac.Roles)
	}
	switch {
	case n == 0:
		return nil, errors.New("signed in, but this user has no AWS accounts assigned in the portal")
	case n == 1:
		for _, ac := range accts {
			if len(ac.Roles) == 1 {
				return nil, a.PickSSORole(id, ac.ID, ac.Roles[0])
			}
		}
	}
	return accts, nil
}

func (a *App) PickSSORole(id, account, role string) error {
	v, err := a.vault()
	if err != nil {
		return err
	}
	ctx, err := v.FindContext(id)
	if err != nil {
		return err
	}
	ctx.SSOAccountID, ctx.SSORoleName = account, role
	_, err = v.PutContext(*ctx)
	return err
}

// next launch asks again
func (a *App) ClearSSORole(id string) error { return a.PickSSORole(id, "", "") }
