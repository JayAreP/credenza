package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// User-principal sign-in run by the app instead of the session shell. The CLI
// prints a URL (and a code), the UI shows it with a copy button, you open it in
// whatever browser or profile you want. Same dirs and env as the session, so
// the token lands where the terminal will look for it.

type SignInState struct {
	Running   bool   `json:"running"`
	Done      bool   `json:"done"`
	OK        bool   `json:"ok"`
	URL       string `json:"url"`
	Code      string `json:"code"`
	NeedsCode bool   `json:"needsCode"`
	Output    string `json:"output"`
	Error     string `json:"error"`
}

type signinRun struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	out      strings.Builder
	codeSent bool
	killed   bool
	state    SignInState
}

// one at a time, wails calls in from its own goroutines
var (
	siMu sync.Mutex
	si   *signinRun
)

var (
	urlRe  = regexp.MustCompile(`https://[^\s"'<>]+`)
	codeRe = regexp.MustCompile(`[Cc]ode[:\s]+([A-Z0-9]{4,}(?:-[A-Z0-9]{4,})?)\b`)
)

// Inherited cloud vars would point the CLI somewhere else (AWS_PROFILE from a
// shell rc is the usual one), so drop them and use the session's.
func childEnv(sess map[string]string) []string {
	out := []string{"PYTHONUNBUFFERED=1"}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ours := sess[k]; ours || cloudVar(k) {
			continue
		}
		out = append(out, kv)
	}
	for _, k := range sortedKeys(sess) {
		out = append(out, k+"="+sess[k])
	}
	return out
}

func cloudVar(k string) bool {
	for _, p := range []string{"AWS_", "AZURE_", "ARM_", "CLOUDSDK_", "GOOGLE_", "KUBE"} {
		if strings.HasPrefix(strings.ToUpper(k), p) {
			return true
		}
	}
	return false
}

func (a *App) userSession(id string) (*session, *Context, error) {
	v, err := a.vault()
	if err != nil {
		return nil, nil, err
	}
	ctx, err := v.FindContext(id)
	if err != nil {
		return nil, nil, err
	}
	s, err := prepSession(v, ctx)
	if err != nil {
		return nil, nil, err
	}
	return s, ctx, nil
}

// True when the context is a user principal and its cached session doesn't
// work any more. Service principals never need this.
func (a *App) NeedsSignIn(id string) (bool, error) {
	s, ctx, err := a.userSession(id)
	if err != nil || s.act.Login == nil {
		return false, err
	}
	// aws sso with no role picked yet: get-caller-identity can't work, the
	// token is what matters
	if s.cred.Provider == "aws" && (ctx.SSOAccountID == "" || ctx.SSORoleName == "") {
		_, f, err := a.v.CredentialFields(ctx.CredentialID)
		if err != nil {
			return false, err
		}
		_, err = ssoToken(ssoHome(ctx), f["sso_start_url"])
		return err != nil, nil
	}
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, s.act.Probe[0], s.act.Probe[1:]...)
	cmd.Env = childEnv(s.env)
	cmd.Dir = s.dir
	hideWindow(cmd)
	return cmd.Run() != nil, nil
}

func (a *App) StartSignIn(id string) error {
	s, _, err := a.userSession(id)
	if err != nil {
		return err
	}
	if s.act.Login == nil {
		return errors.New("nothing to sign in to - not a user principal")
	}
	a.CancelSignIn()

	cmd := exec.Command(s.act.Login[0], s.act.Login[1:]...)
	cmd.Env = childEnv(s.env)
	cmd.Dir = s.dir
	cmd.WaitDelay = 2 * time.Second
	hideWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw

	r := &signinRun{cmd: cmd, stdin: stdin}
	r.state.Running = true
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("couldn't start %s: %w", s.act.Login[0], err)
	}
	siMu.Lock()
	si = r
	siMu.Unlock()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				r.mu.Lock()
				r.out.Write(buf[:n])
				r.parse()
				r.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		pw.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.state.Running, r.state.Done, r.state.NeedsCode = false, true, false
		r.state.OK = err == nil
		switch {
		case r.killed:
			r.state.Error = "cancelled"
		case err != nil:
			r.state.Error = lastError(r.out.String(), err)
		}
	}()
	return nil
}

func (r *signinRun) parse() {
	out := r.out.String()
	if u := urlRe.FindString(out); u != "" {
		r.state.URL = strings.TrimRight(u, ".,)")
	}
	if m := codeRe.FindStringSubmatch(out); m != nil {
		r.state.Code = m[1]
	}
	// gcloud wants the code from the browser pasted back
	r.state.NeedsCode = !r.codeSent && strings.Contains(out, "verification code")
	r.state.Output = out
	if len(out) > 6000 {
		r.state.Output = out[len(out)-6000:]
	}
}

// the line that says what went wrong, not the 40 line traceback under it
func lastError(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ERROR") || strings.HasPrefix(l, "aws: [ERROR]") || strings.Contains(l, "AADSTS") {
			return l
		}
	}
	if n := len(lines); n > 0 && strings.TrimSpace(lines[n-1]) != "" {
		return strings.TrimSpace(lines[n-1])
	}
	return err.Error()
}

func (a *App) SignInStatus() SignInState {
	siMu.Lock()
	r := si
	siMu.Unlock()
	if r == nil {
		return SignInState{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

func (a *App) SendSignInCode(code string) error {
	siMu.Lock()
	r := si
	siMu.Unlock()
	if r == nil {
		return errors.New("no sign-in running")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := io.WriteString(r.stdin, strings.TrimSpace(code)+"\n"); err != nil {
		return err
	}
	r.codeSent = true
	r.state.NeedsCode = false
	return nil
}

func (a *App) CancelSignIn() {
	siMu.Lock()
	r := si
	siMu.Unlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state.Running && r.cmd.Process != nil {
		r.killed = true
		_ = killTree(r.cmd)
	}
}

// default browser. copy the url instead to pick another one
func (a *App) OpenURL(u string) error {
	if !strings.HasPrefix(u, "https://") {
		return errors.New("only https links")
	}
	wruntime.BrowserOpenURL(a.ctx, u)
	return nil
}
