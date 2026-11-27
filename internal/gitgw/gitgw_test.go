package gitgw

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const actorJWT = "actor-jwt-not-for-upstream"

func git(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := git(t, dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

type upstream struct {
	url  string
	root string
	mu   sync.Mutex
	auth []string
}

func (u *upstream) seen() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.auth...)
}

// serveUpstream publishes a bare repository over git's smart HTTP protocol, pushes allowed.
func serveUpstream(t *testing.T) *upstream {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git isn't installed")
	}
	root := t.TempDir()
	work := filepath.Join(root, "work")
	mustGit(t, root, "init", "-q", "-b", "main", work)
	os.WriteFile(filepath.Join(work, "README.md"), []byte("hello\n"), 0o644)
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-q", "-m", "first")
	mustGit(t, root, "clone", "-q", "--bare", work, filepath.Join(root, "repo.git"))
	mustGit(t, filepath.Join(root, "repo.git"), "config", "http.receivepack", "true")

	u := &upstream{root: root}
	backend := &cgi.Handler{Path: bin, Args: []string{"http-backend"}, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.auth = append(u.auth, r.Header.Get("Authorization"))
		u.mu.Unlock()
		if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:upstream-token")) {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	u.url = srv.URL + "/repo.git"
	return u
}

type authorizeReq struct {
	ActorToken string   `json:"actor_token"`
	Repository string   `json:"repository"`
	Service    string   `json:"service"`
	Updates    []Update `json:"updates"`
}

type core struct {
	mu       sync.Mutex
	requests []authorizeReq
	reports  []map[string]any
	coreAuth []string
	decide   func(authorizeReq) (int, any)
}

func (c *core) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.coreAuth = append(c.coreAuth, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/internal/v0/git/authorize":
			var a authorizeReq
			json.NewDecoder(r.Body).Decode(&a)
			c.requests = append(c.requests, a)
			status, body := c.decide(a)
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		case "/internal/v0/git/report":
			var m map[string]any
			json.NewDecoder(r.Body).Decode(&m)
			c.reports = append(c.reports, m)
		default:
			t.Errorf("unexpected core call %s", r.URL.Path)
		}
	})
}

func allow(up *upstream) func(authorizeReq) (int, any) {
	return func(a authorizeReq) (int, any) {
		if a.ActorToken != actorJWT {
			return 401, map[string]string{"error": "unauthorized", "message": "bad actor token"}
		}
		for _, u := range a.Updates {
			if !strings.HasPrefix(u.Ref, "refs/heads/bree/") {
				return 403, map[string]string{"error": "forbidden", "message": "pushes to " + u.Ref + " aren't allowed here"}
			}
		}
		return 200, map[string]string{"upstream": up.url, "username": "x-access-token", "token": "upstream-token", "decision_id": "d-1"}
	}
}

func gateway(t *testing.T, c *core) *httptest.Server {
	t.Helper()
	coreSrv := httptest.NewServer(c.handler(t))
	t.Cleanup(coreSrv.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte("sa-token\n"), 0o600)
	g := &Gateway{CoreURL: coreSrv.URL, TokenFile: tokenFile, Core: coreSrv.Client(), Upstream: NewUpstreamClient(), Slots: make(chan struct{}, 8)}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv
}

func authed() []string {
	return []string{"-c", "http.extraHeader=Authorization: Bearer " + actorJWT}
}

func TestCloneAndPushThroughTheGateway(t *testing.T) {
	up := serveUpstream(t)
	c := &core{decide: allow(up)}
	gw := gateway(t, c)
	remote := gw.URL + "/example.test/acme/repo.git"
	dir := t.TempDir()

	mustGit(t, dir, append(authed(), "clone", "-q", remote, "clone")...)
	work := filepath.Join(dir, "clone")
	if b, _ := os.ReadFile(filepath.Join(work, "README.md")); string(b) != "hello\n" {
		t.Fatalf("README %q", b)
	}

	os.WriteFile(filepath.Join(work, "change.txt"), []byte("new\n"), 0o644)
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-q", "-m", "change")
	mustGit(t, work, append(authed(), "push", "-q", "origin", "HEAD:refs/heads/bree/change")...)
	if out := mustGit(t, filepath.Join(up.root, "repo.git"), "rev-parse", "refs/heads/bree/change"); len(strings.TrimSpace(out)) != 40 {
		t.Fatalf("the pushed branch is missing upstream: %q", out)
	}

	out, err := git(t, work, append(authed(), "push", "origin", "HEAD:refs/heads/main")...)
	if err == nil {
		t.Fatal("a push to main went through")
	}
	if !strings.Contains(out, "[remote rejected]") || !strings.Contains(out, "pushes to refs/heads/main aren't allowed here") {
		t.Fatalf("the rejection doesn't carry the core's reason:\n%s", out)
	}
	if main := strings.TrimSpace(mustGit(t, filepath.Join(up.root, "repo.git"), "rev-parse", "main")); main == strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD")) {
		t.Fatal("main moved upstream")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	var pushes []authorizeReq
	for _, r := range c.requests {
		if r.Repository != "example.test/acme/repo" {
			t.Fatalf("repository %q", r.Repository)
		}
		if len(r.Updates) > 0 {
			pushes = append(pushes, r)
		}
	}
	if len(pushes) != 2 || pushes[0].Updates[0].Ref != "refs/heads/bree/change" || pushes[0].Service != ReceivePack {
		t.Fatalf("push decisions %+v", pushes)
	}
	for _, a := range c.coreAuth {
		if a != "Bearer sa-token" {
			t.Fatalf("the core saw %q", a)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(c.reports) == 0 && time.Now().Before(deadline) {
		c.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		c.mu.Lock()
	}
	if len(c.reports) != 1 || c.reports[0]["decision_id"] != "d-1" || c.reports[0]["status"] != float64(200) {
		t.Fatalf("reports %+v", c.reports)
	}
	for _, a := range up.seen() {
		if strings.Contains(a, actorJWT) || !strings.HasPrefix(a, "Basic ") {
			t.Fatalf("upstream saw %q", a)
		}
	}
}

func TestARefusedAdvertisementSaysWhy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git isn't installed")
	}
	c := &core{decide: func(authorizeReq) (int, any) {
		return 403, map[string]string{"error": "forbidden", "message": "link your github account first: bree auth link github"}
	}}
	gw := gateway(t, c)
	out, err := git(t, t.TempDir(), append(authed(), "clone", gw.URL+"/example.test/acme/repo.git", "x")...)
	if err == nil || !strings.Contains(out, "link your github account first") {
		t.Fatalf("err %v, out:\n%s", err, out)
	}
}

func TestOnlyGitsSmartHTTPIsServed(t *testing.T) {
	c := &core{decide: func(authorizeReq) (int, any) { return 500, nil }}
	gw := gateway(t, c)
	for _, path := range []string{
		"/", "/example.test/acme/repo.git", "/example.test/acme/repo.git/HEAD",
		"/example.test/acme/repo.git/info/refs", "/example.test/acme/repo.git/info/refs?service=git-upload-archive",
		"/example.test/../repo.git/info/refs?service=git-upload-pack", "/a/b/c/info/refs?service=git-upload-pack",
		"/exa%2Fmple/acme/repo.git/info/refs?service=git-upload-pack",
	} {
		resp, err := http.Get(gw.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s answered %d", path, resp.StatusCode)
		}
	}
	resp, _ := http.Post(gw.URL+"/example.test/acme/repo.git/info/refs?service=git-upload-pack", "text/plain", nil)
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("POST info/refs answered %d", resp.StatusCode)
	}
	if len(c.requests) != 0 {
		t.Fatal("the core was asked about an unserved path")
	}
}

func TestNoActorTokenIs401(t *testing.T) {
	c := &core{decide: func(authorizeReq) (int, any) { return 200, nil }}
	gw := gateway(t, c)
	resp, _ := http.Get(gw.URL + "/example.test/acme/repo.git/info/refs?service=git-upload-pack")
	resp.Body.Close()
	if resp.StatusCode != 401 || len(c.requests) != 0 {
		t.Fatalf("status %d, core asked %d times", resp.StatusCode, len(c.requests))
	}
}

func TestNoCoreIsNoAccess(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tokenFile, []byte("sa"), 0o600)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	g := &Gateway{CoreURL: dead.URL, TokenFile: tokenFile, Core: &http.Client{Timeout: time.Second}, Upstream: NewUpstreamClient()}
	srv := httptest.NewServer(g)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/example.test/acme/repo.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("Authorization", "Bearer x")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}

	// An unexpected answer is no decision either.
	odd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer odd.Close()
	g.CoreURL = odd.URL
	resp, _ = http.DefaultClient.Do(req.Clone(req.Context()))
	resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("status %d after a 500", resp.StatusCode)
	}
}

func TestReadCommands(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	body := pkt("shallow "+a+"\n") + pkt(a+" "+b+" refs/heads/bree/x\x00report-status side-band-64k agent=git/2\n") +
		pkt(strings.Repeat("0", 40)+" "+b+" refs/heads/bree/y\n") + "0000" + "PACKDATA"
	updates, caps, prefix, rest, err := readCommands(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(updates) != 2 || updates[0].Ref != "refs/heads/bree/x" || updates[1].Old != strings.Repeat("0", 40) {
		t.Fatalf("updates %+v", updates)
	}
	if sideband(caps) != 65515 {
		t.Fatalf("caps %v", caps)
	}
	tail, _ := io.ReadAll(rest)
	if string(prefix)+string(tail) != body {
		t.Fatal("the forwarded body differs from what was sent")
	}

	for _, bad := range []string{"", "0000", pkt("nonsense\n") + "0000", "zzzz", pkt("push-cert\x00caps\n") + "0000"} {
		if _, _, _, _, err := readCommands(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAGzippedPushIsReadAndForwardedPlain(t *testing.T) {
	var gotEncoding string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEncoding = r.Header.Get("Content-Encoding")
		w.WriteHeader(200)
	}))
	defer plain.Close()
	c := &core{decide: func(a authorizeReq) (int, any) {
		if len(a.Updates) != 1 || a.Updates[0].Ref != "refs/heads/bree/z" {
			return 403, map[string]string{"message": "unexpected"}
		}
		return 200, map[string]string{"upstream": plain.URL + "/repo.git", "username": "u", "token": "t", "decision_id": "d"}
	}}
	gw := gateway(t, c)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	io.WriteString(zw, pkt(strings.Repeat("0", 40)+" "+strings.Repeat("b", 40)+" refs/heads/bree/z\x00report-status\n")+"0000PACK")
	zw.Close()
	req, _ := http.NewRequest("POST", gw.URL+"/example.test/acme/repo.git/git-receive-pack", &zb)
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || gotEncoding != "" {
		t.Fatalf("status %d, upstream encoding %q", resp.StatusCode, gotEncoding)
	}
}
