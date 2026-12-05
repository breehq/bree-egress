// Package gitgw is Bree's git gateway (ADR 0017): it serves git's smart HTTP
// protocol to sandboxes and forwards each request to the repository's
// provider with a credential the core chooses for it. It holds no credential
// and caches none; every request is the core's decision.
package gitgw

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/breehq/bree-egress/internal/corecall"
)

const (
	UploadPack  = "git-upload-pack"
	ReceivePack = "git-receive-pack"

	maxCommandBytes = 1 << 20
	maxCommands     = 1000
	maxDrainBytes   = 1 << 30
)

type Gateway struct {
	// CoreURL is bree-core's base URL.
	CoreURL string
	// TokenFile holds this pod's projected service-account token (audience bree-core).
	TokenFile string
	// Core calls the core; Upstream calls providers and must not follow redirects.
	Core     *http.Client
	Upstream *http.Client
	// Slots bounds concurrent requests.
	Slots chan struct{}

	reports sync.WaitGroup
}

// Wait returns once every push report in flight has been sent, or ctx ends.
func (g *Gateway) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		g.reports.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// NewUpstreamClient is a client for providers: no overall timeout, since packs
// can be large, and redirects aren't followed with a credential attached.
func NewUpstreamClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 5 * time.Minute
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Update is one ref update in a push.
type Update struct {
	Old string `json:"old"`
	New string `json:"new"`
	Ref string `json:"ref"`
}

type route struct {
	repository string
	op         string
	service    string
}

var segment = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func parseRoute(r *http.Request) (route, bool) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(parts) < 4 || !strings.HasSuffix(parts[2], ".git") {
		return route{}, false
	}
	host, owner, name := parts[0], parts[1], strings.TrimSuffix(parts[2], ".git")
	for _, s := range []string{host, owner, name} {
		if !segment.MatchString(s) || s == "." || s == ".." || strings.Contains(s, "..") {
			return route{}, false
		}
	}
	rt := route{repository: host + "/" + owner + "/" + name, op: strings.Join(parts[3:], "/")}
	switch {
	case rt.op == "info/refs" && r.Method == http.MethodGet:
		rt.service = r.URL.Query().Get("service")
		if rt.service != UploadPack && rt.service != ReceivePack {
			return route{}, false
		}
	case (rt.op == UploadPack || rt.op == ReceivePack) && r.Method == http.MethodPost:
		rt.service = rt.op
	default:
		return route{}, false
	}
	return rt, true
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, ok := parseRoute(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	log := slog.With("repository", rt.repository, "service", rt.service, "op", rt.op)

	actor, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || actor == "" {
		log.Warn("refused: no actor token")
		http.Error(w, "no actor token", http.StatusUnauthorized)
		return
	}

	if g.Slots != nil {
		select {
		case g.Slots <- struct{}{}:
			defer func() { <-g.Slots }()
		default:
			log.Warn("refused: too many requests")
			http.Error(w, "the git gateway is busy; try again", http.StatusServiceUnavailable)
			return
		}
	}

	var body io.Reader = r.Body
	length := r.ContentLength
	var updates []Update
	var caps []string
	if rt.op == ReceivePack {
		if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "malformed gzip body", http.StatusBadRequest)
				return
			}
			defer zr.Close()
			body = zr
			length = -1
		}
		var prefix []byte
		var rest *bufio.Reader
		var err error
		updates, caps, prefix, rest, err = readCommands(body)
		if err != nil {
			log.Warn("refused: malformed push", "error", err)
			http.Error(w, "malformed push: "+err.Error(), http.StatusBadRequest)
			return
		}
		body = io.MultiReader(bytes.NewReader(prefix), rest)
	}

	d, err := g.authorize(r.Context(), actor, rt, updates)
	var denied *denial
	switch {
	case errors.As(err, &denied):
		log.Info("denied", "status", denied.status, "reason", denied.message)
		g.deny(w, rt, updates, caps, body, denied)
		return
	case err != nil:
		log.Error("refused: no decision from the core", "error", err)
		http.Error(w, "the git gateway can't reach Bree; try again", http.StatusBadGateway)
		return
	}
	log = log.With("decision_id", d.DecisionID)

	status, err := g.forward(w, r, rt, d, body, length)
	if err != nil {
		log.Error("forward failed", "error", err, "status", status)
	} else {
		log.Info("forwarded", "status", status)
	}
	if rt.op == ReceivePack {
		g.reports.Go(func() { g.report(d.DecisionID, status) })
	}
}

type decision struct {
	Upstream   string `json:"upstream"`
	Username   string `json:"username"`
	Token      string `json:"token"`
	DecisionID string `json:"decision_id"`
}

type denial struct {
	status  int
	message string
}

func (d *denial) Error() string { return d.message }

func (g *Gateway) authorize(ctx context.Context, actor string, rt route, updates []Update) (*decision, error) {
	req := map[string]any{"actor_token": actor, "repository": rt.repository, "service": rt.service}
	if rt.op == ReceivePack {
		req["updates"] = updates
	}
	// Safe to repeat: each decision is only read and audited, and one whose
	// reply was lost is never used.
	code, raw, err := g.callCore(ctx, "/internal/v0/git/authorize", req, corecall.OnRefusedOrReset)
	if err != nil {
		return nil, err
	}
	switch code {
	case http.StatusOK:
		var d decision
		if err := json.Unmarshal(raw, &d); err != nil || d.Upstream == "" || d.Token == "" || d.DecisionID == "" {
			return nil, fmt.Errorf("the core's decision is incomplete")
		}
		if !strings.HasPrefix(d.Upstream, "https://") && !strings.HasPrefix(d.Upstream, "http://") {
			return nil, fmt.Errorf("the core's upstream isn't an HTTP URL")
		}
		return &d, nil
	case http.StatusForbidden, http.StatusUnauthorized:
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Message == "" {
			e.Message = "Bree refused this request"
		}
		return nil, &denial{status: code, message: e.Message}
	default:
		return nil, fmt.Errorf("the core answered %d", code)
	}
}

// coreBudget bounds each call to the core, a retry included.
const coreBudget = 10 * time.Second

func (g *Gateway) callCore(ctx context.Context, path string, body any, retry corecall.Retry) (int, []byte, error) {
	token, err := os.ReadFile(g.TokenFile)
	if err != nil {
		return 0, nil, fmt.Errorf("reading the service-account token: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, coreBudget)
	defer cancel()
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(g.CoreURL, "/")+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := corecall.Do(g.Core, req, retry)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, nil, fmt.Errorf("reading the core's reply: %w", err)
	}
	return resp.StatusCode, raw, nil
}

// report tells the core how a push ended. Only a refused connection is
// retried: after a reset the core may have recorded the push already, and
// recording it again would audit a second push.
func (g *Gateway) report(decisionID string, status int) {
	code, _, err := g.callCore(context.Background(), "/internal/v0/git/report", map[string]any{"decision_id": decisionID, "status": status}, corecall.OnRefused)
	if err != nil {
		slog.Warn("push report failed", "decision_id", decisionID, "error", err)
		return
	}
	if code/100 != 2 {
		slog.Warn("push report refused", "decision_id", decisionID, "status", code)
	}
}

var passHeaders = []string{"Content-Type", "Accept", "Git-Protocol", "User-Agent"}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, rt route, d *decision, body io.Reader, length int64) (int, error) {
	target := strings.TrimRight(d.Upstream, "/") + "/" + rt.op
	if rt.op == "info/refs" {
		target += "?service=" + rt.service
	}
	var reqBody io.Reader
	if r.Method == http.MethodPost {
		reqBody = body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, reqBody)
	if err != nil {
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return http.StatusBadGateway, err
	}
	if reqBody != nil && length > 0 {
		req.ContentLength = length
	}
	for _, h := range passHeaders {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	// A push's body was decompressed to read its commands.
	if rt.op != ReceivePack {
		if v := r.Header.Get("Content-Encoding"); v != "" {
			req.Header.Set("Content-Encoding", v)
		}
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(d.Username+":"+d.Token)))

	resp, err := g.Upstream.Do(req)
	if err != nil {
		http.Error(w, "the provider can't be reached", http.StatusBadGateway)
		return http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Cache-Control", "Content-Encoding", "Expires", "Pragma"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	err = copyFlushing(w, resp.Body)
	return resp.StatusCode, err
}

func copyFlushing(w http.ResponseWriter, r io.Reader) error {
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			_ = rc.Flush()
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// deny answers in git's own terms, so the agent sees the core's reason: a
// rejected ref for a push, an ERR line for a ref advertisement.
func (g *Gateway) deny(w http.ResponseWriter, rt route, updates []Update, caps []string, body io.Reader, d *denial) {
	msg := oneLine(d.message)
	switch {
	case rt.op == ReceivePack && len(updates) > 0:
		// The client sends the whole pack before it reads the answer.
		_, _ = io.Copy(io.Discard, io.LimitReader(body, maxDrainBytes))
		var report bytes.Buffer
		report.WriteString(pkt("unpack ok\n"))
		for _, u := range updates {
			report.WriteString(pkt("ng " + u.Ref + " " + msg + "\n"))
		}
		report.WriteString("0000")
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if band := sideband(caps); band > 0 {
			data := report.Bytes()
			for len(data) > 0 {
				n := min(len(data), band)
				io.WriteString(w, pkt("\x01"+string(data[:n])))
				data = data[n:]
			}
			io.WriteString(w, "0000")
			return
		}
		w.Write(report.Bytes())
	case rt.op == "info/refs":
		w.Header().Set("Content-Type", "application/x-"+rt.service+"-advertisement")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, pkt("# service="+rt.service+"\n")+"0000"+pkt("ERR "+msg+"\n"))
	default:
		http.Error(w, msg, http.StatusForbidden)
	}
}

func sideband(caps []string) int {
	for _, c := range caps {
		if c == "side-band-64k" {
			return 65515
		}
	}
	for _, c := range caps {
		if c == "side-band" {
			return 995
		}
	}
	return 0
}

func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 500 {
		s = s[:500]
	}
	return s
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

var oid = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// readCommands reads a push's command section: its ref updates and the
// client's capabilities. It returns the bytes it read and the rest of the
// stream, so both can be forwarded unchanged.
func readCommands(r io.Reader) ([]Update, []string, []byte, *bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var raw bytes.Buffer
	var updates []Update
	var caps []string
	first := true
	for {
		if raw.Len() > maxCommandBytes {
			return nil, nil, nil, nil, errors.New("the command section is too large")
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(br, head); err != nil {
			return nil, nil, nil, nil, errors.New("the command section ended early")
		}
		raw.Write(head)
		var n int
		if _, err := fmt.Sscanf(string(head), "%04x", &n); err != nil {
			return nil, nil, nil, nil, errors.New("bad pkt-line length")
		}
		if n == 0 {
			break
		}
		if n < 4 || n > 65520 {
			return nil, nil, nil, nil, errors.New("bad pkt-line length")
		}
		data := make([]byte, n-4)
		if _, err := io.ReadFull(br, data); err != nil {
			return nil, nil, nil, nil, errors.New("the command section ended early")
		}
		raw.Write(data)
		line := strings.TrimSuffix(string(data), "\n")
		if strings.HasPrefix(line, "shallow ") {
			continue
		}
		if first {
			first = false
			if cmd, c, ok := strings.Cut(line, "\x00"); ok {
				line = cmd
				caps = strings.Fields(c)
			}
			if strings.HasPrefix(line, "push-cert") {
				return nil, nil, nil, nil, errors.New("signed pushes aren't supported")
			}
		}
		f := strings.Fields(line)
		if len(f) != 3 || !oid.MatchString(f[0]) || !oid.MatchString(f[1]) || !strings.HasPrefix(f[2], "refs/") {
			return nil, nil, nil, nil, fmt.Errorf("bad command %q", line)
		}
		updates = append(updates, Update{Old: f[0], New: f[1], Ref: f[2]})
		if len(updates) > maxCommands {
			return nil, nil, nil, nil, errors.New("too many ref updates")
		}
	}
	if len(updates) == 0 {
		return nil, nil, nil, nil, errors.New("a push with no ref updates")
	}
	return updates, caps, raw.Bytes(), br, nil
}
