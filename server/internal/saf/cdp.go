// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Minimal Chrome DevTools Protocol client over a stdlib WebSocket (RFC 6455),
// used to load payment pages in a real headless browser and observe what
// actually executes: scripts injected at runtime, eval'd code, and every
// network destination, including exfiltration after card entry.

package saf

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------- websocket

type wsConn struct {
	c  net.Conn
	br *bufio.Reader
	wm sync.Mutex
}

func wsDial(ctx context.Context, raw string) (*wsConn, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ws" {
		return nil, errors.New("URL DevTools invalide")
	}
	h, _, _ := net.SplitHostPort(u.Host)
	if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("DevTools doit rester en boucle locale")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	kb := make([]byte, 16)
	rand.Read(kb)
	key := base64.StdEncoding.EncodeToString(kb)
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", u.RequestURI(), u.Host, key)
	br := bufio.NewReaderSize(c, 1<<16)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		c.Close()
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		c.Close()
		return nil, fmt.Errorf("poignée de main WebSocket refusée (%d)", resp.StatusCode)
	}
	return &wsConn{c: c, br: br}, nil
}

func (w *wsConn) write(op byte, p []byte) error {
	w.wm.Lock()
	defer w.wm.Unlock()
	hdr := []byte{0x80 | op}
	n := len(p)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 1<<16:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	hdr = append(hdr, mask...)
	buf := make([]byte, n)
	for i := range p {
		buf[i] = p[i] ^ mask[i&3]
	}
	_, err := w.c.Write(append(hdr, buf...))
	return err
}

// read returns the next complete text/binary message (control frames handled).
func (w *wsConn) read() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > 64<<20 {
			return nil, errors.New("message DevTools trop volumineux")
		}
		var mask []byte
		if h[1]&0x80 != 0 {
			mask = make([]byte, 4)
			io.ReadFull(w.br, mask)
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(w.br, p); err != nil {
			return nil, err
		}
		if mask != nil {
			for i := range p {
				p[i] ^= mask[i&3]
			}
		}
		switch op {
		case 0x8:
			return nil, io.EOF
		case 0x9:
			w.write(0xA, p)
			continue
		case 0xA:
			continue
		}
		msg = append(msg, p...)
		if fin {
			return msg, nil
		}
	}
}

// ---------------------------------------------------------------- CDP

type cdpMsg struct {
	ID        int64                     `json:"id,omitempty"`
	Method    string                    `json:"method,omitempty"`
	Params    json.RawMessage           `json:"params,omitempty"`
	Result    json.RawMessage           `json:"result,omitempty"`
	Error     *struct{ Message string } `json:"error,omitempty"`
	SessionID string                    `json:"sessionId,omitempty"`
}

type cdpClient struct {
	ws      *wsConn
	seq     atomic.Int64
	mu      sync.Mutex
	pending map[int64]chan cdpMsg
	events  chan cdpMsg
	done    chan struct{}
}

func newCDP(ws *wsConn) *cdpClient {
	c := &cdpClient{ws: ws, pending: map[int64]chan cdpMsg{}, events: make(chan cdpMsg, 4096), done: make(chan struct{})}
	go func() {
		defer close(c.done)
		for {
			b, err := ws.read()
			if err != nil {
				return
			}
			var m cdpMsg
			if json.Unmarshal(b, &m) != nil {
				continue
			}
			if m.ID != 0 {
				c.mu.Lock()
				ch := c.pending[m.ID]
				delete(c.pending, m.ID)
				c.mu.Unlock()
				if ch != nil {
					ch <- m
				}
				continue
			}
			select {
			case c.events <- m:
			default: // never block the reader; a flood is itself suspicious but must not hang the scan
			}
		}
	}()
	return c
}

func (c *cdpClient) call(ctx context.Context, session, method string, params any, out any) error {
	id := c.seq.Add(1)
	ch := make(chan cdpMsg, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	if session != "" {
		req["sessionId"] = session
	}
	b, _ := json.Marshal(req)
	if err := c.ws.write(0x1, b); err != nil {
		return err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return fmt.Errorf("%s : %s", method, m.Error.Message)
		}
		if out != nil {
			return json.Unmarshal(m.Result, out)
		}
		return nil
	case <-c.done:
		return errors.New("navigateur fermé")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---------------------------------------------------------------- browser

func findBrowser(configured string) string {
	cands := []string{configured, os.Getenv("SAF_BROWSER"), "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "headless_shell",
		"/usr/lib/chromium/chromium", "/opt/google/chrome/chrome"}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

type browserProc struct {
	cmd  *exec.Cmd
	dir  string
	cdp  *cdpClient
	stop func()
}

func launchBrowser(ctx context.Context, bin, proxy string) (*browserProc, error) {
	dir, err := os.MkdirTemp("", "saf-browser-")
	if err != nil {
		return nil, err
	}
	args := []string{"--headless=new", "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1", "--user-data-dir=" + dir,
		"--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-extensions", "--disable-sync",
		"--disable-background-networking", "--disable-component-update", "--disable-dev-shm-usage", "--mute-audio",
		"--disable-domain-reliability", "--disable-client-side-phishing-detection", "--no-pings", "--disable-breakpad",
		"--disable-features=OptimizationHints,OptimizationGuideModelDownloading,OptimizationHintsFetching,OptimizationTargetPrediction,MediaRouter,Translate,AutofillServerCommunication,CertificateTransparencyComponentUpdater,InterestFeedContentSuggestions,PrivacySandboxSettings4,HttpsUpgrades,LensOverlay",
		"--safebrowsing-disable-auto-update", "--disable-default-apps",
		// browser housekeeping endpoints only: nothing leaves the bank but the page's own traffic
		"--host-resolver-rules=MAP *.gvt1.com ~NOTFOUND, MAP *.gvt2.com ~NOTFOUND, MAP update.googleapis.com ~NOTFOUND, MAP clients2.google.com ~NOTFOUND, MAP clientservices.googleapis.com ~NOTFOUND, MAP accounts.google.com ~NOTFOUND, MAP optimizationguide-pa.googleapis.com ~NOTFOUND, MAP safebrowsing.googleapis.com ~NOTFOUND, MAP content-autofill.googleapis.com ~NOTFOUND",
		"--host-rules=MAP *.gvt1.com 0.0.0.0, MAP *.gvt2.com 0.0.0.0, MAP update.googleapis.com 0.0.0.0, MAP clients2.google.com 0.0.0.0, MAP clientservices.googleapis.com 0.0.0.0, MAP accounts.google.com 0.0.0.0, MAP optimizationguide-pa.googleapis.com 0.0.0.0, MAP safebrowsing.googleapis.com 0.0.0.0, MAP content-autofill.googleapis.com 0.0.0.0",
		"--metrics-recording-only", "--password-store=basic", "--use-mock-keychain",
		"--window-size=1366,900", "about:blank"}
	if os.Geteuid() == 0 || os.Getenv("SAF_BROWSER_NO_SANDBOX") == "1" {
		args = append([]string{"--no-sandbox"}, args...) // Chromium refuses to start its sandbox as root
	}
	if proxy != "" {
		args = append([]string{"--proxy-server=" + proxy}, args...)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	bp := &browserProc{cmd: cmd, dir: dir}
	bp.stop = func() {
		cmd.Process.Kill()
		cmd.Wait()
		os.RemoveAll(dir)
	}
	wsURL := make(chan string, 1)
	exited := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		sent := false
		var tail []string
		for sc.Scan() {
			l := sc.Text()
			if !sent && strings.HasPrefix(l, "DevTools listening on ") {
				wsURL <- strings.TrimPrefix(l, "DevTools listening on ")
				sent = true
			}
			if !sent {
				if tail = append(tail, l); len(tail) > 6 {
					tail = tail[1:]
				}
			}
		}
		if !sent {
			exited <- strings.Join(tail, " | ")
		}
	}()
	select {
	case u := <-wsURL:
		ws, err := wsDial(ctx, u)
		if err != nil {
			bp.stop()
			return nil, err
		}
		bp.cdp = newCDP(ws)
		return bp, nil
	case msg := <-exited:
		bp.stop()
		if strings.Contains(msg, "No usable sandbox") || strings.Contains(msg, "sandbox") {
			return nil, fmt.Errorf("le bac à sable du navigateur ne peut pas démarrer (espaces de noms utilisateur interdits par le noyau, par exemple AppArmor sous Ubuntu 24.04) : autoriser Chromium dans AppArmor, ou exécuter le service sous un compte dédié avec SAF_BROWSER_NO_SANDBOX=1 en connaissance de cause — %s", msg)
		}
		return nil, fmt.Errorf("le navigateur s'est arrêté au démarrage : %s", msg)
	case <-time.After(20 * time.Second):
		bp.stop()
		return nil, errors.New("le navigateur n'a pas démarré (20 s)")
	case <-ctx.Done():
		bp.stop()
		return nil, ctx.Err()
	}
}

// ---------------------------------------------------------------- page run

type rtScript struct {
	Key, URL, SHA string
	Size          int
	Inline, Eval  bool
}

type rtRequest struct {
	URL, Method, Type, Origin string
	Post                      string
	AfterCard                 bool
}

type runtimeResult struct {
	Scripts  []rtScript
	Requests []rtRequest
	Exfil    []rtRequest // requests carrying the test card number off-site
	Final    string      // final URL after redirects
}

// testPAN is a Luhn-valid test number never issued to cardholders.
const testPAN = "4111111111111111"

// fillScript types test data into the page's input fields (no submission).
const fillScript = `(() => {
  const v = (el) => { const k = ((el.name||"")+" "+(el.id||"")+" "+(el.autocomplete||"")+" "+(el.placeholder||"")).toLowerCase();
    if (/cc-number|card|carte|pan|numero|number/.test(k)) return "` + testPAN + `";
    if (/cvc|cvv|crypto|csc|security/.test(k)) return "737";
    if (/exp|valid/.test(k)) return "12/30";
    if (/mail/.test(k)) return "client.test@example.com";
    if (/name|nom|holder|titulaire/.test(k)) return "CLIENT TEST";
    return null; };
  let n = 0;
  for (const el of document.querySelectorAll("input:not([type=hidden]):not([type=submit]):not([type=button])")) {
    const val = v(el); if (val === null) continue;
    el.focus();
    for (const ch of val) { el.value += ch;
      el.dispatchEvent(new KeyboardEvent("keydown", {key: ch, bubbles: true}));
      el.dispatchEvent(new KeyboardEvent("keypress", {key: ch, bubbles: true}));
      el.dispatchEvent(new InputEvent("input", {data: ch, bubbles: true}));
      el.dispatchEvent(new KeyboardEvent("keyup", {key: ch, bubbles: true})); }
    el.dispatchEvent(new Event("change", {bubbles: true}));
    el.blur(); n++;
  }
  return n; })()
//# sourceURL=saf-probe://fill`

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// carriesPAN looks for the test card number in clear, URL-encoded, spaced,
// reversed, base64 or hex form (common skimmer obfuscations).
func carriesPAN(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	if dec, err := url.QueryUnescape(s); err == nil {
		low += "\n" + strings.ToLower(dec)
	}
	rev := []byte(testPAN)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	needles := []string{testPAN, "4111 1111 1111 1111", "4111-1111-1111-1111", string(rev), fmt.Sprintf("%x", testPAN),
		base64.StdEncoding.EncodeToString([]byte(testPAN))[:16], base64.RawURLEncoding.EncodeToString([]byte(testPAN))[:16]}
	for _, n := range needles {
		if strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	// base64 of a JSON/form payload containing the PAN: decode candidate tokens
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("&=?/\"' ,:;{}[]", r) }) {
		if len(tok) < 20 {
			continue
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(tok); err == nil && strings.Contains(string(b), testPAN) {
				return true
			}
		}
	}
	return false
}

func runPage(ctx context.Context, bin, proxy, pageURL string, cardTest bool) (*runtimeResult, error) {
	bp, err := launchBrowser(ctx, bin, proxy)
	if err != nil {
		return nil, err
	}
	defer bp.stop()
	c := bp.cdp
	var tgt struct {
		TargetID string `json:"targetId"`
	}
	if err := c.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &tgt); err != nil {
		return nil, err
	}
	var att struct {
		SessionID string `json:"sessionId"`
	}
	if err := c.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": tgt.TargetID, "flatten": true}, &att); err != nil {
		return nil, err
	}
	s := att.SessionID
	for _, m := range []string{"Page.enable", "Network.enable", "Runtime.enable", "Debugger.enable"} {
		if err := c.call(ctx, s, m, nil, nil); err != nil {
			return nil, err
		}
	}
	// Service workers and HTTP cache would hide what a first-time customer gets.
	c.call(ctx, s, "Network.setCacheDisabled", map[string]any{"cacheDisabled": true}, nil)
	c.call(ctx, s, "Network.setUserAgentOverride", map[string]any{"userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}, nil)

	res := &runtimeResult{}
	type parsed struct{ id, url string }
	var scripts []parsed
	var reqIDs = map[string]int{}
	var cardTyped atomic.Bool
	loaded := make(chan struct{}, 1)
	var evMu sync.Mutex
	stopEv := make(chan struct{})
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for {
			select {
			case <-stopEv:
				return
			case m := <-c.events:
				if m.SessionID != s {
					continue
				}
				evMu.Lock()
				switch m.Method {
				case "Debugger.scriptParsed":
					var p struct {
						ScriptID string `json:"scriptId"`
						URL      string `json:"url"`
						Aux      struct {
							Type string `json:"type"`
						} `json:"executionContextAuxData"`
					}
					json.Unmarshal(m.Params, &p)
					if p.Aux.Type == "isolated" {
						break // browser-internal isolated worlds, not page code
					}
					scripts = append(scripts, parsed{p.ScriptID, p.URL})
				case "Network.requestWillBeSent":
					var p struct {
						RequestID string `json:"requestId"`
						Type      string `json:"type"`
						Request   struct {
							URL      string `json:"url"`
							Method   string `json:"method"`
							PostData string `json:"postData"`
						} `json:"request"`
					}
					json.Unmarshal(m.Params, &p)
					if strings.HasPrefix(p.Request.URL, "data:") || strings.HasPrefix(p.Request.URL, "blob:") {
						break
					}
					reqIDs[p.RequestID] = len(res.Requests)
					res.Requests = append(res.Requests, rtRequest{URL: p.Request.URL, Method: p.Request.Method, Type: strings.ToLower(p.Type),
						Origin: originOf(p.Request.URL), Post: p.Request.PostData, AfterCard: cardTyped.Load()})
				case "Network.webSocketCreated":
					var p struct {
						URL string `json:"url"`
					}
					json.Unmarshal(m.Params, &p)
					res.Requests = append(res.Requests, rtRequest{URL: p.URL, Method: "WS", Type: "websocket", Origin: originOf(p.URL), AfterCard: cardTyped.Load()})
				case "Network.webSocketFrameSent":
					var p struct {
						Response struct {
							PayloadData string `json:"payloadData"`
						} `json:"response"`
					}
					json.Unmarshal(m.Params, &p)
					if carriesPAN(p.Response.PayloadData) && len(res.Requests) > 0 {
						for i := len(res.Requests) - 1; i >= 0; i-- {
							if res.Requests[i].Type == "websocket" {
								res.Requests[i].Post += p.Response.PayloadData
								res.Requests[i].AfterCard = true
								break
							}
						}
					}
				case "Page.loadEventFired":
					select {
					case loaded <- struct{}{}:
					default:
					}
				}
				evMu.Unlock()
			}
		}
	}()

	var nav struct {
		ErrorText string `json:"errorText"`
	}
	if err := c.call(ctx, s, "Page.navigate", map[string]any{"url": pageURL}, &nav); err != nil {
		return nil, err
	}
	if nav.ErrorText != "" {
		return nil, fmt.Errorf("chargement impossible : %s", nav.ErrorText)
	}
	select {
	case <-loaded:
	case <-time.After(30 * time.Second):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	time.Sleep(4 * time.Second) // late loaders, tag managers, timers
	if cardTest {
		cardTyped.Store(true)
		c.call(ctx, s, "Runtime.evaluate", map[string]any{"expression": fillScript, "returnByValue": true}, nil)
		time.Sleep(5 * time.Second)
	}
	var loc struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	c.call(ctx, s, "Runtime.evaluate", map[string]any{"expression": "location.href\n//# sourceURL=saf-probe://loc", "returnByValue": true}, &loc)
	res.Final = loc.Result.Value

	evMu.Lock()
	sc := append([]parsed(nil), scripts...)
	evMu.Unlock()
	// Fetch post bodies not inlined in the event (large or streamed bodies).
	evMu.Lock()
	reqs := append([]rtRequest(nil), res.Requests...)
	ids := map[string]int{}
	for k, v := range reqIDs {
		ids[k] = v
	}
	evMu.Unlock()
	for id, i := range ids {
		if reqs[i].Post == "" && (reqs[i].Method == "POST" || reqs[i].Method == "PUT") {
			var pd struct {
				PostData string `json:"postData"`
			}
			if c.call(ctx, s, "Network.getRequestPostData", map[string]any{"requestId": id}, &pd) == nil {
				reqs[i].Post = pd.PostData
			}
		}
	}
	close(stopEv)
	<-evDone
	res.Requests = reqs

	pageOrigin := originOf(nz(res.Final, pageURL))
	seen := map[string]bool{}
	for _, p := range sc {
		var src struct {
			ScriptSource string `json:"scriptSource"`
		}
		if c.call(ctx, s, "Debugger.getScriptSource", map[string]any{"scriptId": p.id}, &src) != nil {
			continue
		}
		code := src.ScriptSource
		if strings.TrimSpace(code) == "" || strings.HasPrefix(p.url, "chrome-extension://") || strings.HasPrefix(p.url, "devtools://") || strings.HasPrefix(p.url, "saf-probe://") {
			continue
		}
		rs := rtScript{URL: p.url, Size: len(code)}
		samePage := p.url == pageURL || p.url == res.Final || strings.SplitN(p.url, "#", 2)[0] == strings.SplitN(nz(res.Final, pageURL), "#", 2)[0]
		switch {
		case p.url == "":
			rs.Inline, rs.Eval = true, true
			rs.Key, rs.SHA = inlineKey(code)
		case samePage:
			rs.Inline = true
			rs.Key, rs.SHA = inlineKey(code)
		default:
			rs.Key, rs.SHA = p.url, sha256Hex([]byte(code))
		}
		if seen[rs.Key] {
			continue
		}
		seen[rs.Key] = true
		res.Scripts = append(res.Scripts, rs)
	}
	for _, r := range res.Requests {
		if r.AfterCard && r.Origin != pageOrigin && (carriesPAN(r.URL) || carriesPAN(r.Post)) {
			res.Exfil = append(res.Exfil, r)
		}
	}
	return res, nil
}
