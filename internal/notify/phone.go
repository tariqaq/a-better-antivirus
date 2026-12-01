// Package notify delivers alerts: to your phone (ntfy, Pushover, Discord,
// email) from the service, and as a toast + popup on your desktop.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/report"
)

// Message is a channel-neutral alert.
type Message struct {
	Title    string
	Body     string
	Priority int // 1 (low) .. 5 (urgent)
}

// machineName is this computer's name, as alerts show it (a var for tests).
var machineName = func() string {
	h, _ := os.Hostname()
	return cleanName(h)
}

// cleanName keeps the characters computer names are made of, so a name can
// go in a mail subject or a header as it is.
func cleanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// MachineName is this computer's name, as phone alerts show it.
func MachineName() string { return machineName() }

// FromAlert builds the phone message for an alert. It names the computer,
// for whoever gets alerts from more than one (a laptop and a desktop, a
// parent's PC).
// FromAutopsy is the phone message for an autopsy that found the caught
// program had read real data (and whether any of it left).
func FromAutopsy(a *alerts.Alert) Message {
	m := Message{Title: "What " + a.ExeName() + " had already opened", Priority: 5}
	if a.Autopsy != nil && a.Autopsy.Sent == alerts.SentNothing {
		m = Message{Title: a.ExeName() + " was stopped before it sent anything", Priority: 3}
	}
	if host := machineName(); host != "" {
		m.Title += " (" + host + ")"
	}
	var b strings.Builder
	if ap := a.Autopsy; ap != nil {
		b.WriteString(ap.Headline + "\n")
		for i, st := range ap.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, st)
		}
	}
	b.WriteString("Full report, on the " + platform.PC + ": " + report.Where())
	m.Body = b.String()
	return m
}

func FromAlert(a *alerts.Alert) Message {
	m := Message{Title: a.Title, Priority: 3}
	var b strings.Builder
	host := machineName()
	if host != "" {
		m.Title += " (" + host + ")"
	}
	if a.Summary != "" {
		b.WriteString(a.Summary + "\n")
	}
	for _, h := range a.Baits {
		fmt.Fprintf(&b, "• %s %s\n", h.Access, h.Name)
	}
	for _, l := range a.Mine.Lines() {
		fmt.Fprintln(&b, l)
	}
	if a.Process != nil {
		fmt.Fprintf(&b, "Process: %s (pid %d)\n", alerts.Visible(a.ExeName()), a.Process.PID)
		if a.Process.Image != "" {
			fmt.Fprintf(&b, "Path: %s\n", alerts.Visible(a.Process.Image))
		}
		fmt.Fprintf(&b, "Signature: %s\n", a.Process.Signature)
		if o := a.Process.Origin; o != nil {
			fmt.Fprintln(&b, alerts.Visible(o.Line(a.Process.Image)))
		}
		if h := a.Process.Hosted; h != nil {
			// One short line: the file's name, never a folder (a bait's
			// path says where ABA hides them), nothing it can hide in.
			fmt.Fprintln(&b, h.Short())
		}
	}
	for _, r := range a.Actions {
		mark := "✓"
		if !r.OK {
			mark = "✗"
		}
		fmt.Fprintf(&b, "%s %s\n", mark, r.Action)
	}
	if a.Learning {
		b.WriteString("(learning mode: no action taken)\n")
	}
	fmt.Fprintf(&b, "Alert %s", a.ID)
	m.Body = b.String()
	switch a.Tier {
	case config.TierCritical:
		m.Priority = 5
	case config.TierWarn:
		m.Priority = 4
	}
	if a.Test {
		m.Title = "[TEST] " + m.Title
		m.Priority = 3
	}
	return m
}

// Sender sends messages using a dialer that survives isolation: while the PC
// is isolated DNS is blocked, so it falls back to IPs resolved earlier.
type Sender struct {
	Phone config.PhoneConfig
	cache *DialCache
}

func NewSender(p config.PhoneConfig, cache *DialCache) *Sender {
	if cache == nil {
		cache = NewDialCache(nil)
	}
	return &Sender{Phone: p, cache: cache}
}

func (s *Sender) client() *http.Client {
	tr := &http.Transport{
		DialContext:         s.cache.DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

// Hosts returns the hostnames this config talks to (for pre-resolving).
func (s *Sender) Hosts() []string {
	switch s.Phone.Kind {
	case "ntfy":
		return []string{hostOf(ntfyServer(s.Phone.Ntfy))}
	case "pushover":
		return []string{"api.pushover.net"}
	case "discord":
		return []string{hostOf(s.Phone.Discord.WebhookURL)}
	case "email":
		return []string{s.Phone.Email.Host}
	}
	return nil
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func ntfyServer(n config.NtfyConfig) string {
	if n.Server == "" {
		return "https://ntfy.sh"
	}
	return strings.TrimSuffix(n.Server, "/")
}

// Send delivers m via the configured channel. What it returns never holds
// the channel's secrets (topic, tokens, webhook, password): it's shown in
// the app, which is no place for them (see hidden).
func (s *Sender) Send(ctx context.Context, m Message) error {
	if err := s.send(ctx, m); err != nil {
		return s.hidden(err)
	}
	return nil
}

func (s *Sender) send(ctx context.Context, m Message) error {
	switch s.Phone.Kind {
	case "":
		return nil
	case "ntfy":
		return s.ntfy(ctx, m)
	case "pushover":
		return s.pushover(ctx, m)
	case "discord":
		return s.discord(ctx, m)
	case "email":
		return s.email(ctx, m)
	}
	return fmt.Errorf("unknown phone channel %q", s.Phone.Kind)
}

func (s *Sender) do(req *http.Request) error {
	resp, err := s.client().Do(req)
	if err != nil {
		// A *url.Error says the whole URL: a Discord webhook's token, an ntfy
		// topic. Only its host and what went wrong.
		var ue *url.Error
		if errors.As(err, &ue) {
			return &sendError{msg: req.URL.Host + ": " + ue.Err.Error(), err: ue.Err}
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: HTTP %d: %s", req.URL.Host, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func (s *Sender) ntfy(ctx context.Context, m Message) error {
	n := s.Phone.Ntfy
	// (Checked when it was set; this catches one set before plain http://
	// was kept to your own network: the alert and the topic would cross the
	// internet readable by anyone on the way.)
	if err := config.CheckNtfyServer(ntfyServer(n)); err != nil {
		return fmt.Errorf("not sent: %w; change it with `aba phone` (or the app's Settings)", err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", ntfyServer(n)+"/"+url.PathEscape(n.Topic), strings.NewReader(m.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", asciiHeader(m.Title))
	req.Header.Set("Priority", strconv.Itoa(m.Priority))
	req.Header.Set("Tags", "rotating_light")
	if n.Token != "" {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	return s.do(req)
}

// asciiHeader keeps header values ASCII (ntfy decodes UTF-8 bodies, not headers).
func asciiHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 128 {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Sender) pushover(ctx context.Context, m Message) error {
	p := s.Phone.Pushover
	pri := 0
	if m.Priority >= 5 {
		pri = 1
	}
	form := url.Values{"token": {p.AppToken}, "user": {p.UserKey}, "title": {m.Title}, "message": {m.Body}, "priority": {strconv.Itoa(pri)}}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.pushover.net/1/messages.json", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return s.do(req)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	n := 0
	for range s {
		if n == max {
			if max == 1 {
				return "…"
			}
			// Back up one rune to leave room for the ellipsis.
			prev := 0
			c := 0
			for j := range s {
				if c == max-1 {
					prev = j
					break
				}
				c++
			}
			return s[:prev] + "…"
		}
		n++
	}
	return s
}

func (s *Sender) discord(ctx context.Context, m Message) error {
	color := 0xF5A623
	if m.Priority >= 5 {
		color = 0xE5484D
	}
	payload := map[string]any{
		"username": "A Better Antivirus",
		"embeds":   []map[string]any{{"title": truncateRunes(m.Title, 250), "description": truncateRunes(m.Body, 4000), "color": color}},
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", s.Phone.Discord.WebhookURL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.do(req)
}

func (s *Sender) email(ctx context.Context, m Message) error {
	e := s.Phone.Email
	port := e.Port
	if port == 0 {
		port = 587
		if e.ImplicitTLS {
			port = 465
		}
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(port))
	from := e.From
	if from == "" {
		from = e.Username
	}
	msg := "From: ABA <" + from + ">\r\nTo: " + e.To + "\r\nSubject: " + m.Title +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + strings.ReplaceAll(m.Body, "\n", "\r\n")

	conn, err := s.cache.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if e.ImplicitTLS {
		conn = tls.Client(conn, &tls.Config{ServerName: e.Host})
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if !e.ImplicitTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%s doesn't offer STARTTLS; refusing to send credentials in clear text", e.Host)
		}
		if err := c.StartTLS(&tls.Config{ServerName: e.Host}); err != nil {
			return err
		}
	}
	if e.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, to := range strings.Split(e.To, ",") {
		if err := c.Rcpt(strings.TrimSpace(to)); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// DialCache remembers resolved IPs so alerts still go out when DNS is blocked.
type DialCache struct {
	mu  sync.Mutex
	ips map[string][]string
}

func NewDialCache(seed map[string][]string) *DialCache {
	c := &DialCache{ips: map[string][]string{}}
	for k, v := range seed {
		c.ips[k] = append([]string(nil), v...)
	}
	return c
}

// Snapshot returns a copy for persisting.
func (c *DialCache) Snapshot() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string][]string{}
	for k, v := range c.ips {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// Refresh resolves hosts now (call while online).
func (c *DialCache) Refresh(ctx context.Context, hosts []string) {
	for _, h := range hosts {
		if h == "" || net.ParseIP(h) != nil {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupHost(rctx, h)
		cancel()
		if err == nil && len(addrs) > 0 {
			c.mu.Lock()
			c.ips[strings.ToLower(h)] = addrs
			c.mu.Unlock()
		}
	}
}

// DialContext tries normal resolution briefly, then cached IPs.
func (c *DialCache) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, rerr := net.DefaultResolver.LookupHost(rctx, host)
	cancel()
	if rerr == nil && len(addrs) > 0 {
		c.mu.Lock()
		c.ips[strings.ToLower(host)] = addrs
		c.mu.Unlock()
	} else {
		c.mu.Lock()
		addrs = append([]string(nil), c.ips[strings.ToLower(host)]...)
		c.mu.Unlock()
		if len(addrs) == 0 {
			return nil, fmt.Errorf("resolve %s: %v (and no cached address)", host, rerr)
		}
	}
	var lastErr error
	for _, ip := range addrs {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// sendError is an error with what it says made safe to show.
type sendError struct {
	msg string
	err error
}

func (e *sendError) Error() string { return e.msg }
func (e *sendError) Unwrap() error { return e.err }

// hidden is err with every secret of the channel's taken out of what it
// says, wherever it came from (a URL in a Go error, a server echoing the
// request back).
func (s *Sender) hidden(err error) error {
	msg := err.Error()
	var ue *url.Error
	if _, ok := err.(*sendError); !ok && errors.As(err, &ue) { // ("parse \"<the URL>\": …")
		msg = "the address: " + ue.Err.Error()
	}
	for _, sec := range s.secrets() {
		if len(sec) >= 4 {
			msg = strings.ReplaceAll(msg, sec, "[hidden]")
		}
	}
	return &sendError{msg: msg, err: err}
}

// secrets are what of the channel's settings only its owner may see, longest
// first (a token inside a URL goes with the URL).
func (s *Sender) secrets() []string {
	p := s.Phone
	var out []string
	add := func(v ...string) {
		for _, x := range v {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x, url.PathEscape(x), url.QueryEscape(x))
			}
		}
	}
	switch p.Kind {
	case "ntfy":
		add(p.Ntfy.Topic, p.Ntfy.Token)
	case "pushover":
		add(p.Pushover.AppToken, p.Pushover.UserKey)
	case "discord":
		add(p.Discord.WebhookURL)
		raw := p.Discord.WebhookURL
		if i := strings.Index(raw, "://"); i >= 0 {
			raw = raw[i+3:]
		}
		if i := strings.IndexByte(raw, '/'); i >= 0 { // past the host
			for _, part := range strings.FieldsFunc(raw[i:], func(r rune) bool { return r == '/' || r == '?' || r == '&' || r == '=' }) {
				if len(part) >= 8 && part != "webhooks" { // the webhook's ID and token
					add(part)
				}
			}
		}
	case "email":
		add(p.Email.Password)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}
