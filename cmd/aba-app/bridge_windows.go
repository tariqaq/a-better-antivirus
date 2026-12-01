package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// The bridge: what the page may ask for, on top of Info, OpenElevated and
// the self-test's methods (main_windows.go). The page is not trusted (its
// WebView2 processes run with the person's ordinary rights, see
// docs/app-phase0.md): every method checks what it's given, and the only
// things it can make happen are appapi's allowlisted actions.

var errLocked = errors.New("this needs administrator rights: use Open ABA")

// actor runs the page's actions through the installed CLI.
var actor = &appapi.Actor{CLI: paths.InstalledCLI(), Exists: appapi.DiskExists, Run: appapi.RunCLI, Secrets: config.LoadSecrets}

func (p *API) full() error {
	if p.a.mode != "full" {
		return errLocked
	}
	return nil
}

// source reads ABA's files fresh (they change under the app: the service
// adds the autopsy, the CLI resolves alerts).
func (p *API) source() (*appapi.Source, error) {
	if err := p.full(); err != nil {
		return nil, err
	}
	return appapi.Load(p.a.version)
}

// Snapshot is the Home screen.
func (p *API) Snapshot() (*appapi.Snapshot, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.Snapshot(), nil
}

// Alert is the Caught screen and Full report of alert id.
func (p *API) Alert(id string) (*appapi.Alert, error) {
	if err := p.full(); err != nil {
		return nil, err
	}
	a, err := appapi.LoadAlert(id)
	if err != nil {
		return nil, err
	}
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.Alert(a), nil
}

// History is every alert.
func (p *API) History() (*appapi.History, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.History(), nil
}

// Baits is the Baits screen.
func (p *API) Baits() (*appapi.Baits, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.Baits(), nil
}

// Settings is the Settings screen.
func (p *API) Settings() (*appapi.Settings, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.Settings(), nil
}

// Catalog is every bait ABA knows, for "Add a bait" (it looks at which
// apps are installed: the page asks when that screen opens).
func (p *API) Catalog() (*appapi.Catalog, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	s.LoadPlan()
	return s.Catalog(), nil
}

// Trusted is the trusted programs, suggestions and learning mode.
func (p *API) Trusted() (*appapi.Trusted, error) {
	s, err := p.source()
	if err != nil {
		return nil, err
	}
	return s.Trusted(), nil
}

// Locked is the locked view (in either mode: it's what anyone may see).
func (p *API) Locked() *appapi.Locked {
	return appapi.LoadLocked(p.a.version, p.a.alert)
}

// Act runs one of appapi's actions.
func (p *API) Act(kind, id, arg string) appapi.Result {
	if err := p.full(); err != nil {
		return appapi.Result{OK: false, Message: err.Error()}
	}
	if p.a.selftest {
		return appapi.Result{OK: false, Message: "not during the self-test"}
	}
	if title, text, need := needsNativeConfirm(kind, id, arg); need {
		if !confirmAction(findOwnWindow(windowClass), title, text) {
			return appapi.Result{OK: false, Message: "cancelled"}
		}
	}
	res := actor.Act(kind, id, arg)
	if res.Private != nil {
		// A secret (a bait wallet's key, the ntfy topic, the canary tokens'
		// links after uninstall): shown by the app itself, in a window of its
		// own, never handed to the page (its processes run with the person's
		// ordinary rights; see docs/app-phase0.md).
		err := showPrivate(res.Private.Title, res.Private.Text)
		res.Private = nil
		switch {
		case err != nil && kind == appapi.ActUninstall: // done all the same
			res.Message += "\nCouldn't show the canary tokens' links (" + err.Error() + ")."
		case err != nil:
			return appapi.Result{OK: false, Message: "Couldn't show it: " + err.Error()}
		}
	}
	if kind == appapi.ActUninstall {
		trace("uninstall: ok %v", res.OK)
	}
	if kind == appapi.ActUninstall && res.OK {
		// ABA is gone: so is the app, once the page has said so (the links
		// were shown above: showPrivate waits for OK). The uninstall left
		// this app open for that (--from-app) and its browser data to it.
		p.a.uninstalled.Store(true)
		go func() {
			time.Sleep(8 * time.Second)
			trace("uninstall: closing the app")
			runtime.Quit(p.a.ctx)
		}()
	}
	return res
}

// Progress is what the running action (test, update) has said so far.
func (p *API) Progress() appapi.Progress {
	if p.full() != nil {
		return appapi.Progress{Events: []appapi.Event{}}
	}
	return actor.Progress()
}

// maxCopy is the most the page may put on the clipboard (a whole report).
const maxCopy = 256 << 10

// Copy puts text on the clipboard (the page itself may not: the guard
// denies it every permission).
func (p *API) Copy(text string) bool {
	if p.full() != nil || len(text) > maxCopy || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return false
	}
	return runtime.ClipboardSetText(p.a.ctx, text) == nil
}

// Pending is an alert ABA asked the app to show since the page last
// asked ("" if none): the service starts the app on a catch, and when it's
// already open, that second start leaves the alert's ID here for it.
func (p *API) Pending() string {
	if p.full() != nil {
		return ""
	}
	return takeOpenRequest()
}

// WelcomeDone: the welcome tour was seen or skipped; it doesn't come up by
// itself again (Settings opens it any time).
func (p *API) WelcomeDone() bool {
	if p.full() != nil || p.a.selftest {
		return false
	}
	seenAll()
	return markWelcomed(paths.AppWelcomedFile(), time.Now()) == nil
}

// seenAll: the welcome tour was seen, which shows the app as it is now: no
// "What's new" about any of it later.
func seenAll() {
	if err := whatsnew.MarkSeen(whatsnew.IDs()); err != nil {
		trace("what's new: %v", err)
	}
}

// WhatsNewSeen: the "What's new" card showed these items (its Info
// .whatsNew), turned on or not; they don't come up again. Only known items
// count.
func (p *API) WhatsNewSeen(ids []string) bool {
	if p.full() != nil || p.a.selftest || p.a.probe || len(ids) > 64 {
		return false
	}
	return whatsnew.MarkSeen(ids) == nil
}

// SetupLeft: the welcome tour was gone through to its end. left is what
// it still owes: what the install left that didn't get turned on (an action
// that failed). Only items the install left count (the page can't add any),
// and with nothing left the file goes: neither the tour nor Home's "Finish
// setting up" comes up by itself again.
func (p *API) SetupLeft(left []string) bool {
	if p.full() != nil || p.a.selftest {
		return false
	}
	seenAll()
	if err := markWelcomed(paths.AppWelcomedFile(), time.Now()); err != nil {
		return false
	}
	return tour.Write(stillOwed(tour.Left(), left)) == nil
}

func welcomed() bool { return welcomedAt(paths.AppWelcomedFile()) }

// ---- the open request (a second start hands its alert to the first) ----

var openMu sync.Mutex

// openRequestFile is this session's: the single-instance lock is per session,
// so is the hand-over (another person's app must not take this one's alert).
func openRequestFile() string {
	var sess uint32
	windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess)
	return paths.AppOpenRequestFile(sess)
}

type openRequest struct {
	Alert string    `json:"alert"`
	Time  time.Time `json:"time"`
}

// leaveOpenRequest is a second (elevated) start's alert, for the app
// that's already open. The folder is administrators-only, so nothing
// running as the person can put an ID there.
func leaveOpenRequest(id string) error {
	if !appapi.ValidAlertID(id) {
		return errors.New("not an alert ID")
	}
	b, _ := json.Marshal(openRequest{Alert: id, Time: time.Now()})
	tmp := openRequestFile() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, openRequestFile())
}

func takeOpenRequest() string {
	openMu.Lock()
	defer openMu.Unlock()
	b, err := os.ReadFile(openRequestFile())
	if err != nil {
		return ""
	}
	os.Remove(openRequestFile())
	var r openRequest
	if json.Unmarshal(b, &r) != nil || !appapi.ValidAlertID(r.Alert) || time.Since(r.Time) > 10*time.Minute {
		return ""
	}
	return r.Alert
}

// showPrivate shows a secret in a plain Windows message box of the app's
// own (not Wails' dialogs, which the app doesn't use): Ctrl+C copies its
// text. It waits until it's closed.
func showPrivate(title, text string) error {
	t, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return err
	}
	m, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return err
	}
	_, err = windows.MessageBox(0, m, t, windows.MB_OK|windows.MB_ICONINFORMATION|windows.MB_TOPMOST|windows.MB_SETFOREGROUND)
	return err
}
