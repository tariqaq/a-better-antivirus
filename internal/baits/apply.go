package baits

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// legacyMarkers identify baits planted by the original PowerShell honeypot
// script, so we adopt (and later clean up) them as our own.
var legacyMarkers = []string{"j.marsh.1987@outlook.com"}

func hasLegacyMarker(b []byte) bool {
	for _, m := range legacyMarkers {
		if strings.Contains(string(b), m) {
			return true
		}
	}
	return false
}

// Create plants a bait and returns its state. A file that's already there is
// never overwritten: a bait you added yourself takes it over as it is
// (s.Adopt), a catalog bait is refused. Requires admin for audit rules.
//
// Create, Repair, Blend and Remove change files in folders that belong to the
// user while running as administrator. Each does its work through asOwner
// and bfs (blend_<os>.go, guard_<os>.go), which is how an operating system
// keeps that from being turned against it.
func Create(s Spec, u config.UserInfo, g *Gen) (bs *config.BaitState, err error) {
	files := s.Files(u)
	if len(files) == 0 {
		return create(s, u, g)
	}
	if e := asPerson(u, files[0].Path, func() { bs, err = create(s, u, g) }); e != nil {
		return &config.BaitState{ID: s.ID, Name: s.Name, Kind: s.Kind, Status: "error", CreatedAt: time.Now(), Owner: u.SID}, e
	}
	return bs, err
}

// maxAdoptText is the most of a file you make a bait that ABA keeps a copy
// of (to put it back if it's deleted, and for `aba bait show`). A bigger one
// is still a bait; it just isn't read.
const maxAdoptText = 64 << 10

func create(s Spec, u config.UserInfo, g *Gen) (*config.BaitState, error) {
	fs := newFS(u)
	bs := &config.BaitState{ID: s.ID, Name: s.Name, Kind: s.Kind, Status: "ok", CreatedAt: time.Now(), Owner: u.SID}
	created := map[string]bool{}
	for _, f := range s.Files(u) {
		dir := filepath.Dir(f.Path)
		top, err := fs.mkdirAll(dir)
		if top != "" && !created[top] {
			created[top] = true
			bs.CreatedDirs = append(bs.CreatedDirs, top)
		}
		if err != nil {
			return bs, err
		}
		bf := config.BaitFile{Path: f.Path, Audit: f.Audit}
		there, err := fs.exists(f.Path)
		if err != nil {
			return bs, err
		}
		if there && !s.Adopt {
			// Something of yours is here already (Settle and Plan keep baits
			// away from such files; this is for one that appeared since). It is
			// not a bait and never becomes one. Not opened to look: it could be
			// a bait itself, and opening one gets this program frozen.
			return bs, fmt.Errorf("%s is already there and isn't ABA's: left as it is, and %s wasn't planted", f.Path, s.Name)
		}
		if there {
			// Take over the file you chose yourself (`aba bait add <path>`):
			// only one of yours (see bfs.readOwn).
			b, _, err := fs.readOwn(f.Path, maxAdoptText)
			if err != nil {
				return bs, err
			}
			if f.Text && b != nil {
				bf.Text = string(b)
			}
			bf.Created = hasLegacyMarker(b) // the original honeypot script's: cleaned up as ABA's
		} else {
			data := f.Gen(g)
			if err := fs.writeNew(f.Path, data); err != nil {
				return bs, err
			}
			bf.Created = true
			if f.Text {
				bf.Text = string(data)
			}
			ageFile(fs, f.Path)
			fs.ownedNew(f.Path)
		}
		if f.Audit {
			if err := fs.setTripwire(f.Path); err != nil {
				return bs, fmt.Errorf("audit rule on %s: %w", f.Path, err)
			}
		}
		if fi, err := os.Stat(f.Path); err == nil {
			bf.Size, bf.ModTime = fi.Size(), fi.ModTime()
		}
		bs.Files = append(bs.Files, bf)
	}
	// Folders ABA made: owned by you and older than what's in them, like a
	// real app's. (Last, because creating a file updates its folder's dates.)
	for _, d := range bs.CreatedDirs {
		ageTree(fs, d)
	}
	return bs, nil
}

// topMissingDir returns the highest ancestor of dir that doesn't exist yet.
func topMissingDir(dir string) string {
	top := ""
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil {
			return top
		}
		top = d
		if filepath.Dir(d) == d {
			return top
		}
	}
}

// Blending in.
//
// A bait has to pass for an ordinary file at a glance, because a stealer can
// look at a file's properties (a folder listing gives them all) without
// opening it, and so without tripping anything. Things real files have that a
// freshly planted one doesn't, unless ABA takes care of them:
//
//   - an age: nothing a browser wrote was created this minute;
//   - three different timestamps: created, modified and last opened are never
//     the same instant on a file that's been used;
//   - a folder older than the files in it;
//   - you as the owner: files created by an installer running as
//     administrator belong to "Administrators", which nothing on your Desktop
//     normally does;
//   - the same indexing setting as their neighbours. (ABA used to mark baits
//     "don't index" to keep Windows Search away, which made them the only such
//     files in Documents. Windows Search is ignored by name anyway.)
//
// The logic here is the same everywhere. Reading and setting a file's dates,
// owner and indexing flag is up to the operating system: blend_<os>.go.

func jitter() time.Duration { return time.Duration(rint(1_000_000_000)) } // up to a second, to the 100 ns

// ageFile backdates a new bait: created 1 to 14 months ago, last changed some
// time after that, last opened later still.
func ageFile(fs *bfs, path string) {
	now := time.Now()
	created := now.Add(-time.Duration(30+rint(400))*24*time.Hour - time.Duration(rint(86400))*time.Second - jitter())
	age := now.Sub(created)
	written := created.Add(time.Duration(rint(int(age.Hours())*3/4+1))*time.Hour + jitter())
	accessed := written.Add(time.Duration(rint(int(now.Sub(written).Hours())/2+1))*time.Hour + jitter())
	fs.setTimes(path, created, accessed, written)
}

// ageTree makes a folder ABA created (and the folders inside it) look as old
// as its contents: created a while before its oldest entry, last changed when
// its newest was. It returns the folder's creation time.
func ageTree(fs *bfs, dir string) time.Time {
	if !fs.plainDir(dir) {
		return time.Time{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return time.Time{}
	}
	var oldest, newest time.Time
	note := func(c, w time.Time) {
		if !c.IsZero() && (oldest.IsZero() || c.Before(oldest)) {
			oldest = c
		}
		if w.After(newest) {
			newest = w
		}
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			c := ageTree(fs, p)
			note(c, c)
			continue
		}
		if c, w, ok := getTimes(p); ok {
			note(c, w)
		}
	}
	if oldest.IsZero() {
		return time.Time{}
	}
	created := oldest.Add(-time.Duration(1+rint(30*24*60))*time.Minute - jitter())
	fs.setTimes(dir, created, newest.Add(jitter()), newest.Add(jitter()))
	fs.ownedBy(dir)
	return created
}

// legacyEmptyDB is the size of the empty, table-less database older versions
// planted as "Login Data", "Cookies"…: one page, on every install.
const legacyEmptyDB = 4096

// Blend brings the baits of an install made by an older version in line with
// the list above: owner and indexing, and real-looking databases in place of
// the empty ones (see sqlite.go). Only files ABA created itself and nothing
// has written to since. It reports whether it rewrote anything.
func Blend(bs *config.BaitState, s Spec, u config.UserInfo, g *Gen) (changed bool) {
	if len(bs.Files) == 0 {
		return false
	}
	asPerson(u, bs.Files[0].Path, func() { changed = blend(bs, s, u, g) })
	return changed
}

func blend(bs *config.BaitState, s Spec, u config.UserInfo, g *Gen) (changed bool) {
	fs := newFS(u)
	gens := map[string]FileSpec{}
	if s.Files != nil {
		for _, f := range s.Files(u) {
			gens[strings.ToLower(f.Path)] = f
		}
	}
	for i := range bs.Files {
		f := &bs.Files[i]
		if !f.Created {
			continue
		}
		fi, err := os.Lstat(f.Path)
		if err != nil {
			continue
		}
		fs.ownedBy(f.Path)
		fs.indexedLikeFolder(f.Path)
		untouched := fi.Size() == f.Size && fi.ModTime().Equal(f.ModTime)
		// Older versions gave a bait one timestamp for created, modified and
		// opened alike: spread them out.
		if c, w, ok := getTimes(f.Path); ok && untouched && c.Equal(w) {
			ageFile(fs, f.Path)
			if fi2, err := os.Stat(f.Path); err == nil {
				f.ModTime, fi = fi2.ModTime(), fi2
				changed = true
			}
		}
		spec, known := gens[strings.ToLower(f.Path)]
		if !known || !untouched || f.Size != legacyEmptyDB {
			continue
		}
		data := spec.Gen(g)
		if len(data) == legacyEmptyDB || !strings.HasPrefix(string(data), "SQLite format 3") {
			continue
		}
		// Written in place: the file keeps its audit rule.
		if fs.rewrite(f.Path, data) != nil {
			continue
		}
		ageFile(fs, f.Path)
		if fi, err := os.Stat(f.Path); err == nil {
			f.Size, f.ModTime = fi.Size(), fi.ModTime()
		}
		changed = true
	}
	for _, d := range bs.CreatedDirs {
		// A folder newer than something in it is one ABA made in a hurry.
		newer := false
		if !fs.plainDir(d) {
			continue
		}
		dc, _, ok := getTimes(d)
		filepath.Walk(d, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if c, _, ok2 := getTimes(p); ok && ok2 && p != d && c.Before(dc) {
				newer = true
			}
			return nil
		})
		if newer {
			ageTree(fs, d)
		}
	}
	// Owner: only of folders ABA made itself, not of whatever else turned up
	// inside them since.
	for _, d := range madeDirs(bs) {
		fs.ownedBy(d)
	}
	return changed
}

// madeDirs lists the folders ABA made for bs: each one it recorded making
// (CreatedDirs, the highest it made on the way to a file) and those between
// it and the files ABA made below it (made at the same time).
func madeDirs(bs *config.BaitState) []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		if k := paths.Key(d); !seen[k] {
			seen[k] = true
			out = append(out, d)
		}
	}
	for _, top := range bs.CreatedDirs {
		add(top)
		for _, f := range bs.Files {
			if !f.Created {
				continue
			}
			var chain []string
			for d := filepath.Dir(f.Path); paths.Under(d, top) && !paths.Same(d, top); d = filepath.Dir(d) {
				chain = append(chain, d)
				if filepath.Dir(d) == d {
					break
				}
			}
			for i := len(chain) - 1; i >= 0; i-- {
				add(chain[i])
			}
		}
	}
	return out
}

// Problem found by Check.
type Problem struct {
	File   string
	Kind   string // missing | no-audit | modified
	Detail string
}

// Check inspects a bait without reading its contents (reading would trip it).
func Check(bs *config.BaitState) []Problem {
	var out []Problem
	for _, f := range bs.Files {
		fi, err := safeStat(f.Path)
		if isReparseErr(err) {
			out = append(out, Problem{File: f.Path, Kind: "reparse", Detail: err.Error()})
			continue
		}
		if errors.Is(err, os.ErrNotExist) {
			out = append(out, Problem{File: f.Path, Kind: "missing"})
			continue
		}
		if err != nil {
			continue
		}
		if f.Audit {
			if ok, err := HasTripwire(f.Path); err == nil && !ok {
				out = append(out, Problem{File: f.Path, Kind: "no-audit", Detail: "audit rule was stripped (an editor rewrote the file?)"})
			}
		}
		if f.Size != 0 && (fi.Size() != f.Size || !fi.ModTime().Equal(f.ModTime)) {
			out = append(out, Problem{File: f.Path, Kind: "modified", Detail: "contents changed"})
		}
	}
	return out
}

// Repair fixes problems: recreates missing files and re-applies audit rules.
func Repair(bs *config.BaitState, s Spec, u config.UserInfo, g *Gen, probs []Problem) (err error) {
	if len(probs) == 0 {
		return nil
	}
	if e := asPerson(u, probs[0].File, func() { err = repair(bs, s, u, g, probs) }); e != nil {
		return e
	}
	return err
}

func repair(bs *config.BaitState, s Spec, u config.UserInfo, g *Gen, probs []Problem) error {
	fs := newFS(u)
	specs := map[string]FileSpec{}
	for _, f := range s.Files(u) {
		specs[strings.ToLower(f.Path)] = f
	}
	var firstErr error
	for _, p := range probs {
		idx := -1
		for i := range bs.Files {
			if strings.EqualFold(bs.Files[i].Path, p.File) {
				idx = i
			}
		}
		if idx < 0 {
			continue
		}
		bf := &bs.Files[idx]
		switch p.Kind {
		case "missing":
			spec, ok := specs[strings.ToLower(p.File)]
			if !ok {
				continue
			}
			// Put back the way it was planted: through bfs, so a junction
			// planted since leads nowhere.
			_, err := fs.mkdirAll(filepath.Dir(p.File))
			data := []byte(bf.Text)
			if bf.Text == "" || !spec.Text {
				data = spec.Gen(g)
			}
			if err == nil {
				err = fs.writeNew(p.File, data)
			}
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			ageFile(fs, p.File)
			fs.ownedNew(p.File)
			bf.Created = true
			if spec.Text {
				bf.Text = string(data)
			}
			fallthrough
		case "no-audit":
			if bf.Audit {
				if err := fs.setTripwire(p.File); err != nil && firstErr == nil {
					firstErr = err
				}
			}
			if fi, err := os.Stat(p.File); err == nil {
				bf.Size, bf.ModTime = fi.Size(), fi.ModTime()
			}
		case "modified":
			// Something (you, or a real app) wrote to it: from now on we never
			// delete it, we only take our audit rule off when removing.
			bf.Created = false
			if fi, err := os.Stat(p.File); err == nil {
				bf.Size, bf.ModTime = fi.Size(), fi.ModTime()
			}
		}
	}
	return firstErr
}

// Remove takes a bait away: audit rules first (so deleting doesn't alert),
// then files ABA created, then folders it created if they're now empty.
// Adopted files the user made themselves are kept. u is the person whose
// bait it is.
func Remove(bs *config.BaitState, u config.UserInfo) (err error) {
	if len(bs.Files) == 0 {
		return remove(bs, u)
	}
	if e := asOwner(bs.Files[0].Path, func() { err = remove(bs, u) }); e != nil {
		return e
	}
	return err
}

func remove(bs *config.BaitState, u config.UserInfo) error {
	fs := newFS(u)
	var firstErr error
	for _, f := range bs.Files {
		if f.Audit {
			fs.clearTripwire(f.Path)
		}
		// Only delete a file if it's still exactly what we planted. If anything
		// rewrote it (e.g. the real app moved in and saved its own data there),
		// it's no longer ours: keep it.
		if f.Created && unchanged(f) {
			if err := removeFile(fs, f.Path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			} else if err == nil {
				// The name stays visible until every handle closes (the service's
				// instant-freeze guard lets go a moment after the delete), so wait
				// for it: callers report "removed" right after this returns.
				for try := 0; try < 20; try++ {
					if _, err := os.Lstat(f.Path); errors.Is(err, os.ErrNotExist) {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
		}
	}
	if firstErr != nil {
		// The bait stays on record with what's left of it (see removeFile's
		// callers): drop the files that are gone, or the next check would take
		// them for deleted by someone and put them back.
		left := bs.Files[:0]
		for _, f := range bs.Files {
			if _, err := os.Lstat(f.Path); err == nil {
				left = append(left, f)
			}
		}
		bs.Files = left
		return firstErr
	}
	// A just-deleted file can linger for a moment while another handle on it
	// closes (e.g. ABA's own instant-freeze guard letting go), so retry briefly.
	for i := len(bs.CreatedDirs) - 1; i >= 0; i-- {
		for try := 0; try < 5; try++ {
			if removeEmptyTree(fs, bs.CreatedDirs[i]) {
				break
			}
			if _, err := os.Stat(bs.CreatedDirs[i]); err != nil || !onlyPendingDeletes(bs.CreatedDirs[i], bs) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
	}
	return firstErr
}

// removeFile deletes path, giving a program that has it open a few seconds to
// let go. On Windows a file can't be deleted while a program has it open
// without allowing that (most do, e.g. ABA's own guard; many don't, e.g. any
// Go or C program's plain open), and the bait was often read just before it
// is removed: by a reader that was frozen, then let go or killed, and is still
// on its way out.
func removeFile(fs *bfs, path string) error {
	var err error
	for try := 0; try < 20; try++ {
		if err = fs.remove(path); err == nil || errors.Is(err, os.ErrNotExist) || !busy(err) {
			return err
		}
		time.Sleep(150 * time.Millisecond)
	}
	return err
}

// removeEmptyTree deletes dir and empty subdirectories, keeping anything with
// files in it (e.g. if the real app has since moved in).
func removeEmptyTree(fs *bfs, dir string) bool {
	if !fs.plainDir(dir) {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	// Our own files (including fake leveldb LOCK files) were already deleted by
	// Remove; anything left belongs to someone else (e.g. the real app) and
	// keeps the folder.
	empty := true
	for _, e := range entries {
		if e.IsDir() && removeEmptyTree(fs, filepath.Join(dir, e.Name())) {
			continue
		}
		empty = false
	}
	if empty {
		return fs.removeDir(dir)
	}
	return false
}

// RemoveCreatedDirs makes a last pass over folders ABA created for baits
// that are all gone now. One made for one bait can hold another's (~/.config,
// made for the first bait planted in it, holds the next one's folder too), so
// it's only empty once the last of them is removed: uninstalling left it.
// Only the folders ABA recorded making, deepest first, and only when empty:
// one an app made in there since (~/.config/autostart) keeps it.
func RemoveCreatedDirs(dirs []string, u config.UserInfo) {
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		asOwner(d, func() { newFS(u).removeDir(d) })
	}
}

// Index maps lowercase file paths to bait IDs, for event lookup.
func Index(st *config.State) map[string]string {
	m := map[string]string{}
	for id, bs := range st.Baits {
		if bs.Status == "retired" {
			continue
		}
		for _, f := range bs.Files {
			if f.Audit {
				m[paths.Key(f.Path)] = id
			}
		}
	}
	return m
}

// unchanged reports whether a bait file still has the size and timestamp we recorded.
func unchanged(f config.BaitFile) bool {
	fi, err := os.Stat(f.Path)
	if err != nil {
		return true // already gone; nothing to protect
	}
	return fi.Size() == f.Size && fi.ModTime().Equal(f.ModTime)
}

// Retire removes a decoy whose real app is now installed, plus any baits
// living inside it (e.g. fake MetaMask inside a fake browser the user now
// really uses). Returns the IDs retired.
func Retire(st *config.State, u config.UserInfo, id, why string) []string {
	bs := st.Baits[id]
	if bs == nil || bs.Status == "retired" {
		return nil
	}
	var out []string
	if spec, ok := ByID(id); ok && spec.Root != nil {
		root := spec.Root(u)
		for otherID, other := range st.Baits {
			if otherID == id || other.Status == "retired" || len(other.Files) == 0 {
				continue
			}
			if paths.Under(other.Files[0].Path, root) {
				Remove(other, u)
				other.Status, other.StatusNote, other.RetiredAt = "retired", HostRetired+why, time.Now()
				out = append(out, otherID)
			}
		}
	}
	Remove(bs, u)
	bs.Status, bs.StatusNote, bs.RetiredAt = "retired", why, time.Now()
	return append(out, id)
}

// HostRetired starts the status note of a bait retired only because the decoy
// it lived in was.
const HostRetired = "its host decoy was retired: "

// RecentlyRetired counts decoys retired in their own right within d.
func RecentlyRetired(st *config.State, d time.Duration) int {
	n := 0
	for _, bs := range st.Baits {
		if bs.Status == "retired" && !bs.RetiredAt.IsZero() && time.Since(bs.RetiredAt) < d && !strings.HasPrefix(bs.StatusNote, HostRetired) {
			n++
		}
	}
	return n
}

// onlyPendingDeletes reports whether everything left under dir is one of our
// own bait files (i.e. waiting to vanish), so it's worth retrying.
func onlyPendingDeletes(dir string, bs *config.BaitState) bool {
	ours := map[string]bool{}
	for _, f := range bs.Files {
		if f.Created {
			ours[paths.Key(f.Path)] = true
		}
	}
	only := true
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && !ours[paths.Key(p)] {
			only = false
		}
		return nil
	})
	return only
}

// Replantable says why bait bs can't be planted again with fresh fake
// content ("" when it can): only a bait whose every file ABA made, and
// still exactly as ABA left it. A file of yours you made a bait, a file
// something rewrote since (the real app may have moved in), a retired
// decoy: ABA never writes over those. Decided from each file's metadata
// alone (Lstat): never opened, which would trip it.
func Replantable(bs *config.BaitState) string {
	switch {
	case bs == nil:
		return "it isn't planted"
	case bs.Status == "retired":
		return "the real app is installed where it was, so it isn't a bait any more"
	case len(bs.Files) == 0:
		return "it has no files ABA made"
	}
	for _, f := range bs.Files {
		if !f.Created {
			return f.Path + " is a file of yours (you made it a bait): ABA never writes over it"
		}
		fi, err := os.Lstat(f.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue // gone: planted again
		}
		if err != nil {
			return fmt.Sprintf("ABA can't look at %s (%v)", f.Path, err)
		}
		if !fi.Mode().IsRegular() || fi.Size() != f.Size || !fi.ModTime().Equal(f.ModTime) {
			return f.Path + " changed after ABA made it (something else may use it now): ABA leaves it as it is"
		}
	}
	return ""
}
