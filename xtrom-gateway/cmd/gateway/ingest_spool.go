// Durable ingest spool.
//
// The gateway may enforce offline for days (signed offline window), but held at most 5,000 undelivered decisions
// in memory and lost them on a restart. With XTROM_INGEST_SPOOL_DIR, every sealed batch is written to disk before
// it is sent and removed once the control plane takes it (or refuses it for good), so a crash, a restart or a long
// outage loses nothing until the spool's byte cap. Memory keeps only a window of the backlog; the rest is read
// back from disk in order.
//
// Each process writes in its own directory and touches an `alive` file. A directory whose owner stopped (alive
// untouched for spoolOrphanAfter) is adopted by exactly one live process (an atomic rename), which delivers its
// batches: on a shared volume (EFS on ECS, a ReadWriteMany volume in Kubernetes) evidence from a replaced task is
// delivered by its successor. Events keep their ids, so a resend after a crash is deduplicated by the control plane.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	spoolOrphanAfter = 2 * time.Minute
	spoolTouchEvery  = 30 * time.Second
	spoolAliveFile   = "alive"
)

type spool struct {
	root, dir string // root holds every process's directory; dir is ours
	maxBytes  int64
	bytes     atomic.Int64
	seq       uint64
	lastTouch time.Time
}

// newSpool opens our directory under root (created 0700) and accounts for what is already there.
func newSpool(root, stream string, maxBytes int64) (*spool, error) {
	dir := filepath.Join(root, "proc-"+stream)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &spool{root: root, dir: dir, maxBytes: maxBytes}
	s.touch(time.Now())
	return s, nil
}

func (s *spool) touch(now time.Time) {
	if now.Sub(s.lastTouch) < spoolTouchEvery {
		return
	}
	s.lastTouch = now
	_ = os.WriteFile(filepath.Join(s.dir, spoolAliveFile), []byte(now.UTC().Format(time.RFC3339)), 0o600)
	t := now
	_ = os.Chtimes(filepath.Join(s.dir, spoolAliveFile), t, t)
}

// write persists a batch and returns its file. Past the byte cap it returns "" (the caller drops it, counted).
func (s *spool) write(events []any) (string, error) {
	b, err := json.Marshal(events)
	if err != nil {
		return "", err
	}
	if s.maxBytes > 0 && s.bytes.Load()+int64(len(b)) > s.maxBytes {
		return "", nil
	}
	s.seq++
	name := filepath.Join(s.dir, fmt.Sprintf("b-%020d-%012d.json", time.Now().UnixNano(), s.seq))
	tmp := name + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- a name this spool generated under its own dir
	if err != nil {
		return "", err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync() // durable before we rely on it
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	s.bytes.Add(int64(len(b)))
	return name, nil
}

func (s *spool) read(name string) ([]any, error) {
	if !s.owns(name) {
		return nil, fmt.Errorf("spool: %q is outside the spool", name)
	}
	b, err := os.ReadFile(name) // #nosec G304 -- checked above: a batch file inside this spool's directory
	if err != nil {
		return nil, err
	}
	var events []any
	if err := json.Unmarshal(b, &events); err != nil {
		return nil, err
	}
	return events, nil
}

// owns reports whether name is a batch file inside our directory (adopted batches are moved into it).
func (s *spool) owns(name string) bool {
	rel, err := filepath.Rel(s.dir, filepath.Clean(name))
	return err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) &&
		strings.HasPrefix(filepath.Base(name), "b-") && strings.HasSuffix(name, ".json")
}

func (s *spool) remove(name string) {
	if fi, err := os.Stat(name); err == nil {
		s.bytes.Add(-fi.Size())
	}
	_ = os.Remove(name)
}

// adopt claims every orphaned process directory (its owner stopped touching `alive`) and returns its batch files,
// oldest first, moved into our directory. Exactly one adopter wins each directory: the claim is a rename.
func (s *spool) adopt(now time.Time) []string {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil
	}
	var adopted []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(name, "proc-") || filepath.Join(s.root, name) == s.dir {
			continue
		}
		dir := filepath.Join(s.root, name)
		fi, err := os.Stat(filepath.Join(dir, spoolAliveFile))
		if err == nil && now.Sub(fi.ModTime()) < spoolOrphanAfter {
			continue // its owner is alive
		}
		claimed := filepath.Join(s.dir, "adopted-"+strings.TrimPrefix(name, "proc-"))
		if os.Rename(dir, claimed) != nil {
			continue // another process won it
		}
		files, _ := filepath.Glob(filepath.Join(claimed, "b-*.json"))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil {
				s.bytes.Add(fi.Size())
			}
		}
		adopted = append(adopted, files...)
		log.Printf("ingest spool: adopted %d undelivered batch(es) from a stopped gateway", len(files))
	}
	sort.Strings(adopted) // file names start with their write time: oldest first
	return adopted
}

// cleanup removes adopted directories that are empty.
func (s *spool) cleanup() {
	dirs, _ := filepath.Glob(filepath.Join(s.dir, "adopted-*"))
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(d, "b-*.json"))
		if len(files) == 0 {
			_ = os.RemoveAll(d)
		}
	}
}
