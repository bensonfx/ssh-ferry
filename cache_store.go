package main

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const cacheLimit = 128 << 10
const cacheFormat = "ssh-ferry/routes/v1"

type cacheStore struct {
	dir, key string
	index    []byte
	box      cipher.AEAD
	data     routeData
	size     int
	invalid  bool
}

func cachePaths() (*cacheStore, error) {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		var err error
		base, err = os.UserCacheDir()
		if err != nil {
			return nil, err
		}
	}
	dir, err := authDir()
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(base) || !filepath.IsAbs(dir) {
		return nil, errors.New("cache paths must be absolute")
	}
	return &cacheStore{dir: filepath.Join(base, "ssh-ferry"), key: filepath.Join(filepath.Dir(dir), "cache.key")}, nil
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe directory %s", path)
	}
	return nil
}

func openCacheFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil {
		st := fi.Sys().(*syscall.Stat_t)
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			err = fmt.Errorf("expected a private regular file (0600): %s", path)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Lock only around the snapshot or the read-modify-write, never during dialing.
func withStore(fn func(*cacheStore) error) error {
	s, err := cachePaths()
	if err != nil {
		return err
	}
	if err = privateDir(s.dir); err != nil {
		return err
	}
	if err = privateDir(filepath.Dir(s.key)); err != nil {
		return err
	}
	lock, err := openCacheFile(filepath.Join(s.dir, "routes.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	return fn(s)
}

func (s *cacheStore) rotate(replace bool) error {
	key := make([]byte, 32)
	defer clear(key)
	rand.Read(key)
	return atomicPrivate(s.key, key, replace, false)
}

func (s *cacheStore) path() string { return filepath.Join(s.dir, "routes.enc") }

func (s *cacheStore) load() error {
	f, err := openCacheFile(s.key, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		if err = s.rotate(false); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		f, err = openCacheFile(s.key, os.O_RDONLY)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	key, err := io.ReadAll(io.LimitReader(f, 33))
	defer clear(key)
	if err != nil {
		return err
	}
	if len(key) != 32 {
		return errors.New("invalid cache key, use cache reset")
	}
	s.index, err = hkdf.Key(sha256.New, key, nil, cacheFormat+"/index", 32)
	if err != nil {
		return err
	}
	secret, err := hkdf.Key(sha256.New, key, nil, cacheFormat+"/data", 32)
	if err != nil {
		return err
	}
	defer clear(secret)
	s.box, err = newCipher(secret)
	if err != nil {
		return err
	}
	file, err := openCacheFile(s.path(), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, cacheLimit+1))
	if err != nil {
		return err
	}
	s.size = len(raw)
	if len(raw) <= cacheLimit {
		plain, err := s.box.Open(nil, nil, raw, []byte(cacheFormat))
		if err == nil && json.Unmarshal(plain, &s.data) == nil && len(s.data.Rows) <= 256 {
			return nil
		}
	}
	s.invalid = true
	s.data = routeData{}
	return nil
}

func (s *cacheStore) id(parts ...string) string {
	mac := hmac.New(sha256.New, s.index)
	for _, part := range parts {
		fmt.Fprintf(mac, "%d:", len(part))
		io.WriteString(mac, part)
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *cacheStore) save() error {
	raw, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	sealed := s.box.Seal(nil, nil, raw, []byte(cacheFormat))
	if len(sealed) > cacheLimit {
		return errors.New("route cache too large")
	}
	// A lost hint after a crash is harmless. Keep the atomic rename without a disk flush.
	return atomicPrivate(s.path(), sealed, true, false)
}
