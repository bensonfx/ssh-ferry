// Command bundle creates reproducible release archives from a fixed allowlist.
package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"log"
	"os"
	"path/filepath"
)

func main() {
	for _, path := range os.Args[1:] {
		if err := bundle(path); err != nil {
			log.Fatal(err)
		}
	}
}

func bundle(path string) (err error) {
	f, err := os.Create(path + ".tar.gz")
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, src := range []string{path, "README.md", "config.example.json"} {
		name, mode := src, int64(0644)
		if src == path {
			name, mode = "ssh-ferry", 0755
		}
		if err := add(tw, src, filepath.Base(path)+"/"+name, mode); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return nil
}

func add(tw *tar.Writer, src, name string, mode int64) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: info.Size()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}
