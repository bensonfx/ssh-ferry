package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

// sf1 = base64url(salt[16] || random AES-GCM nonce || ciphertext || tag).
// Password derivation runs only when issuing or unlocking a token.
const tokenPrefix = "sf1:"
const saltSize = 16

func unlockCode(path string, in io.Reader, stderr io.Writer, confirm bool) ([]byte, error) {
	var code []byte
	var err error
	if path != "" {
		info, e := os.Lstat(path)
		if e != nil {
			return nil, e
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
			return nil, errors.New("use a private unlock code file (chmod 600)")
		}
		code, err = os.ReadFile(path)
		code = bytes.TrimSuffix(bytes.TrimSuffix(code, []byte("\n")), []byte("\r"))
	} else {
		code, err = readSecret(in, stderr, false, "Unlock passphrase (at least 12 characters): ")
	}
	if err != nil {
		return nil, err
	}
	if len([]rune(string(code))) < 12 || bytes.ContainsAny(code, "\r\n") {
		clear(code)
		return nil, errors.New("use a separate unlock passphrase of at least 12 characters")
	}
	if confirm && path == "" {
		again, e := readSecret(in, stderr, false, "Confirm unlock passphrase: ")
		defer clear(again)
		if e != nil || subtle.ConstantTimeCompare(code, again) != 1 {
			clear(code)
			return nil, errors.New("unlock passphrases do not match")
		}
	}
	return code, nil
}

func tokenKey(code, salt []byte) []byte {
	return argon2.IDKey(code, salt, 3, 64*1024, 4, 32)
}

func makeToken(scope string, plain, code []byte) (string, error) {
	_, pw, _ := bytes.Cut(plain, []byte(":"))
	if bytes.Equal(pw, code) {
		return "", errors.New("the unlock passphrase must differ from the proxy password")
	}
	salt := make([]byte, saltSize)
	rand.Read(salt)
	key := tokenKey(code, salt)
	defer clear(key)
	aead, err := newCipher(key)
	if err != nil {
		return "", err
	}
	data := aead.Seal(salt, nil, plain, []byte(tokenPrefix+scope))
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func parseToken(raw string) ([]byte, string, error) {
	encoded, ok := strings.CutPrefix(raw, tokenPrefix)
	if !ok {
		return nil, "", errors.New("set an sf1 token in proxy_auth or PROXY_AUTH first")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) < saltSize+12+16+1 {
		return nil, "", errors.New("invalid sf1 token")
	}
	path, err := keyPath()
	if err != nil {
		return nil, "", err
	}
	return data, filepath.Join(filepath.Dir(path), "unlocked", fmt.Sprintf("%x.key", sha256.Sum256(data))), nil
}

func decryptToken(scope string, data, key []byte) ([]byte, error) {
	aead, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nil, data[saltSize:], []byte(tokenPrefix+scope))
	if err != nil {
		return nil, errors.New("credential verification failed, check passphrase, token and proxy")
	}
	return plain, nil
}

// Cache just this token's derived key, never the passphrase. ProxyCommand
// must not read prompts from SSH's stdin or perform a KDF on every login.
func manageToken(scope, raw, action, path string, in io.Reader, stderr io.Writer) error {
	data, file, err := parseToken(raw)
	if err != nil {
		return err
	}
	if action == "lock" {
		return os.Remove(file)
	}
	code, err := unlockCode(path, in, stderr, false)
	if err != nil {
		return err
	}
	defer clear(code)
	key := tokenKey(code, data[:saltSize])
	defer clear(key)
	plain, err := decryptToken(scope, data, key)
	if err != nil {
		return err
	}
	clear(plain)
	if err = writePrivate(file, key, true); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Unlocked credential for %q\n", scope)
	return nil
}

func openToken(scope, raw string) ([]byte, error) {
	data, path, err := parseToken(raw)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("credential is locked, run ssh-ferry auth unlock for this proxy")
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return nil, errors.New("invalid or insecure cached credential key")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return decryptToken(scope, data, key)
}
