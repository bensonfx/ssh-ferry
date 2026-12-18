package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
)

// sf1 = base64url(salt[16] || random AES-GCM nonce || ciphertext || tag).
// Password derivation runs only when issuing or importing a token.
const tokenPrefix = "sf1:"
const saltSize = 16
const minPassphrase = 8

func unlockCode(path string, in io.Reader, stderr io.Writer, confirm bool) ([]byte, error) {
	return unlockCodePrompt(path, "Passphrase (at least 8 characters): ", in, stderr, confirm)
}

func unlockCodePrompt(path, prompt string, in io.Reader, stderr io.Writer, confirm bool) ([]byte, error) {
	var code []byte
	var err error
	if path != "" {
		info, e := os.Lstat(path)
		if e != nil {
			return nil, e
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
			return nil, errors.New("use a private passphrase file (chmod 600)")
		}
		code, err = os.ReadFile(path)
		code = bytes.TrimSuffix(bytes.TrimSuffix(code, []byte("\n")), []byte("\r"))
	} else {
		code, err = readSecret(in, stderr, false, prompt)
	}
	if err != nil {
		return nil, err
	}
	if len([]rune(string(code))) < minPassphrase || bytes.ContainsAny(code, "\r\n") {
		clear(code)
		return nil, errors.New("use a passphrase of at least 8 characters")
	}
	if confirm && path == "" {
		again, e := readSecret(in, stderr, false, "Confirm passphrase: ")
		defer clear(again)
		if e != nil || subtle.ConstantTimeCompare(code, again) != 1 {
			clear(code)
			return nil, errors.New("passphrases do not match")
		}
	}
	return code, nil
}

func tokenKey(code, salt []byte) []byte {
	return argon2.IDKey(code, salt, 3, 64*1024, 4, 32)
}

func validateIssueCode(plain, code []byte) error {
	_, pw, _ := bytes.Cut(plain, []byte(":"))
	if bytes.Equal(pw, code) {
		return errors.New("the passphrase must differ from the proxy password")
	}
	return nil
}

func makeToken(scope string, plain, code []byte) (string, error) {
	if err := validateIssueCode(plain, code); err != nil {
		return "", err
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

func parseToken(raw string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(raw, tokenPrefix)
	if !ok {
		return nil, errors.New("expected an sf1 token")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) < saltSize+12+16+1 {
		return nil, errors.New("invalid sf1 token")
	}
	return data, nil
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
