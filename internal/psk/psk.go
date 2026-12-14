// Package psk derives the pre-shared key used by the TTC protocol and
// provides a small AES-256-GCM helper.
package psk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Key is a symmetric key shared by the client and the server.
type Key struct {
	aead cipher.AEAD
}

// Derive turns a human password into a 256-bit key.
func Derive(password string) (*Key, error) {
	if password == "" {
		return nil, errors.New("ttc: empty password")
	}
	sum := sha256.Sum256([]byte("ttc-v1|" + password))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Key{aead: aead}, nil
}

// Seal encrypts plain and returns nonce||ciphertext.
func (k *Key) Seal(plain []byte) []byte {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("ttc: crypto/rand failed: " + err.Error())
	}
	return k.aead.Seal(nonce, nonce, plain, nil)
}

// Open decrypts a blob produced by Seal.
func (k *Key) Open(blob []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(blob) < ns+k.aead.Overhead() {
		return nil, errors.New("ttc: ciphertext too short")
	}
	return k.aead.Open(nil, blob[:ns], blob[ns:], nil)
}
