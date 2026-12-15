// Package psk derives the pre-shared key used by the TTC protocol and
// provides a small AES-256-GCM helper.
package psk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const (
	// InfoSNI is the HKDF label for the SNI token key.
	InfoSNI = "ttc-v2/sni"
	// InfoObfs is the HKDF label for the obfuscated handshake key.
	InfoObfs = "ttc-v2/obfs"
	// InfoFull is the HKDF label for the full-tunnel setup key.
	InfoFull = "ttc-v2/full"
)

// Key is a symmetric key shared by the client and the server.
type Key struct {
	aead cipher.AEAD
}

// DeriveSub derives a purpose-specific 256-bit key from a high-entropy PSK
// using HKDF-SHA256. sni, obfs and full must not share one key.
func DeriveSub(password, info string) (*Key, error) {
	if password == "" {
		return nil, errors.New("ttc: empty password")
	}
	ikm := sha256.Sum256([]byte("ttc-v2|" + password))
	okm, err := hkdf.Key(sha256.New, ikm[:], nil, info, 32)
	if err != nil {
		return nil, err
	}
	return fromBytes(okm)
}

func fromBytes(b []byte) (*Key, error) {
	block, err := aes.NewCipher(b)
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
