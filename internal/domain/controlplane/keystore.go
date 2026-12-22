package controlplane

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"

	"meshvpn.local/core/chain"
	meshcrypto "meshvpn.local/core/crypto"
)

const (
	sealedKeyVersion byte = 1
	sealedKEKSize         = 32
	sealedNonceSize       = 12
	sealedTagSize         = 16
	sealedKeyLen          = 1 + sealedNonceSize + meshcrypto.SeedSize + sealedTagSize
	sealedAADPrefix       = "meshvpn/admin/signer-key/v1\x00"
)

var (
	// ErrInvalidKEK indicates the key-encryption key is not 32 bytes.
	ErrInvalidKEK = errors.New("controlplane: KEK must be 32 bytes")
	// ErrNilRand indicates no randomness source was supplied.
	ErrNilRand = errors.New("controlplane: random reader is required")
	// ErrInvalidSealedKey indicates malformed, truncated, or corrupted key material.
	ErrInvalidSealedKey = errors.New("controlplane: invalid sealed private key")
	// ErrKeyIDMismatch indicates a key does not match the expected chain key_id.
	ErrKeyIDMismatch = errors.New("controlplane: private key does not match expected key_id")
)

func keyAAD(networkID chain.Hash, keyID chain.KeyID) []byte {
	aad := make([]byte, 0, len(sealedAADPrefix)+len(networkID)+len(keyID))
	aad = append(aad, sealedAADPrefix...)
	aad = append(aad, networkID[:]...)
	aad = append(aad, keyID[:]...)
	return aad
}

// SealPrivateKey encrypts a delegated Ed25519 private key seed with AES-256-GCM
// using a caller-supplied 32-byte KEK and nonce reader. The AAD binds the
// ciphertext to (networkID, keyID). It returns an error if priv is zero or does
// not match keyID.
func SealPrivateKey(kek []byte, rng io.Reader, networkID chain.Hash, keyID chain.KeyID, priv meshcrypto.PrivateKey) ([]byte, error) {
	if len(kek) != sealedKEKSize {
		return nil, ErrInvalidKEK
	}
	if rng == nil {
		return nil, ErrNilRand
	}
	seed := priv.Seed()
	if len(seed) != meshcrypto.SeedSize {
		return nil, ErrInvalidKey
	}
	defer clear(seed)

	pub := priv.Public()
	if got := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:]); got != keyID {
		return nil, ErrKeyIDMismatch
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("controlplane: cipher init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("controlplane: gcm init: %w", err)
	}

	out := make([]byte, 1+sealedNonceSize, sealedKeyLen)
	out[0] = sealedKeyVersion
	if _, err := io.ReadFull(rng, out[1:1+sealedNonceSize]); err != nil {
		return nil, fmt.Errorf("controlplane: nonce: %w", err)
	}
	out = aead.Seal(out, out[1:1+sealedNonceSize], seed, keyAAD(networkID, keyID))
	return out, nil
}

// OpenPrivateKey decrypts a sealed delegated Ed25519 private key created by
// SealPrivateKey, verifying AAD binding to (networkID, keyID) and checking that
// the recovered key derives keyID.
func OpenPrivateKey(kek []byte, networkID chain.Hash, keyID chain.KeyID, sealed []byte) (meshcrypto.PrivateKey, error) {
	if len(kek) != sealedKEKSize {
		return meshcrypto.PrivateKey{}, ErrInvalidKEK
	}
	if len(sealed) != sealedKeyLen || sealed[0] != sealedKeyVersion {
		return meshcrypto.PrivateKey{}, ErrInvalidSealedKey
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return meshcrypto.PrivateKey{}, fmt.Errorf("controlplane: cipher init: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return meshcrypto.PrivateKey{}, fmt.Errorf("controlplane: gcm init: %w", err)
	}

	nonce := sealed[1 : 1+sealedNonceSize]
	ciphertext := sealed[1+sealedNonceSize:]
	seed, err := aead.Open(nil, nonce, ciphertext, keyAAD(networkID, keyID))
	if err != nil {
		return meshcrypto.PrivateKey{}, ErrInvalidSealedKey
	}
	defer clear(seed)

	priv, err := meshcrypto.NewKeyFromSeed(seed)
	if err != nil {
		return meshcrypto.PrivateKey{}, ErrInvalidSealedKey
	}
	pub := priv.Public()
	if got := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:]); got != keyID {
		return meshcrypto.PrivateKey{}, ErrKeyIDMismatch
	}
	return priv, nil
}
