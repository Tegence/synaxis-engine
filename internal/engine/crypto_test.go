package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func testCipher(t *testing.T, fill byte) *Cipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	cipher, err := NewCipher(base64.StdEncoding.EncodeToString(key))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	return cipher
}

func TestCipherEncryptDecryptRoundTrip(t *testing.T) {
	cipher := testCipher(t, 7)
	ciphertext, err := cipher.Encrypt("provider-token")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(ciphertext, encPrefix) || strings.Contains(ciphertext, "provider-token") {
		t.Fatalf("ciphertext = %q, want non-plaintext %s value", ciphertext, encPrefix)
	}
	plain, err := cipher.Decrypt(ciphertext)
	if err != nil || plain != "provider-token" {
		t.Fatalf("Decrypt = %q, %v", plain, err)
	}
	legacy, err := cipher.Decrypt("legacy-plain")
	if err != nil || legacy != "legacy-plain" {
		t.Fatalf("legacy Decrypt = %q, %v", legacy, err)
	}

	// Encrypt always seals: text that merely looks like ciphertext is user
	// data, and preserving it would make any read-back field a decryption
	// oracle for stolen ciphertext.
	sealed, err := cipher.Encrypt(ciphertext)
	if err != nil || sealed == ciphertext {
		t.Fatalf("Encrypt preserved caller-supplied ciphertext: %q, %v", sealed, err)
	}
	if roundTrip, err := cipher.Decrypt(sealed); err != nil || roundTrip != ciphertext {
		t.Fatalf("sealed look-alike must read back verbatim, got %q, %v", roundTrip, err)
	}
	// Migrations use EnsureEncrypted, which keeps a value this key already
	// authenticates and does not produce needless new ciphertext.
	again, err := cipher.EnsureEncrypted(ciphertext)
	if err != nil || again != ciphertext {
		t.Fatalf("idempotent EnsureEncrypted = %q, %v", again, err)
	}
	if _, err := cipher.EnsureEncrypted(encPrefix + "not-base64"); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("EnsureEncrypted malformed ciphertext error = %v", err)
	}
}

func TestCipherEncryptDecryptBytesRoundTrip(t *testing.T) {
	cipher := testCipher(t, 8)
	plain := []byte{'\x89', 'P', 'N', 'G', 0x00, 0xff, 'i', 'm', 'a', 'g', 'e'}
	ciphertext, err := cipher.EncryptBytes(plain)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	if !bytes.HasPrefix(ciphertext, encBytesPrefix) || bytes.Contains(ciphertext, plain) {
		t.Fatalf("binary ciphertext did not hide the source bytes")
	}
	decoded, err := cipher.DecryptBytes(ciphertext)
	if err != nil || !bytes.Equal(decoded, plain) {
		t.Fatalf("DecryptBytes = %x, %v; want %x", decoded, err, plain)
	}
	again, err := cipher.EnsureEncryptedBytes(ciphertext)
	if err != nil || !bytes.Equal(again, ciphertext) {
		t.Fatalf("idempotent EnsureEncryptedBytes = %x, %v", again, err)
	}
	var absent *Cipher
	if _, err := absent.DecryptBytes(ciphertext); !errors.Is(err, ErrCipherUnavailable) {
		t.Fatalf("nil cipher DecryptBytes error = %v, want ErrCipherUnavailable", err)
	}
}

func TestCipherFailuresNeverMasqueradeAsPlaintext(t *testing.T) {
	cipher := testCipher(t, 11)

	oldEntropy := entropyReader
	entropyReader = failingEntropyReader{}
	t.Cleanup(func() { entropyReader = oldEntropy })
	ciphertext, err := cipher.Encrypt("do-not-store-me-plain")
	if err == nil {
		t.Fatal("Encrypt accepted an entropy failure")
	}
	if ciphertext != "" || ciphertext == "do-not-store-me-plain" {
		t.Fatalf("Encrypt fallback = %q, want empty value with error", ciphertext)
	}

	for _, value := range []string{encPrefix, encPrefix + "not-base64"} {
		plain, err := cipher.Decrypt(value)
		if !errors.Is(err, ErrInvalidCiphertext) {
			t.Fatalf("Decrypt(%q) error = %v, want ErrInvalidCiphertext", value, err)
		}
		if plain != "" {
			t.Fatalf("Decrypt(%q) = %q, want no ambiguous value", value, plain)
		}
	}
}

func TestCipherRejectsMissingOrMismatchedKey(t *testing.T) {
	first := testCipher(t, 1)
	ciphertext, err := first.Encrypt("provider-token")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	var absent *Cipher
	if _, err := absent.Decrypt(ciphertext); !errors.Is(err, ErrCipherUnavailable) {
		t.Fatalf("nil cipher decrypt error = %v, want ErrCipherUnavailable", err)
	}
	second := testCipher(t, 2)
	if _, err := second.Decrypt(ciphertext); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("wrong-key decrypt error = %v, want ErrInvalidCiphertext", err)
	}
}

func TestPgStoreCryptoGuardsRejectUnsafePersistenceInputs(t *testing.T) {
	if err := (&PgStore{}).EncryptExisting(context.Background()); !errors.Is(err, ErrCipherUnavailable) {
		t.Fatalf("EncryptExisting without cipher error = %v, want ErrCipherUnavailable", err)
	}

	store := &PgStore{cipher: testCipher(t, 9)}
	_, _, _, _, err := store.encryptAccountSecrets(Account{AccessToken: encPrefix + "not-base64"})
	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("encryptAccountSecrets malformed ciphertext error = %v, want ErrInvalidCiphertext", err)
	}
}

type failingEntropyReader struct{}

func (failingEntropyReader) Read([]byte) (int, error) {
	return 0, errors.New("entropy unavailable")
}

// Skill files are caller-supplied bytes that can be downloaded again, so bytes
// that look sealed must be sealed again rather than read back decrypted.
func TestCipherBytesAlwaysSealsCallerInput(t *testing.T) {
	cipher := testCipher(t, 7)
	stolen, err := cipher.EncryptBytes([]byte("another account's secret"))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cipher.EncryptBytes(stolen)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := cipher.DecryptBytes(sealed); err != nil || !bytes.Equal(back, stolen) {
		t.Fatalf("look-alike bytes must read back verbatim, got %q, %v", back, err)
	}
	if again, err := cipher.EnsureEncryptedBytes(stolen); err != nil || !bytes.Equal(again, stolen) {
		t.Fatalf("migration must keep sealed bytes unchanged: %v", err)
	}
	if _, err := cipher.EnsureEncryptedBytes(append(append([]byte(nil), encBytesPrefix...), 1)); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("malformed sealed bytes error = %v", err)
	}
}
