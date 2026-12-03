package crypto

import (
	"bytes"
	"encoding/base64"
	"testing"
)

const validKey = "12345678901234567890123456789012" // 32 bytes

func TestNewCipher(t *testing.T) {
	tests := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{"valid 32-byte key", validKey, false},
		{"too short", "short-key", true},
		{"too long", validKey + "extra", true},
		{"empty key", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := NewCipher(tt.key)
			if (err != nil) != tt.wantErr {
				t.Fatalf("NewCipher() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && c == nil {
				t.Fatal("expected non-nil Cipher")
			}
		})
	}
}

func TestEncryptDecrypt(t *testing.T) {
	c, err := NewCipher(validKey)
	if err != nil {
		t.Fatalf("unexpected init error: %v", err)
	}

	original := []byte("super-secret-smtp-password-123!@#")

	enc1, err := c.Encrypt(original)
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Повторное шифрование тех же данных должно давать другой результат за счёт случайного nonce.
	enc2, err := c.Encrypt(original)
	if err != nil {
		t.Fatalf("second Encrypt() failed: %v", err)
	}
	if enc1 == enc2 {
		t.Fatal("expected different ciphertexts for identical plaintexts due to random nonce")
	}

	dec, err := c.Decrypt(enc1)
	if err != nil {
		t.Fatalf("Decrypt() failed: %v", err)
	}
	if !bytes.Equal(dec, original) {
		t.Fatalf("got %q, want %q", dec, original)
	}
}

func TestDecrypt_TamperedAndInvalid(t *testing.T) {
	c, _ := NewCipher(validKey)
	otherCipher, _ := NewCipher("abcdefghijklmnopqrstuvwxyz123456")

	enc, err := c.Encrypt([]byte("sensitive-data"))
	if err != nil {
		t.Fatalf("Encrypt() failed: %v", err)
	}

	// Подмена одного байта в шифротексте
	raw, _ := base64.StdEncoding.DecodeString(enc)
	raw[len(raw)-1] ^= 0xff
	tampered := base64.StdEncoding.EncodeToString(raw)

	tests := []struct {
		name    string
		cipher  *Cipher
		payload string
	}{
		{"invalid base64", c, "not-valid-base64!!!"},
		{"too short payload", c, base64.StdEncoding.EncodeToString([]byte("short"))},
		{"tampered ciphertext", c, tampered},
		{"wrong decryption key", otherCipher, enc},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.cipher.Decrypt(tt.payload); err == nil {
				t.Errorf("expected error for case %q, got nil", tt.name)
			}
		})
	}
}
