package main

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPresharedKeyFromCiphertext(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	shared, ciphertext := dk.EncapsulationKey().Encapsulate()
	encoded := base64.StdEncoding.EncodeToString(ciphertext)
	empty := ""
	notBase64 := "!!"
	wrongLength := base64.StdEncoding.EncodeToString([]byte("short"))

	t.Run("absent leaves the key unchanged", func(t *testing.T) {
		got, err := presharedKeyFromCiphertext(dk, nil)
		if err != nil || got != nil {
			t.Fatalf("got %v, %v; want nil, nil", got, err)
		}
	})
	t.Run("empty clears the key", func(t *testing.T) {
		got, err := presharedKeyFromCiphertext(dk, &empty)
		if err != nil || got == nil || *got != (wgtypes.Key{}) {
			t.Fatalf("got %v, %v; want zero key", got, err)
		}
	})
	t.Run("ciphertext decapsulates to the encapsulated key", func(t *testing.T) {
		got, err := presharedKeyFromCiphertext(dk, &encoded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:], shared) {
			t.Fatal("preshared key does not match the encapsulated shared key")
		}
	})
	t.Run("malformed ciphertexts are rejected", func(t *testing.T) {
		for _, in := range []*string{&notBase64, &wrongLength} {
			if _, err := presharedKeyFromCiphertext(dk, in); err == nil {
				t.Errorf("%q accepted", *in)
			}
		}
	})
	t.Run("a ciphertext without a KEM key is rejected", func(t *testing.T) {
		if _, err := presharedKeyFromCiphertext(nil, &encoded); err == nil {
			t.Fatal("accepted without a key")
		}
	})
}

func TestPeerKemCiphertextJSON(t *testing.T) {
	var absent, empty Peer
	if err := json.Unmarshal([]byte(`{"publicKey":"k","allowedIps":[]}`), &absent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"publicKey":"k","allowedIps":[],"kemCiphertext":""}`), &empty); err != nil {
		t.Fatal(err)
	}
	if absent.KemCiphertext != nil {
		t.Errorf("absent field decoded to %q, want nil", *absent.KemCiphertext)
	}
	if empty.KemCiphertext == nil || *empty.KemCiphertext != "" {
		t.Errorf("empty field decoded to %v, want pointer to empty string", empty.KemCiphertext)
	}
}

func TestRemoteConfigRequestBody(t *testing.T) {
	tests := []struct {
		name        string
		reachableAt string
		kemKey      string
		want        string
	}{
		{name: "minimal", want: `{"publicKey":"pub"}`},
		{name: "full", reachableAt: "http://gerbil:3004", kemKey: "kem", want: `{"publicKey":"pub","reachableAt":"http://gerbil:3004","kemPublicKey":"kem"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := remoteConfigRequestBody("pub", tt.reachableAt, tt.kemKey)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}
