package main

import (
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// pskKEM is generated at startup and never stored. Peers encapsulate against its public
// key, so their preshared keys die with this process; after a restart Pangolin has them
// re-register against the new key.
var pskKEM *mlkem.DecapsulationKey768

func kemPublicKey() string {
	if pskKEM == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pskKEM.EncapsulationKey().Bytes())
}

// presharedKeyFromCiphertext maps the optional kemCiphertext field to wgctrl's semantics:
// nil leaves the device's key as it is, and an all-zero key clears it.
func presharedKeyFromCiphertext(dk *mlkem.DecapsulationKey768, encoded *string) (*wgtypes.Key, error) {
	if encoded == nil {
		return nil, nil
	}
	if *encoded == "" {
		return &wgtypes.Key{}, nil
	}
	if dk == nil {
		return nil, errors.New("kemCiphertext given but this gerbil has no ML-KEM key")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(*encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid kemCiphertext: %v", err)
	}
	shared, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid kemCiphertext: %v", err)
	}
	key, err := wgtypes.NewKey(shared)
	if err != nil {
		return nil, err
	}
	return &key, nil
}
