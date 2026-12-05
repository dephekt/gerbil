package main

import (
	"encoding/json"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestParsePresharedKey(t *testing.T) {
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded := psk.String()
	empty := ""
	invalid := "not-a-key"

	tests := []struct {
		name    string
		in      *string
		want    *wgtypes.Key
		wantErr bool
	}{
		{name: "absent leaves the key unchanged", in: nil, want: nil},
		{name: "empty clears the key", in: &empty, want: &wgtypes.Key{}},
		{name: "valid key", in: &encoded, want: &psk},
		{name: "invalid key", in: &invalid, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePresharedKey(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if (got == nil) != (tt.want == nil) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			if got != nil && *got != *tt.want {
				t.Fatalf("got %v, want %v", *got, *tt.want)
			}
		})
	}
}

func TestPeerPresharedKeyJSON(t *testing.T) {
	var absent, empty Peer
	if err := json.Unmarshal([]byte(`{"publicKey":"k","allowedIps":[]}`), &absent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"publicKey":"k","allowedIps":[],"presharedKey":""}`), &empty); err != nil {
		t.Fatal(err)
	}
	if absent.PresharedKey != nil {
		t.Errorf("absent field decoded to %q, want nil", *absent.PresharedKey)
	}
	if empty.PresharedKey == nil || *empty.PresharedKey != "" {
		t.Errorf("empty field decoded to %v, want pointer to empty string", empty.PresharedKey)
	}
}

func TestRemoteConfigRequestBody(t *testing.T) {
	tests := []struct {
		name        string
		reachableAt string
		want        string
	}{
		{name: "without reachableAt", want: `{"publicKey":"pub","supportsPresharedKey":true}`},
		{name: "with reachableAt", reachableAt: "http://gerbil:3004", want: `{"publicKey":"pub","reachableAt":"http://gerbil:3004","supportsPresharedKey":true}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := remoteConfigRequestBody("pub", tt.reachableAt)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}
