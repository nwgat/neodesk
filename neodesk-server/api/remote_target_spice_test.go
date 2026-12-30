package api

import (
	"bytes"
	"testing"
)

func TestKeysymToXTScancode(t *testing.T) {
	tests := []struct {
		name   string
		keysym int
		want   []byte
	}{
		{"lowercase a", 'a', []byte{0x1e}},
		{"uppercase A", 'A', []byte{0x1e}},
		{"digit 1", '1', []byte{0x02}},
		{"space", ' ', []byte{0x39}},
		{"return", 0xff0d, []byte{0x1c}},
		{"escape", 0xff1b, []byte{0x01}},
		{"arrow up", 0xff52, []byte{0xe0, 0x48}},
		{"delete", 0xffff, []byte{0xe0, 0x53}},
		{"left ctrl", 0xffe3, []byte{0x1d}},
		{"right ctrl", 0xffe4, []byte{0xe0, 0x1d}},
		{"unmapped", 0x123456, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := keysymToXTScancode(tc.keysym)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("keysymToXTScancode(0x%x) = %v, want %v", tc.keysym, got, tc.want)
			}
		})
	}
}

func TestValidateRemoteTargetRequestSPICE(t *testing.T) {
	req := &remoteTargetRequest{
		Name:     "Proxmox VM",
		Protocol: "SPICE",
		Host:     "vm.example.test",
		Port:     5900,
	}
	if err := validateRemoteTargetRequest(req); err != nil {
		t.Fatalf("expected valid spice target, got %v", err)
	}
	if req.Protocol != "spice" {
		t.Errorf("normalized protocol = %q, want %q", req.Protocol, "spice")
	}

	bad := &remoteTargetRequest{
		Name:     "Bad",
		Protocol: "telnet",
		Host:     "vm.example.test",
		Port:     23,
	}
	if err := validateRemoteTargetRequest(bad); err == nil {
		t.Fatal("expected error for unsupported protocol")
	}
}
