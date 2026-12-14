package arp

import "testing"

func TestNormalizeMAC(t *testing.T) {
	tests := []struct{
		in string
		want string
		wantErr bool
	}{
		{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff", false},
		{"aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff", false},
		{"a:b:c:d:e:f", "0a:0b:0c:0d:0e:0f", false},
		{"aa:bb:cc", "", true},
		{"zz:bb:cc:dd:ee:ff", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeMAC(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizeMAC(%q) error = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}