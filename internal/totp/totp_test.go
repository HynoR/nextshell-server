package totp

import (
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1, cut to 6 digits.
func TestVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := Code(secret, Step(time.Unix(at, 0))); got != want {
			t.Errorf("%d: %s, want %s", at, got, want)
		}
	}
}

func TestCheckWindow(t *testing.T) {
	secret, now := NewSecret(), time.Unix(1_700_000_000, 0)
	for d := int64(-3); d <= 3; d++ {
		step, ok := Check(secret, Code(secret, Step(now)+d), now)
		if want := d >= -1 && d <= 1; ok != want || ok && step != Step(now)+d {
			t.Errorf("step %+d: %v", d, ok)
		}
	}
	for _, c := range []string{"", "12345", "1234567"} {
		if _, ok := Check(secret, c, now); ok {
			t.Errorf("%q accepted", c)
		}
	}
}
