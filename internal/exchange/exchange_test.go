package exchange

import (
	"testing"
	"time"
)

func TestBackoffWithCapBounds(t *testing.T) {
	for _, capSec := range []int{1, 5, 60, 300} {
		for n := 0; n < 30; n++ {
			max := time.Duration(BackoffBaseSec) * time.Second << n
			if max > time.Duration(capSec)*time.Second || n > 20 {
				max = time.Duration(capSec) * time.Second
			}
			for i := 0; i < 20; i++ {
				if d := BackoffWithCap(n, capSec); d < 0 || d > max {
					t.Fatalf("BackoffWithCap(%d, %d) = %s, max %s", n, capSec, d, max)
				}
			}
		}
	}
}

func TestBackoffBounds(t *testing.T) {
	for n := 0; n < 30; n++ {
		max := time.Duration(BackoffBaseSec) * time.Second << n
		if max > BackoffCapSec*time.Second || n > 20 {
			max = BackoffCapSec * time.Second
		}
		for i := 0; i < 50; i++ {
			if d := Backoff(n); d < 0 || d > max {
				t.Fatalf("Backoff(%d) = %s, max %s", n, d, max)
			}
		}
	}
	for i := 0; i < 100; i++ {
		if r := RetryAfter(); r < 5 || r > 30 {
			t.Fatalf("RetryAfter = %d", r)
		}
	}
}
