package opview

// Batch twenty-four, item B: the backlog threshold is the protocol's lifetime
// halved unless the node says otherwise, and a value it cannot use is named
// rather than silently replaced.

import (
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
)

func TestThresholdIsHalfTheLifetimeUnlessTheNodeSaysOtherwise(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
		want time.Duration
		note bool
	}{
		{"no config", nil, 12 * time.Hour, false},
		{"unset", &config.Config{}, 12 * time.Hour, false},
		{"a polled node", &config.Config{InboxBacklogWarn: "2h"}, 2 * time.Hour, false},
		{"a pure worker", &config.Config{InboxBacklogWarn: "24h"}, 24 * time.Hour, false},
		{"longer than the lifetime", &config.Config{InboxBacklogWarn: "48h"}, 24 * time.Hour, true},
		{"shorter than a minute", &config.Config{InboxBacklogWarn: "1s"}, time.Minute, true},
		{"not a duration", &config.Config{InboxBacklogWarn: "soon"}, 12 * time.Hour, true},
	}
	for _, c := range cases {
		got, note := Threshold(c.cfg)
		if got != c.want {
			t.Errorf("%s: threshold = %s, want %s", c.name, got, c.want)
		}
		if (note != "") != c.note {
			t.Errorf("%s: note = %q; want a note: %v", c.name, note, c.note)
		}
	}
}

// The age an operator reads: minutes, hours and minutes, never a trailing "0s".
func TestFormatAgeReadsLikeAnOperatorWroteIt(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30s"},
		{12 * time.Hour, "12h0m"},
		{20*time.Hour + 4*time.Minute, "20h4m"},
		{90 * time.Minute, "1h30m"},
	} {
		if got := FormatAge(c.d); got != c.want {
			t.Errorf("FormatAge(%s) = %q, want %q", c.d, got, c.want)
		}
	}
}
