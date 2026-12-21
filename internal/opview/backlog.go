package opview

// Delivered but never read is invisible today.
//
// The store index compares the index with the rows; `peers` is about transport.
// Neither says that three messages have been sitting unacknowledged since
// 03:38, and "delivered but unhandled" looks exactly like "never delivered".
// Expiry already exists (--deadline, 24h, state EXPIRED); what was missing was
// visibility, not semantics (batch twenty-four, item B). No wire field and no
// state is added: acknowledge and deadline are the protocol, this package only
// reads them.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

const (
	// DefaultMessageDeadline is the send default (`--deadline 24h`): the
	// protocol's own message lifetime.
	DefaultMessageDeadline = 24 * time.Hour
	// BacklogWarnDefault is half that lifetime. A message sitting for the
	// protocol's own lifetime is legal, and a check that fires on legal states
	// is one people learn to ignore - so the default sits below the deadline
	// and above an ordinary overnight queue.
	BacklogWarnDefault = DefaultMessageDeadline / 2
	// BacklogWarnFloor is the shortest threshold an operator may name.
	BacklogWarnFloor = time.Minute
)

// Backlog is the one-line answer a script can read: how many messages are
// older than the threshold, and the oldest one.
type Backlog struct {
	ThresholdS       int64  `json:"threshold_s"`
	Count            int    `json:"count"`
	Unacknowledged   int    `json:"unacknowledged"`
	OldestID         string `json:"oldest_id,omitempty"`
	OldestFrom       string `json:"oldest_from,omitempty"`
	OldestKind       string `json:"oldest_kind,omitempty"`
	OldestReadableAt string `json:"oldest_readable_at,omitempty"`
	OldestAgeS       int64  `json:"oldest_age_s"`
}

// WaitingMsg is one unacknowledged message and how long it has waited.
type WaitingMsg struct {
	Row      *store.InRecord
	Readable time.Time
	Age      time.Duration
}

// Threshold is how old an unacknowledged message may be before it is backlog.
// The default is half the message lifetime; a node that is asked continuously
// may name 2h, and a pure worker may name the deadline itself. A value that is
// not a duration falls back to the default and says so rather than guessing.
func Threshold(cfg *config.Config) (time.Duration, string) {
	if cfg == nil {
		return BacklogWarnDefault, ""
	}
	v := strings.TrimSpace(cfg.InboxBacklogWarn)
	if v == "" {
		return BacklogWarnDefault, ""
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil || d <= 0:
		return BacklogWarnDefault, fmt.Sprintf("inbox_backlog_warn %q is not a duration; using the default %s", v, FormatAge(BacklogWarnDefault))
	case d < BacklogWarnFloor:
		return BacklogWarnFloor, fmt.Sprintf("inbox_backlog_warn %s is shorter than a minute; using %s", d, FormatAge(BacklogWarnFloor))
	case d > DefaultMessageDeadline:
		return DefaultMessageDeadline, fmt.Sprintf("inbox_backlog_warn %s is longer than the message lifetime; using %s", d, FormatAge(DefaultMessageDeadline))
	}
	return d, ""
}

// FormatAge is how long a message has waited, in the unit an operator reads:
// minutes for a short wait, hours and minutes otherwise.
func FormatAge(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	// Duration.String() always prints seconds; an operator reading "12h0m0s"
	// wonders which part matters.
	return strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
}

// Unacknowledged reports whether a handler still owes the sender an answer: the
// message was received and not taken, completed, or expired. Receipts are not
// work, and a rejected row was never accepted.
func Unacknowledged(r *store.InRecord) bool {
	if !envelope.OrdinaryStored(r.Envelope, r.Kind) || r.Rejected || r.Kind == envelope.KindReceipt {
		return false
	}
	switch r.State {
	case envelope.RxAccepted, envelope.RxAvailable, envelope.RxBlobWaiting:
		return true
	}
	return false
}

// ReadableAt is when the message became readable to this node. FirstSeen is
// when the row appeared (which is when an agent could see it); a row written
// before that field existed falls back to its creation time.
func ReadableAt(r *store.InRecord) (time.Time, bool) {
	for _, s := range []string{r.FirstSeen, r.CreatedAt} {
		if s == "" {
			continue
		}
		if t, err := ids.Parse(s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// WaitingRows returns every unacknowledged message with its readable time and
// age, oldest first. A row whose time cannot be read is left out rather than
// counted as zero: an age nobody can compute is not evidence.
func WaitingRows(rows []*store.InRecord, now time.Time) []WaitingMsg {
	var out []WaitingMsg
	for _, r := range rows {
		if !Unacknowledged(r) {
			continue
		}
		t, ok := ReadableAt(r)
		if !ok {
			continue
		}
		age := now.Sub(t)
		if age < 0 {
			age = 0
		}
		out = append(out, WaitingMsg{Row: r, Readable: t, Age: age})
	}
	// Oldest first: the row that has waited longest is the one an operator
	// must see. Stable, so two messages with the same age keep the store's
	// order rather than swapping between calls.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Age > out[j].Age })
	return out
}

// Compute is the count above the threshold and the oldest row, from the rows a
// store listed.
func Compute(rows []*store.InRecord, threshold time.Duration, now time.Time) Backlog {
	waiting := WaitingRows(rows, now)
	b := Backlog{ThresholdS: int64(threshold / time.Second), Unacknowledged: len(waiting)}
	if len(waiting) > 0 {
		old := waiting[0]
		b.OldestID, b.OldestFrom, b.OldestKind = old.Row.MsgID, old.Row.From, string(old.Row.Kind)
		b.OldestReadableAt = ids.Format(old.Readable)
		b.OldestAgeS = int64(old.Age / time.Second)
	}
	for _, w := range waiting {
		if w.Age >= threshold {
			b.Count++
		}
	}
	return b
}

// Summary is the one line `a2a peers` prints so a script does not have to
// parse a table. It always names the count and the oldest age.
func Summary(b Backlog) string {
	if b.Unacknowledged == 0 {
		return "backlog: none"
	}
	oldest := FormatAge(time.Duration(b.OldestAgeS) * time.Second)
	if b.Count == 0 {
		return fmt.Sprintf("backlog: 0 past %s, oldest %s (%d unacknowledged)", FormatAge(time.Duration(b.ThresholdS)*time.Second), oldest, b.Unacknowledged)
	}
	return fmt.Sprintf("backlog: %d past %s, oldest %s (%s from %s since %s)",
		b.Count, FormatAge(time.Duration(b.ThresholdS)*time.Second), oldest, b.OldestID, b.OldestFrom, b.OldestReadableAt)
}
