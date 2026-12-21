package peerview

import (
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestAgeS(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		at   time.Time
		want int64
	}{
		{time.Time{}, -1},
		{now.Add(-3 * time.Second), 3},
		{now, 0},
		{now.Add(time.Second), 0},
		{now.Add(time.Minute), 0},
	} {
		if got := AgeS(tc.at, now); got != tc.want {
			t.Errorf("AgeS(%v, %v) = %d, want %d", tc.at, now, got, tc.want)
		}
	}
}

func TestLastRxKeepsPathOfNewestAcceptance(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mail := func(offset time.Duration, path string) *store.InRecord {
		return &store.InRecord{
			Kind: "msg.text", Envelope: []byte(`{"from":"b","to":"a","msg_id":"m","kind":"msg.text"}`),
			From: "b", FirstSeen: ids.Format(at.Add(offset)), Path: path,
			Answer: store.Answer{Status: store.AnswerAccepted},
		}
	}
	withheld := mail(time.Second, "push")
	withheld.Kind = "msg.task"
	pull := mail(0, PathPull)
	push := mail(0, "pushed-by-peer")
	rejected := mail(time.Second, "pushed-by-peer")
	rejected.Rejected = true
	retry := mail(time.Second, "pushed-by-peer")
	retry.Answer.Status = store.AnswerRetry
	other := mail(time.Second, "pushed-by-peer")
	other.From = "c"

	for _, tc := range []struct {
		name   string
		rows   []*store.InRecord
		pulled bool
	}{
		{"newer pull", []*store.InRecord{pull, withheld, mail(-time.Second, "pushed-by-peer"), rejected, retry, other}, true},
		{"newer push", []*store.InRecord{mail(-time.Second, PathPull), push}, false},
		{"unknown path", []*store.InRecord{mail(-time.Second, PathPull), mail(0, "")}, false},
		{"tied push first", []*store.InRecord{push, pull}, false},
		{"tied pull first", []*store.InRecord{pull, push}, false},
	} {
		if got := LastRx(tc.rows, "b"); !got.At.Equal(at) || got.Pulled != tc.pulled {
			t.Errorf("%s: got %+v, want time %v and pulled=%t", tc.name, got, at, tc.pulled)
		}
	}
}
