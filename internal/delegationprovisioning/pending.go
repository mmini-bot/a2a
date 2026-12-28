package delegationprovisioning

import (
	"crypto/ed25519"
	"sort"

	"github.com/mmini-bot/a2a/internal/delegationadminaudit"
	"github.com/mmini-bot/a2a/internal/delegationwriteahead"
)

const (
	pendingVersion           = delegationwriteahead.Version
	pendingLocatorLifecycle  = delegationwriteahead.LocatorLifecycle
	pendingLocatorPolicyInit = delegationwriteahead.LocatorPolicy
	pendingLocatorRecovery   = delegationwriteahead.LocatorRecovery
	pendingLocatorIssuance   = delegationwriteahead.LocatorIssuance
	pendingLocatorActivation = delegationwriteahead.LocatorActivation
	pendingLocatorProtection = delegationwriteahead.LocatorProtection
)

// AdminPendingDir returns the pending administrative operation directory.
func AdminPendingDir(dataDir string) string {
	return delegationwriteahead.AdminPendingDir(dataDir)
}

type pendingLocator = delegationwriteahead.Locator
type pendingRecord = delegationwriteahead.Record

type pendingEventOnDisk struct {
	event  *delegationadminaudit.Event
	raw    []byte
	digest string
}

type pendingOnDisk struct {
	path         string
	rec          pendingRecord
	event        *delegationadminaudit.Event
	raw          []byte
	digest       string
	events       []pendingEventOnDisk
	entryIndex   int
	discard      bool
	eventPresent bool
}

func pendingPath(dataDir, eventID string) string {
	return delegationwriteahead.Path(dataDir, eventID)
}

func newPendingRecord(rawEvent []byte, loc pendingLocator, priv ed25519.PrivateKey) (pendingRecord, []byte, error) {
	return delegationwriteahead.NewRecord(rawEvent, loc, priv)
}

func newPendingRecordEvents(rawEvents [][]byte, loc pendingLocator, priv ed25519.PrivateKey) (pendingRecord, []byte, error) {
	return delegationwriteahead.NewRecordWithEvents(rawEvents, loc, priv)
}

func writePendingRecord(dataDir string, eventID string, raw []byte) error {
	return delegationwriteahead.Write(dataDir, eventID, raw)
}

func removePendingRecord(path string) error {
	return delegationwriteahead.Remove(path)
}

func readPendingRecords(dataDir string, priv ed25519.PrivateKey) ([]pendingOnDisk, error) {
	all, err := delegationwriteahead.ReadAll(dataDir, priv)
	if err != nil {
		return nil, err
	}
	out := make([]pendingOnDisk, 0, len(all))
	for _, p := range all {
		events := make([]pendingEventOnDisk, 0, len(p.Events))
		if len(p.Events) == 0 && p.Event != nil {
			events = append(events, pendingEventOnDisk{event: p.Event, raw: p.Raw, digest: p.Digest})
		}
		for i := range p.Events {
			events = append(events, pendingEventOnDisk{event: p.Events[i].Event, raw: p.Events[i].Raw, digest: p.Events[i].Digest})
		}
		out = append(out, pendingOnDisk{
			path: p.Path, rec: p.Record, event: p.Event, raw: p.Raw, digest: p.Digest, events: events,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].rec.Locator.Sequence != out[j].rec.Locator.Sequence {
			return out[i].rec.Locator.Sequence < out[j].rec.Locator.Sequence
		}
		return out[i].rec.EventID < out[j].rec.EventID
	})
	return out, nil
}

func validLifecycleKind(kind Kind) bool {
	switch kind {
	case KindBegin, KindStoreCreated, KindEstablished, KindContainment, KindContainmentReleased, KindRetired:
		return true
	}
	return false
}
