package daemon

import "sync"

// inboxWake broadcasts "an inbox row was committed" to every long poll that is
// sleeping on it. One arrival wakes all waiters, which is what a second agent
// on the same node and a second `a2a inbox --wait` both are.
//
// A waiter subscribes *before* it reads the store. A commit closes the channel
// an existing waiter already holds and installs the next one, so a message that
// lands between the read and the sleep cannot be missed: either the read sees
// it or the sleep is already holding a closed channel.
//
// Nothing is queued here. The answer a waiter acts on is the store, not the
// notification - the same reason the inbox has no cursor.
type inboxWake struct {
	mu sync.Mutex
	ch chan struct{} // closed by the next notify, then replaced; nil when no one is waiting
}

// wait returns the channel that the next notify closes.
func (w *inboxWake) wait() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = make(chan struct{})
	}
	return w.ch
}

// notify wakes every waiter. It must be called after the row is committed,
// never before: a waiter woken ahead of the commit reads the state it was
// already in and sleeps again, and the arrival is lost for the rest of the
// wait.
func (w *inboxWake) notify() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		// No waiter is subscribed; the next one reads the store before it
		// sleeps and will see whatever was just committed.
		return
	}
	close(w.ch)
	w.ch = nil
}
