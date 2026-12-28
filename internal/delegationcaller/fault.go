package delegationcaller

// Test fault-injection seams. They simulate a process crash at each durable
// boundary of section 6.1, 6.3 and 6.4. Nothing in production installs them.
func InjectFaultAfterNextKey(fn func() error) (restore func()) {
	prev := faultAfterNextKey
	faultAfterNextKey = fn
	return func() { faultAfterNextKey = prev }
}

func InjectFaultAfterRequestWrite(fn func() error) (restore func()) {
	prev := faultAfterRequestWrite
	faultAfterRequestWrite = fn
	return func() { faultAfterRequestWrite = prev }
}

func InjectFaultAfterDiscardPublicRemoval(fn func() error) (restore func()) {
	prev := faultAfterDiscardPublicRemoval
	faultAfterDiscardPublicRemoval = fn
	return func() { faultAfterDiscardPublicRemoval = prev }
}

func InjectFaultAfterDiscardRequestRemoval(fn func() error) (restore func()) {
	prev := faultAfterDiscardRequestRemoval
	faultAfterDiscardRequestRemoval = fn
	return func() { faultAfterDiscardRequestRemoval = prev }
}

func InjectFaultAfterDiscardRetirement(fn func() error) (restore func()) {
	prev := faultAfterDiscardRetirement
	faultAfterDiscardRetirement = fn
	return func() { faultAfterDiscardRetirement = prev }
}

func InjectFaultAfterLedgerAppend(fn func(string) error) (restore func()) {
	prev := faultAfterLedgerAppend
	faultAfterLedgerAppend = fn
	return func() { faultAfterLedgerAppend = prev }
}

func InjectFaultAfterPendingWrite(fn func() error) (restore func()) {
	prev := faultAfterPendingWrite
	faultAfterPendingWrite = fn
	return func() { faultAfterPendingWrite = prev }
}

func InjectFaultAfterRecordWrite(fn func() error) (restore func()) {
	prev := faultAfterRecordWrite
	faultAfterRecordWrite = fn
	return func() { faultAfterRecordWrite = prev }
}

func InjectFaultAfterRetireOld(fn func() error) (restore func()) {
	prev := faultAfterRetireOld
	faultAfterRetireOld = fn
	return func() { faultAfterRetireOld = prev }
}

func InjectFaultAfterStageRename(fn func() error) (restore func()) {
	prev := faultAfterStageRename
	faultAfterStageRename = fn
	return func() { faultAfterStageRename = prev }
}

func InjectFaultAfterEventAppend(fn func() error) (restore func()) {
	prev := faultAfterEventAppend
	faultAfterEventAppend = fn
	return func() { faultAfterEventAppend = prev }
}

func InjectFaultAfterRequestRemove(fn func() error) (restore func()) {
	prev := faultAfterRequestRemove
	faultAfterRequestRemove = fn
	return func() { faultAfterRequestRemove = prev }
}
