//go:build windows

package service

import (
	"strings"

	"golang.org/x/sys/windows/svc/eventlog"
)

// installEventSource registers the source in the Application log.
// InstallAsEventCreate points the source's EventMessageFile at
// %SystemRoot%\System32\EventCreate.exe, whose message table renders the
// entry's text as written - so the refusal reads in Event Viewer instead of
// "the description cannot be found".
func installEventSource(name string) error {
	err := eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err != nil && strings.Contains(err.Error(), "already exists") {
		return nil
	}
	return err
}

func logServiceError(name, msg string) {
	l, err := eventlog.Open(name)
	if err != nil {
		return
	}
	defer l.Close()
	_ = l.Error(1, msg)
}
