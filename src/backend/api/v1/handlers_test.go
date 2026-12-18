package v1

import (
	"errors"
	"testing"
	"time"
)

func TestWithSaveTimeoutReturnsErrorByDeadline(t *testing.T) {
	oldTimeout := groupSaveTimeout
	groupSaveTimeout = 40 * time.Millisecond
	defer func() { groupSaveTimeout = oldTimeout }()

	block := make(chan struct{})
	start := time.Now()
	err := withSaveTimeout(func() error {
		<-block
		return nil
	})
	close(block)
	if err == nil {
		t.Fatal("expected deadline error, got nil")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("deadline not enforced: %v", elapsed)
	}
}

func TestWithSaveTimeoutPassesSuccess(t *testing.T) {
	if err := withSaveTimeout(func() error { return nil }); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
}

func TestWithSaveTimeoutHardExitHook(t *testing.T) {
	oldHardTimeout := groupSaveHardTimeout
	oldTimeout := groupSaveTimeout
	oldExit := saveHardExit
	defer func() {
		groupSaveHardTimeout = oldHardTimeout
		groupSaveTimeout = oldTimeout
		saveHardExit = oldExit
	}()
	groupSaveHardTimeout = 30 * time.Millisecond
	groupSaveTimeout = 30 * time.Second

	hardReasons := make(chan string, 1)
	saveHardExit = func(reason string) {
		hardReasons <- reason
	}

	block := make(chan struct{})
	go withSaveTimeout(func() error {
		<-block
		return nil
	})
	defer close(block)

	select {
	case reason := <-hardReasons:
		if reason == "" {
			t.Fatal("empty hard exit reason")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hard exit not triggered")
	}
}

func TestWithSaveTimeoutHardExitNotFiredOnSuccess(t *testing.T) {
	oldHardTimeout := groupSaveHardTimeout
	oldExit := saveHardExit
	defer func() {
		groupSaveHardTimeout = oldHardTimeout
		saveHardExit = oldExit
	}()
	groupSaveHardTimeout = 40 * time.Millisecond

	fired := make(chan string, 1)
	saveHardExit = func(reason string) { fired <- reason }

	if err := withSaveTimeout(func() error { return errors.New("boom") }); err == nil {
		t.Fatal("expected op error")
	}
	select {
	case r := <-fired:
		t.Fatalf("hard exit fired on fast op: %s", r)
	case <-time.After(100 * time.Millisecond):
	}
}
