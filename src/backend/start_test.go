package magitrickle

import (
	"errors"
	"testing"
)

func TestRetryShutdownCleanupUntilSuccessful(t *testing.T) {
	attempts := 0
	cleanup := func() error {
		attempts++
		if attempts == 1 {
			return errors.New("temporary netfilter failure")
		}
		return nil
	}

	retryShutdownCleanup(cleanup, 0, nil)
	if attempts != 2 {
		t.Fatalf("shutdown cleanup attempts = %d, want 2", attempts)
	}
}
