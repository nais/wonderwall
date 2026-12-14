package retry_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nais/wonderwall/internal/retry"
)

func TestRetryBudgetCapsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 25 * time.Millisecond
		transient := errors.New("temporary failure")
		start := time.Now()
		var lastAttempt time.Duration
		err := retry.Do(context.Background(), func(context.Context) error {
			lastAttempt = time.Since(start)
			return retry.RetryableError(transient)
		}, retry.WithMax(budget))
		if err != transient {
			t.Fatalf("got error %v, want the last error %v", err, transient)
		}
		if lastAttempt != budget {
			t.Fatalf("last attempt started at %v, want %v", lastAttempt, budget)
		}
	})
}

func TestRetryBudgetDoesNotCancelRunningCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		value, err := retry.DoValue(context.Background(), func(ctx context.Context) (int, error) {
			time.Sleep(2 * time.Second)
			return 42, ctx.Err()
		}, retry.WithMax(time.Second))
		if value != 42 || err != nil {
			t.Fatalf("got (%d, %v), want (42, nil)", value, err)
		}
	})
}
