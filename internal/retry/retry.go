package retry

import (
	"context"
	"time"

	"github.com/sethvargo/go-retry"
)

var RetryableError = retry.RetryableError

type fibonacci struct {
	base time.Duration
	max  time.Duration
}

type Option func(*fibonacci)

func WithMax(d time.Duration) Option {
	return func(f *fibonacci) {
		f.max = d
	}
}

func Do(ctx context.Context, f retry.RetryFunc, opts ...Option) error {
	return retry.Do(ctx, fibonacciBackoff(opts...), f)
}

func DoValue[T any](ctx context.Context, f retry.RetryFuncValue[T], opts ...Option) (T, error) {
	return retry.DoValue(ctx, fibonacciBackoff(opts...), f)
}

func fibonacciBackoff(opts ...Option) retry.Backoff {
	f := &fibonacci{
		base: 50 * time.Millisecond,
		max:  5 * time.Second,
	}

	for _, opt := range opts {
		opt(f)
	}

	backoff := retry.NewFibonacci(f.base)
	// Limit backoff waits without imposing a deadline on an in-flight call.
	deadline := time.Now().Add(f.max)
	return func(attempt uint64) (time.Duration, bool) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, true
		}
		delay, stop := backoff(attempt)
		return min(delay, remaining), stop
	}
}
