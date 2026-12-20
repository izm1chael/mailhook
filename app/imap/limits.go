package imap

import (
	"context"
	"sync"
	"time"
)

// Limits bounds the memory used while fetching messages. They are derived
// from the pipeline's maximum email size (MaxEmailSizeMB) by the caller;
// the IMAP package itself only receives an account config.
type Limits struct {
	// MaxMessageBytes is the largest message body that will be fetched. A
	// message above it is skipped (left UNSEEN) instead of being buffered.
	// 0 means no per-message limit beyond MaxInFlightBytes.
	MaxMessageBytes int64
	// MaxInFlightBytes bounds the total body bytes held in memory by
	// dispatched messages. A single message must fit in this budget.
	// 0 derives a default from MaxMessageBytes (or a safe default).
	MaxInFlightBytes int64
}

const (
	// defaultMaxInFlightBytes bounds dispatch memory when no explicit limit is
	// configured. It matches the default MaxEmailSizeMB (100) with headroom.
	defaultMaxInFlightBytes = 256 << 20

	defaultActionPoolSize    = 4
	defaultActionIdleTimeout = 90 * time.Second
)

// options carries optional tuning for Listener, BackfillScanner and Actions.
type options struct {
	limits          Limits
	limitsSet       bool
	poolSize        int
	poolIdleTimeout time.Duration
}

func defaultOptions() options {
	return options{
		poolSize:        defaultActionPoolSize,
		poolIdleTimeout: defaultActionIdleTimeout,
	}
}

// Option configures optional IMAP limits. Existing constructors keep working
// without any option.
type Option func(*options)

// WithLimits sets the fetch memory limits. Passing a zero Limits explicitly
// disables the budget (matching MaxEmailSizeMB == 0, "unlimited").
func WithLimits(l Limits) Option {
	return func(o *options) {
		o.limits = l
		o.limitsSet = true
	}
}

// WithConnectionPool sets how many IMAP connections Actions may keep per
// account and how long an unused one is kept open. Dovecot's default allows 10
// connections per user: the listener, recovery and backfill use one each, so
// the action pool should stay well below 7.
func WithConnectionPool(size int, idleTimeout time.Duration) Option {
	return func(o *options) {
		if size > 0 {
			o.poolSize = size
		}
		if idleTimeout > 0 {
			o.poolIdleTimeout = idleTimeout
		}
	}
}

func applyOptions(opts []Option) options {
	o := defaultOptions()
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return o
}

// maxInFlight returns the effective in-flight byte budget (0 = unlimited).
func (o options) maxInFlight() int64 {
	if o.limits.MaxInFlightBytes > 0 {
		return o.limits.MaxInFlightBytes
	}
	if o.limits.MaxMessageBytes > 0 {
		return 4 * o.limits.MaxMessageBytes
	}
	if o.limitsSet {
		return 0 // explicit zero: unlimited, matching MaxEmailSizeMB == 0
	}
	return defaultMaxInFlightBytes
}

// maxMessage returns the effective per-message limit: the configured limit,
// capped by the in-flight budget so one message can never exceed it.
func (o options) maxMessage() int64 {
	inFlight := o.maxInFlight()
	if o.limits.MaxMessageBytes > 0 && (inFlight <= 0 || o.limits.MaxMessageBytes < inFlight) {
		return o.limits.MaxMessageBytes
	}
	return inFlight
}

// byteBudget is a context-aware weighted semaphore bounding in-memory message
// bytes. A nil *byteBudget is unlimited and every method is a no-op.
type byteBudget struct {
	max int64

	mu      sync.Mutex
	used    int64
	peak    int64
	changed chan struct{}
}

func newByteBudget(max int64) *byteBudget {
	if max <= 0 {
		return nil
	}
	return &byteBudget{max: max, changed: make(chan struct{})}
}

// acquire reserves n bytes, waiting until they fit or ctx is cancelled.
func (b *byteBudget) acquire(ctx context.Context, n int64) error {
	if b == nil || n <= 0 {
		return nil
	}
	if n > b.max {
		n = b.max
	}
	for {
		b.mu.Lock()
		if b.used+n <= b.max {
			b.used += n
			if b.used > b.peak {
				b.peak = b.used
			}
			b.mu.Unlock()
			return nil
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

// release returns n previously acquired bytes.
func (b *byteBudget) release(n int64) {
	if b == nil || n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	close(b.changed)
	b.changed = make(chan struct{})
	b.mu.Unlock()
}

// inUse reports the currently reserved bytes.
func (b *byteBudget) inUse() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// highWater reports the maximum number of bytes ever reserved at once.
func (b *byteBudget) highWater() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peak
}
