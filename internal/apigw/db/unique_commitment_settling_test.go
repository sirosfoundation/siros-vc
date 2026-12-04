package db

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Settling a reservation must outlive the request that started it - the keep
// decides the batch, and a client hanging up cannot be allowed to leave the
// rows half-written. It must also end on its own: context.WithoutCancel drops
// the deadline with the cancellation, and no SQL backend here sets an
// operation timeout, so without one a stalled database would hold the
// settlement open with nothing to close it.
func TestSettlingSurvivesTheCallerAndStillEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	settle, done := settling(ctx)
	defer done()

	cancel()

	require.NoError(t, settle.Err(), "the settlement stopped when the caller did")

	deadline, ok := settle.Deadline()
	require.True(t, ok, "the settlement has no deadline, so a stalled database holds it open")
	assert.InDelta(t, settlementTimeout.Seconds(), time.Until(deadline).Seconds(), 1.0)
}

// Each settlement is bounded on its own, so a slow one does not spend the
// budget of the next.
func TestSettlingBoundsEachCallSeparately(t *testing.T) {
	base := context.Background()

	first, doneFirst := settling(base)
	defer doneFirst()
	firstDeadline, ok := first.Deadline()
	require.True(t, ok)

	doneFirst()

	second, doneSecond := settling(base)
	defer doneSecond()
	secondDeadline, ok := second.Deadline()
	require.True(t, ok)

	require.NoError(t, second.Err(), "the second settlement inherited the first's cancellation")
	assert.False(t, secondDeadline.Before(firstDeadline), "the second settlement inherited the first's deadline")
}
