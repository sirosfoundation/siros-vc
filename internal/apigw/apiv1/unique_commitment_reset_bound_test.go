package apiv1

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A key part answered with inputs is tried with every opening that reads
// them, and the key is the PRODUCT of its parts. Sixteen parts of four is
// 4^16 keys built before any store call - an allocation no request should
// be able to ask for, from two numbers the configuration sets.
func TestTheKeyCandidateProductIsBounded(t *testing.T) {
	parts := func(counts ...int) [][]string {
		candidates := make([][]string, 0, len(counts))
		for _, n := range counts {
			texts := make([]string, 0, n)
			for i := range n {
				texts = append(texts, fmt.Sprint(i))
			}
			candidates = append(candidates, texts)
		}
		return candidates
	}

	t.Run("a real key passes", func(t *testing.T) {
		assert.True(t, withinKeyCandidates(parts()), "no parts is one empty key")
		assert.True(t, withinKeyCandidates(parts(1, 1, 1, 1)), "a key of plain values")
		assert.True(t, withinKeyCandidates(parts(4, 4, 4, 4)), "four parts with every key in rotation is 256")
	})

	t.Run("the configuration that exhausts memory does not", func(t *testing.T) {
		assert.False(t, withinKeyCandidates(parts(4, 4, 4, 4, 2)), "512 is past the limit")
		sixteen := make([]int, 16)
		for i := range sixteen {
			sixteen[i] = 4
		}
		assert.False(t, withinKeyCandidates(parts(sixteen...)), "4^16")
	})

	t.Run("the count cannot wrap on the way past the limit", func(t *testing.T) {
		// Multiplied to the end, a long enough product overflows and
		// comes back a small number - or a negative one - and passes a
		// check written as a single comparison at the end.
		many := make([]int, 64)
		for i := range many {
			many[i] = 4
		}
		assert.False(t, withinKeyCandidates(parts(many...)), "4^64")
	})
}
