//go:build nymv2 && nymv2bundle && cgo

package configuration

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestV2BundledGuide(t *testing.T) {
	require.NoError(t, checkNymAuthVerifier(v2Example(t)))
}
