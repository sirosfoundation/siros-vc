package openid4vp

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func TestAgeAssertionDistinguishesAbsentFromEmptyHandle(t *testing.T) {
	for _, raw := range []string{
		`{"fn_id":"age_check","params":{"range":"16+"}}`,
		`{"fn_id":"age_check","params":{"range":"16+"},"return":""}`,
		`{"fn_id":"age_check","params":{"range":"16+"},"return":"adult"}`,
	} {
		var item ReqItem
		require.NoError(t, json.Unmarshal([]byte(raw), &item))
		y, err := yaml.Marshal(item)
		require.NoError(t, err)
		var other ReqItem
		require.NoError(t, yaml.Unmarshal(y, &other))
		b, err := json.Marshal(other)
		require.NoError(t, err)
		require.JSONEq(t, raw, string(b))
	}
}
