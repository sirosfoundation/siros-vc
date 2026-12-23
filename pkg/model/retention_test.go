package model

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIndefiniteIsTheAbsenceOfRules(t *testing.T) {
	r, err := ParseRetention("indefinite")
	require.NoError(t, err)
	assert.True(t, r.Indefinite())
	assert.Empty(t, r.Rules)
	assert.Equal(t, "indefinite", r.String())

	// The zero value is the same thing, so a config that never set
	// retention does not need a nil check to be read.
	assert.True(t, Retention{}.Indefinite())
}

func TestAnAnchorOnItsOwnDeletesAtTheEvent(t *testing.T) {
	r, err := ParseRetention("on_expiry")
	require.NoError(t, err)
	require.Len(t, r.Rules, 1)
	assert.Equal(t, RetentionOnExpiry, r.Rules[0].Anchor)
	assert.Zero(t, r.Rules[0].N)

	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	assert.Equal(t, at, r.Rules[0].DeadlineFrom(at))
}

func TestEveryUnitMovesTheDeadlineItsOwnWay(t *testing.T) {
	// A Saturday in a 31-day month, so the day-of-month survives every
	// addition below and each unit is distinguishable from the others.
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)

	tts := []struct {
		expr string
		want time.Time
	}{
		{"on_issuance+45m", at.Add(45 * time.Minute)},
		{"on_issuance+3H", at.Add(3 * time.Hour)},
		{"on_issuance+10D", time.Date(2026, 1, 20, 9, 30, 0, 0, time.UTC)},
		{"on_issuance+2W", time.Date(2026, 1, 24, 9, 30, 0, 0, time.UTC)},
		{"on_issuance+7M", time.Date(2026, 8, 10, 9, 30, 0, 0, time.UTC)},
		{"on_issuance+1Y", time.Date(2027, 1, 10, 9, 30, 0, 0, time.UTC)},
	}
	for _, tt := range tts {
		t.Run(tt.expr, func(t *testing.T) {
			r, err := ParseRetention(tt.expr)
			require.NoError(t, err)
			require.Len(t, r.Rules, 1)
			assert.Equal(t, tt.want, r.Rules[0].DeadlineFrom(at))
		})
	}
}

// m and M are the pair the case-sensitivity exists for: 45 minutes and 45
// months land four years apart.
func TestMinutesAndMonthsAreDifferentUnits(t *testing.T) {
	at := time.Date(2026, 1, 10, 9, 30, 0, 0, time.UTC)

	minutes, err := ParseRetention("on_issuance+45m")
	require.NoError(t, err)
	months, err := ParseRetention("on_issuance+45M")
	require.NoError(t, err)

	assert.Equal(t, time.Date(2026, 1, 10, 10, 15, 0, 0, time.UTC), minutes.Rules[0].DeadlineFrom(at))
	assert.Equal(t, time.Date(2029, 10, 10, 9, 30, 0, 0, time.UTC), months.Rules[0].DeadlineFrom(at))
}

// time.AddDate would make this 3 March. A month after the last day of a
// month is the last day of the next one.
func TestAMonthPastAMonthEndClampsInsteadOfSpilling(t *testing.T) {
	r, err := ParseRetention("on_expiry+1M")
	require.NoError(t, err)

	jan31 := time.Date(2026, 1, 31, 8, 0, 0, 0, time.UTC)
	assert.Equal(t, time.Date(2026, 2, 28, 8, 0, 0, 0, time.UTC), r.Rules[0].DeadlineFrom(jan31))

	// 2028 is a leap year, so the same clamp lands a day later.
	jan31Leap := time.Date(2028, 1, 31, 8, 0, 0, 0, time.UTC)
	assert.Equal(t, time.Date(2028, 2, 29, 8, 0, 0, 0, time.UTC), r.Rules[0].DeadlineFrom(jan31Leap))

	// A year from 29 February lands on the 28th, not on 1 March.
	year, err := ParseRetention("on_expiry+1Y")
	require.NoError(t, err)
	feb29 := time.Date(2028, 2, 29, 8, 0, 0, 0, time.UTC)
	assert.Equal(t, time.Date(2029, 2, 28, 8, 0, 0, 0, time.UTC), year.Rules[0].DeadlineFrom(feb29))
}

func TestTheWrongCaseIsRefusedAndNamesTheRightUnit(t *testing.T) {
	tts := []struct {
		expr string
		want string
	}{
		{"on_issuance+7d", `"D" is days`},
		{"on_issuance+2h", `"H" is hours`},
		{"on_issuance+1y", `"Y" is years`},
		{"on_issuance+3w", `"W" is weeks`},
		{"on_issuance+30S", `unknown unit "S"`},
	}
	for _, tt := range tts {
		t.Run(tt.expr, func(t *testing.T) {
			_, err := ParseRetention(tt.expr)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

// Both cases of this one letter are valid, so neither may be "corrected"
// into the other.
func TestBothCasesOfTheMinuteAndMonthLetterAreAccepted(t *testing.T) {
	for _, expr := range []string{"on_issuance+5m", "on_issuance+5M"} {
		_, err := ParseRetention(expr)
		require.NoError(t, err, expr)
	}
}

func TestMalformedExpressionsAreRefused(t *testing.T) {
	tts := []struct {
		name string
		expr string
		want string
	}{
		{"empty", "", "retention is empty"},
		{"unknown anchor", "on_collection+1D", "unknown retention rule"},
		{"indefinite mixed with a rule", "indefinite, on_expiry", "cannot be combined"},
		{"plus with nothing after it", "on_expiry+", `has a "+" with nothing after it`},
		{"unit with no number", "on_expiry+D", "unit with no number"},
		{"not a number", "on_expiry+xD", "whole number of days"},
		{"one anchor twice", "on_expiry+1D, on_expiry+2D", "twice"},
	}
	for _, tt := range tts {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseRetention(tt.expr)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestSeveralRulesParseAndRoundTrip(t *testing.T) {
	r, err := ParseRetention("on_issuance+7D, on_expiry+30D")
	require.NoError(t, err)
	require.Len(t, r.Rules, 2)

	issuance, ok := r.RuleFor(RetentionOnIssuance)
	require.True(t, ok)
	assert.Equal(t, 7, issuance.N)
	expiry, ok := r.RuleFor(RetentionOnExpiry)
	require.True(t, ok)
	assert.Equal(t, 30, expiry.N)

	assert.Equal(t, "on_issuance+7D, on_expiry+30D", r.String())
}

// The startup log is where a "+7M" meant for minutes is cheap to catch, so
// it has to read as the unit that was actually parsed.
func TestDescribeNamesTheUnitInWords(t *testing.T) {
	tts := []struct {
		expr string
		want string
	}{
		{"indefinite", "keep until deleted administratively"},
		{"on_expiry", "delete at expiry"},
		{"on_issuance+1D", "delete 1 day after issuance"},
		{"on_issuance+7M", "delete 7 months after issuance"},
		{"on_issuance+7m", "delete 7 minutes after issuance"},
		{"on_issuance+7D, on_expiry+30D", "delete 7 days after issuance; delete 30 days after expiry"},
	}
	for _, tt := range tts {
		t.Run(tt.expr, func(t *testing.T) {
			r, err := ParseRetention(tt.expr)
			require.NoError(t, err)
			assert.Equal(t, tt.want, r.Describe())
		})
	}
}

func TestWhitespaceAroundRulesIsAccepted(t *testing.T) {
	r, err := ParseRetention("  on_issuance+7D ,  on_expiry+30D  ")
	require.NoError(t, err)
	assert.Len(t, r.Rules, 2)
}

func TestAScopeOverridesTheDatastoreDefault(t *testing.T) {
	cfg := DatastoreConfig{
		Retention: "on_expiry",
		Scopes: map[string]DatastoreScope{
			"pid":  {Retention: "on_issuance"},
			"ehic": {},
		},
	}

	pid, err := cfg.RetentionForScope("pid")
	require.NoError(t, err)
	_, ok := pid.RuleFor(RetentionOnIssuance)
	assert.True(t, ok, "the scope's own rule wins")

	ehic, err := cfg.RetentionForScope("ehic")
	require.NoError(t, err)
	_, ok = ehic.RuleFor(RetentionOnExpiry)
	assert.True(t, ok, "a scope with no rule of its own inherits the default")

	unknown, err := cfg.RetentionForScope("not-configured")
	require.NoError(t, err)
	_, ok = unknown.RuleFor(RetentionOnExpiry)
	assert.True(t, ok, "an unconfigured scope is held under the default, not refused")
}

// A config assembled in code rather than loaded from YAML never had
// defaults applied. Reading it must not invent a retention.
func TestAnUnsetDefaultKeepsDocumentsIndefinitely(t *testing.T) {
	r, err := DatastoreConfig{}.RetentionForScope("pid")
	require.NoError(t, err)
	assert.True(t, r.Indefinite())
}

func TestABadScopeExpressionNamesTheScope(t *testing.T) {
	cfg := DatastoreConfig{
		Retention: "on_expiry",
		Scopes:    map[string]DatastoreScope{"pid": {Retention: "on_issuance+7q"}},
	}
	_, err := cfg.RetentionForScope("pid")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `scope "pid"`)
}

// A number that passes Atoi can still overflow the arithmetic the deadline
// is computed with. An offset in hours becomes a time.Duration, which runs
// out around 292 years and wraps negative past that - turning the longest
// retention an operator could write into a deadline centuries BEFORE the
// anchor, so the document is due for deletion the moment it is saved.
func TestAnOffsetTooLargeToRepresentIsRefused(t *testing.T) {
	for _, expr := range []string{
		"on_expiry+3000000H",
		"on_issuance+200000000m",
		"on_expiry+1000000D",
		"on_issuance+99999Y",
	} {
		_, err := ParseRetention(expr)
		require.Error(t, err, "%q must be refused, not wrapped into the past", expr)
		assert.Contains(t, err.Error(), "the most is")
	}
}

// The bound must not refuse any retention a deployment would really write.
func TestOffsetsAnyDeploymentWouldWriteAreAccepted(t *testing.T) {
	for _, expr := range []string{
		"on_expiry+30D", "on_issuance+7D", "on_expiry+10Y",
		"on_issuance+525600m", "on_expiry+87600H", "on_expiry+520W", "on_issuance+120M",
	} {
		_, err := ParseRetention(expr)
		require.NoError(t, err, "%q is an ordinary retention and must parse", expr)
	}
}

// Whatever the bound refuses, everything it accepts must still move the
// deadline FORWARD. This is the property the bound exists to protect.
func TestEveryAcceptedOffsetMovesTheDeadlineForward(t *testing.T) {
	anchor := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)
	for _, u := range retentionUnits {
		limit := maxRetentionOffset(u)
		for _, n := range []int{1, limit} {
			rule := RetentionRule{Anchor: RetentionOnExpiry, N: n, Unit: u.token}
			assert.True(t, rule.DeadlineFrom(anchor).After(anchor),
				"%d%s moved the deadline backwards", n, string(u.token))
		}
	}
}

// RuleFor answers for the anchor it was asked about and no other: a
// configuration carrying only on_issuance must not be read as scheduling
// anything at expiry.
func TestRuleForAnswersOnlyForTheAnchorItWasAsked(t *testing.T) {
	r, err := ParseRetention("on_issuance+7D")
	require.NoError(t, err)

	issuance, ok := r.RuleFor(RetentionOnIssuance)
	require.True(t, ok)
	assert.Equal(t, 7, issuance.N)

	_, ok = r.RuleFor(RetentionOnExpiry)
	assert.False(t, ok, "there is no expiry rule to find")

	_, ok = Retention{}.RuleFor(RetentionOnExpiry)
	assert.False(t, ok, "and indefinite carries no rule at all")
}

// A bare anchor round-trips as itself rather than growing a "+0" offset.
func TestABareAnchorRendersWithoutAnOffset(t *testing.T) {
	for _, expr := range []string{"on_expiry", "on_issuance", "on_issuance, on_expiry"} {
		r, err := ParseRetention(expr)
		require.NoError(t, err)
		assert.Equal(t, expr, r.String())
	}
}
