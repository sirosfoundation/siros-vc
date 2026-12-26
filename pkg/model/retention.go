package model

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Retention says when the datastore stops holding a document.
//
// Removing a document has always been something an operator does by hand;
// this is the configuration that also lets the issuer do it, on a deadline
// derived from an event in the document's own life. It never takes the
// manual route away: an administrative delete reaches a document whatever
// its retention says, including one already carrying a deadline.
//
// The zero value keeps documents indefinitely, which is what an empty rule
// list means and what "indefinite" parses to.
type Retention struct {
	// Rules is empty for indefinite retention. Each rule contributes a
	// deadline and the EARLIEST of them wins, so "on_issuance+7D,
	// on_expiry+30D" keeps a collected document for a week and drops an
	// uncollected one a month after it stops being issuable.
	Rules []RetentionRule
}

// RetentionAnchor is the event a rule measures from.
type RetentionAnchor string

const (
	// RetentionOnIssuance measures from the completion of an issuance.
	RetentionOnIssuance RetentionAnchor = "on_issuance"
	// RetentionOnExpiry measures from meta.valid_not_after.
	RetentionOnExpiry RetentionAnchor = "on_expiry"
)

// RetentionRule is one anchor and the offset past it.
type RetentionRule struct {
	Anchor RetentionAnchor
	// N is the offset's magnitude, zero for an anchor written on its own.
	N int
	// Unit is the offset's unit, one of retentionUnits. Zero when N is.
	Unit byte
}

// retentionUnit is one accepted unit: its token, its name for messages, and
// how it moves a timestamp.
type retentionUnit struct {
	token byte
	name  string
	// months is non-zero for the calendar units, which cannot be a
	// time.Duration because the length of a month is not a constant.
	months int
	fixed  time.Duration
	days   int
}

// retentionUnits is the whole accepted set.
//
// There is no unit below a minute. MongoDB's TTL monitor runs once every 60
// seconds, so a shorter deadline could be written in the configuration and
// then not be honoured as written - and a retention that quietly means
// something other than what it says is worse than one that cannot be
// expressed.
var retentionUnits = []retentionUnit{
	{token: 'm', name: "minutes", fixed: time.Minute},
	{token: 'H', name: "hours", fixed: time.Hour},
	{token: 'D', name: "days", days: 1},
	{token: 'W', name: "weeks", days: 7},
	{token: 'M', name: "months", months: 1},
	{token: 'Y', name: "years", months: 12},
}

func lookupRetentionUnit(token byte) (retentionUnit, bool) {
	for _, u := range retentionUnits {
		if u.token == token {
			return u, true
		}
	}
	return retentionUnit{}, false
}

// RetentionIndefinite is the configuration value that keeps documents until
// an operator removes them.
const RetentionIndefinite = "indefinite"

// ParseRetention reads a retention expression.
//
//	retention := "indefinite" | rule ("," rule)*
//	rule      := ("on_issuance" | "on_expiry") offset?
//	offset    := "+" digits unit
//	unit      := "m" | "H" | "D" | "W" | "M" | "Y"
//
// Units are case-sensitive and every other case variant is refused rather
// than accepted as an alias. It would be friendlier to take "+7d" for
// "+7D", and that friendliness is what makes "m" and "M" dangerous: six
// forgiving units teach that case does not matter, and then minutes and
// months - 43200 times apart - are one shift key away from each other in
// the setting that decides when data is deleted. Refusing the rest keeps
// the surface at that one pair, where the error message can say so.
func ParseRetention(s string) (Retention, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return Retention{}, fmt.Errorf("retention is empty; write %q or a rule such as \"on_expiry\"", RetentionIndefinite)
	}
	if trimmed == RetentionIndefinite {
		return Retention{}, nil
	}

	parts := strings.Split(trimmed, ",")
	rules := make([]RetentionRule, 0, len(parts))
	seen := map[RetentionAnchor]bool{}
	for _, part := range parts {
		rule, err := parseRetentionRule(strings.TrimSpace(part))
		if err != nil {
			return Retention{}, err
		}
		// Two rules on one anchor are not a conflict the earliest-wins
		// arithmetic cannot resolve - but one of them is dead, and an
		// operator who wrote both meant something by each.
		if seen[rule.Anchor] {
			return Retention{}, fmt.Errorf("retention names %q twice; one anchor takes one rule", rule.Anchor)
		}
		seen[rule.Anchor] = true
		rules = append(rules, rule)
	}
	return Retention{Rules: rules}, nil
}

func parseRetentionRule(s string) (RetentionRule, error) {
	if s == RetentionIndefinite {
		return RetentionRule{}, fmt.Errorf("%q cannot be combined with a rule: it is what having no rules means", RetentionIndefinite)
	}

	anchorText, offset, hasOffset := strings.Cut(s, "+")
	var anchor RetentionAnchor
	switch RetentionAnchor(anchorText) {
	case RetentionOnIssuance:
		anchor = RetentionOnIssuance
	case RetentionOnExpiry:
		anchor = RetentionOnExpiry
	default:
		return RetentionRule{}, fmt.Errorf("unknown retention rule %q; rules are %q, %q, or %q",
			s, RetentionOnIssuance, RetentionOnExpiry, RetentionIndefinite)
	}
	if !hasOffset {
		return RetentionRule{Anchor: anchor}, nil
	}

	if offset == "" {
		return RetentionRule{}, fmt.Errorf("retention rule %q has a %q with nothing after it", s, "+")
	}
	digits, unitToken := offset[:len(offset)-1], offset[len(offset)-1]
	unit, ok := lookupRetentionUnit(unitToken)
	if !ok {
		return RetentionRule{}, retentionUnitError(s, unitToken)
	}
	if digits == "" {
		return RetentionRule{}, fmt.Errorf("retention rule %q has a unit with no number before it", s)
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 0 {
		return RetentionRule{}, fmt.Errorf("retention rule %q does not have a whole number of %s", s, unit.name)
	}
	if limit := maxRetentionOffset(unit); n > limit {
		return RetentionRule{}, fmt.Errorf("retention rule %q keeps documents for longer than this can express; the most is %d %s",
			s, limit, unit.name)
	}
	return RetentionRule{Anchor: anchor, N: n, Unit: unit.token}, nil
}

// retentionMaxYears bounds every offset. A retention policy measured in
// centuries is indistinguishable from "indefinite", which the config can
// say directly, so there is nothing to lose by refusing one.
const retentionMaxYears = 1000

// maxRetentionOffset is the largest N this unit can carry.
//
// Without it a number that passes Atoi can still overflow the arithmetic
// DeadlineFrom does: an offset in minutes or hours becomes a
// time.Duration, which runs out at about 292 years, and wraps NEGATIVE
// past that. That turns the longest retention an operator can write into
// a deadline centuries before the anchor, so a document saved under it is
// due for deletion the moment it is written - the failure is not a
// rejected config but silent, immediate data loss.
func maxRetentionOffset(u retentionUnit) int {
	switch {
	case u.months != 0:
		return retentionMaxYears * 12 / u.months
	case u.days != 0:
		return retentionMaxYears * 365 / u.days
	default:
		// A Duration is int64 nanoseconds, so it runs out around 292
		// years whatever retentionMaxYears says. That bound is the real
		// one for the fixed units, and it is the one that was being
		// crossed.
		return int(math.MaxInt64 / int64(u.fixed))
	}
}

// retentionUnitError names the unit the operator probably meant, when the
// one they wrote is the same letter in the other case.
func retentionUnitError(rule string, token byte) error {
	for _, u := range retentionUnits {
		if strings.EqualFold(string(u.token), string(token)) {
			return fmt.Errorf("retention rule %q uses unit %q; units are case-sensitive, and %q is %s",
				rule, string(token), string(u.token), u.name)
		}
	}
	return fmt.Errorf("retention rule %q uses unknown unit %q; units are m (minutes), H (hours), D (days), W (weeks), M (months), Y (years)",
		rule, string(token))
}

// Indefinite reports whether documents are kept until an operator removes
// them.
func (r Retention) Indefinite() bool { return len(r.Rules) == 0 }

// RuleFor returns the rule anchored on anchor, if there is one.
func (r Retention) RuleFor(anchor RetentionAnchor) (RetentionRule, bool) {
	for _, rule := range r.Rules {
		if rule.Anchor == anchor {
			return rule, true
		}
	}
	return RetentionRule{}, false
}

// DeadlineFrom returns when a document anchored at t should be deleted.
//
// Months and years are calendar arithmetic, and they clamp to the last day
// of the target month instead of spilling into the next one: one month
// after 31 January is 28 February, not 3 March, which is where
// time.AddDate's normalisation puts it. ageThresholdDate in this package
// makes the same correction for the same reason.
func (r RetentionRule) DeadlineFrom(t time.Time) time.Time {
	unit, ok := lookupRetentionUnit(r.Unit)
	if !ok || r.N == 0 {
		return t
	}
	switch {
	case unit.months != 0:
		return addMonthsClamped(t, r.N*unit.months)
	case unit.days != 0:
		return t.AddDate(0, 0, r.N*unit.days)
	default:
		return t.Add(time.Duration(r.N) * unit.fixed)
	}
}

// addMonthsClamped adds whole months, keeping the day of the month where
// the target month has one and taking its last day where it does not.
func addMonthsClamped(t time.Time, months int) time.Time {
	year, month, day := t.Date()
	total := int(month) - 1 + months
	targetYear := year + total/12
	targetMonth := time.Month(total%12 + 1)
	if last := daysInMonth(targetYear, targetMonth); day > last {
		day = last
	}
	return time.Date(targetYear, targetMonth, day, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
}

// daysInMonth returns the number of days in a month. Day zero of the next
// month is the last day of this one.
func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// String renders the expression back in the form it was written.
func (r Retention) String() string {
	if r.Indefinite() {
		return RetentionIndefinite
	}
	parts := make([]string, 0, len(r.Rules))
	for _, rule := range r.Rules {
		parts = append(parts, rule.String())
	}
	return strings.Join(parts, ", ")
}

// String renders one rule in the form it was written.
func (r RetentionRule) String() string {
	if r.N == 0 || r.Unit == 0 {
		return string(r.Anchor)
	}
	return fmt.Sprintf("%s+%d%s", r.Anchor, r.N, string(r.Unit))
}

// Describe renders the retention in words, for the line this is logged on
// at startup. A "+7M" meant for minutes reads back as "7 months" there,
// which is the one place the m/M pair is cheap to catch.
func (r Retention) Describe() string {
	if r.Indefinite() {
		return "keep until deleted administratively"
	}
	parts := make([]string, 0, len(r.Rules))
	for _, rule := range r.Rules {
		parts = append(parts, rule.Describe())
	}
	return strings.Join(parts, "; ")
}

// Describe renders one rule in words.
func (r RetentionRule) Describe() string {
	event := "issuance"
	if r.Anchor == RetentionOnExpiry {
		event = "expiry"
	}
	unit, ok := lookupRetentionUnit(r.Unit)
	if !ok || r.N == 0 {
		return fmt.Sprintf("delete at %s", event)
	}
	name := unit.name
	if r.N == 1 {
		name = strings.TrimSuffix(name, "s")
	}
	return fmt.Sprintf("delete %d %s after %s", r.N, name, event)
}

// RetentionForScope returns the retention governing a datastore scope: the
// scope's own when it sets one, otherwise the datastore default.
//
// An unknown scope gets the default rather than an error. Scopes are
// checked where they are configured; this answers a storage question about
// a document, and a document whose scope is not configured still has to be
// held under some rule.
func (c DatastoreConfig) RetentionForScope(scope string) (Retention, error) {
	if s, ok := c.Scopes[scope]; ok && strings.TrimSpace(s.Retention) != "" {
		r, err := ParseRetention(s.Retention)
		if err != nil {
			return Retention{}, fmt.Errorf("scope %q: %w", scope, err)
		}
		return r, nil
	}
	return c.RetentionDefault()
}

// RetentionDefault returns the retention a scope without an entry of its
// own gets.
//
// That is not only the scopes configured without a retention of their own:
// a datastore holds documents under scopes the configuration never names,
// and RetentionForScope answers for those too. Anything deciding which
// scopes a rule reaches has to start here.
func (c DatastoreConfig) RetentionDefault() (Retention, error) {
	if strings.TrimSpace(c.Retention) == "" {
		// Absent only when the defaults were never applied, as in a
		// hand-built test config. Indefinite is the reading that takes
		// nothing away.
		return Retention{}, nil
	}
	return ParseRetention(c.Retention)
}
