package delegationclock

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	w32TimeExecutable          = "w32tm.exe"
	w32TimeQueryDefaultTimeout = 5 * time.Second
)

// w32TimeQueryTimeout bounds one w32tm status query. It is a variable so tests
// can exercise the timeout refusal path without waiting the full default.
var w32TimeQueryTimeout = w32TimeQueryDefaultTimeout

// w32TimeCommandRunner is the context-aware command seam used by the default
// w32tm status runner.
var w32TimeCommandRunner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// w32TimeStatusRunner executes `w32tm.exe /query /status` directly without a
// shell under a bounded timeout. It is a seam so tests can exercise parser and
// command failure paths without requiring a real w32time service.
var w32TimeStatusRunner = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), w32TimeQueryTimeout)
	defer cancel()
	out, err := w32TimeCommandRunner(ctx, w32TimeExecutable, "/query", "/status")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("w32tm query exceeded %s timeout: %w", w32TimeQueryTimeout, ctxErr)
		}
		return nil, err
	}
	return out, nil
}

func readW32TimeStatus() (int, time.Duration, error) {
	out, err := w32TimeStatusRunner()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, 0, fmt.Errorf("delegation clock: w32tm query timed out: %w", err)
		}
		return 0, 0, fmt.Errorf("delegation clock: w32tm query failed: %w", err)
	}
	return parseW32TimeStatus(out)
}

// parseW32TimeStatus parses English `w32tm /query /status` output. It enforces
// the documented English field grammar: every line must be a unique recognized
// label (Leap Indicator, Stratum, Precision, Root Delay, Root Dispersion,
// ReferenceId, Last Successful Sync Time, Source or Poll Interval), and unknown
// labels, duplicate labels, empty lines (apart from one trailing newline),
// mixed-locale lines and malformed values refuse.
//
// Leap Indicator must be a single digit 0-3 followed by optional parenthesized
// text. Stratum must be in 1..15. Root Delay and Root Dispersion are unsigned
// decimal seconds (digits with an optional fractional part and an `s` suffix)
// converted to time.Duration with fractional nanoseconds rounded up. The
// returned uncertainty is the RFC 5905 synchronization distance: Root
// Dispersion plus half of Root Delay, with the half rounded up and overflow
// refused. Source must be nonempty and must not identify the local or a
// free-running clock. A leap indicator of 3 maps to STAUnsync; stratum 16 and
// other invalid strata refuse.
func parseW32TimeStatus(out []byte) (int, time.Duration, error) {
	if !utf8.Valid(out) {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output is not valid UTF-8")
	}
	text := string(out)
	lines := strings.Split(text, "\n")
	seen := make(map[string]bool)
	var (
		leap           int
		leapSeen       bool
		stratumSeen    bool
		delay          time.Duration
		delaySeen      bool
		dispersion     time.Duration
		dispersionSeen bool
		sourceSeen     bool
	)
	for i, raw := range lines {
		if strings.HasSuffix(raw, "\r") {
			raw = strings.TrimSuffix(raw, "\r")
		}
		if raw == "" {
			if i == len(lines)-1 && len(lines) > 1 && strings.HasSuffix(text, "\n") {
				continue
			}
			return 0, 0, fmt.Errorf("delegation clock: empty w32tm output line")
		}
		if strings.ContainsRune(raw, '\r') {
			return 0, 0, fmt.Errorf("delegation clock: malformed w32tm line ending")
		}
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 {
			return 0, 0, fmt.Errorf("delegation clock: malformed w32tm line %q", raw)
		}
		label := raw[:colon]
		value := strings.TrimSpace(raw[colon+1:])
		if seen[label] {
			return 0, 0, fmt.Errorf("delegation clock: duplicate w32tm %s", label)
		}
		seen[label] = true
		switch label {
		case "Leap Indicator":
			parsed, err := parseW32TimeLeapIndicator(value)
			if err != nil {
				return 0, 0, err
			}
			leap, leapSeen = parsed, true
		case "Stratum":
			if _, err := parseW32TimeStratum(value); err != nil {
				return 0, 0, err
			}
			stratumSeen = true
		case "Root Delay":
			parsed, err := parseW32TimeSeconds(value)
			if err != nil {
				return 0, 0, fmt.Errorf("delegation clock: invalid w32tm Root Delay: %w", err)
			}
			delay, delaySeen = parsed, true
		case "Root Dispersion":
			parsed, err := parseW32TimeSeconds(value)
			if err != nil {
				return 0, 0, fmt.Errorf("delegation clock: invalid w32tm Root Dispersion: %w", err)
			}
			dispersion, dispersionSeen = parsed, true
		case "Source":
			if err := validateW32TimeSource(value); err != nil {
				return 0, 0, err
			}
			sourceSeen = true
		case "Precision":
			if err := validateW32TimeSignedIntWithNote(value, "Precision"); err != nil {
				return 0, 0, err
			}
		case "ReferenceId":
			if err := validateW32TimeReferenceID(value); err != nil {
				return 0, 0, err
			}
		case "Last Successful Sync Time":
			if err := validateW32TimeSyncTime(value); err != nil {
				return 0, 0, err
			}
		case "Poll Interval":
			if err := validateW32TimeUnsignedIntWithNote(value, "Poll Interval"); err != nil {
				return 0, 0, err
			}
		default:
			return 0, 0, fmt.Errorf("delegation clock: unknown w32tm label %q", label)
		}
	}
	if !leapSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Leap Indicator")
	}
	if !stratumSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Stratum")
	}
	if !delaySeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Root Delay")
	}
	if !dispersionSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Root Dispersion")
	}
	if !sourceSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Source")
	}
	halfDelay := delay / 2
	if delay%2 != 0 {
		halfDelay++
	}
	if halfDelay > time.Duration(math.MaxInt64)-dispersion {
		return 0, 0, fmt.Errorf("delegation clock: w32tm synchronization distance overflows")
	}
	maxError := dispersion + halfDelay
	status := 0
	if leap == 3 {
		status = STAUnsync
	}
	return status, maxError, nil
}

func parseW32TimeLeapIndicator(value string) (int, error) {
	if value == "" {
		return 0, fmt.Errorf("delegation clock: empty w32tm Leap Indicator")
	}
	if len(value) < 1 || value[0] < '0' || value[0] > '3' {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Leap Indicator %q", value)
	}
	n := int(value[0] - '0')
	if len(value) == 1 {
		return n, nil
	}
	rest := value[1:]
	note, ok := singleParenNote(rest, false)
	if !ok {
		return 0, fmt.Errorf("delegation clock: malformed w32tm Leap Indicator %q", value)
	}
	allowed := map[int][]string{
		0: {"no warning"},
		1: {"last minute has 61 seconds"},
		2: {"last minute has 59 seconds"},
		3: {"unsynchronized", "clock not synchronized", "not synchronized"},
	}[n]
	okNote := false
	for _, want := range allowed {
		if strings.EqualFold(note, want) {
			okNote = true
			break
		}
	}
	if !okNote {
		return 0, fmt.Errorf("delegation clock: unexpected w32tm Leap Indicator note %q", value)
	}
	return n, nil
}

// singleParenNote parses exactly one non-empty outer "(note)" group. Balanced
// parentheses are allowed inside a note (for example "(syncd by (S)NTP)"), but
// a second top-level group such as "(x)(y)" is refused.
func singleParenNote(raw string, trimSpace bool) (string, bool) {
	text := raw
	if trimSpace {
		text = strings.TrimSpace(raw)
	}
	if len(text) < 3 || text[0] != '(' || text[len(text)-1] != ')' {
		return "", false
	}
	depth := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 || (depth == 0 && i != len(text)-1) {
				return "", false
			}
		}
	}
	if depth != 0 {
		return "", false
	}
	inner := strings.TrimSpace(text[1 : len(text)-1])
	if inner == "" {
		return "", false
	}
	return inner, true
}

func parseW32TimeStratum(value string) (int, error) {
	if value == "" {
		return 0, fmt.Errorf("delegation clock: empty w32tm Stratum")
	}
	i := 0
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Stratum %q", value)
	}
	if i < len(value) {
		if _, ok := singleParenNote(value[i:], true); !ok {
			return 0, fmt.Errorf("delegation clock: invalid w32tm Stratum %q", value)
		}
	}
	n, err := strconv.Atoi(value[:i])
	if err != nil || n < 1 || n > 15 {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Stratum %q", value)
	}
	return n, nil
}

func parseW32TimeSeconds(value string) (time.Duration, error) {
	if !strings.HasSuffix(value, "s") {
		return 0, fmt.Errorf("invalid w32tm decimal seconds %q", value)
	}
	number := strings.TrimSuffix(value, "s")
	intPart, fracPart, ok := splitW32TimeDecimal(number)
	if !ok {
		return 0, fmt.Errorf("invalid w32tm decimal seconds %q", value)
	}
	const (
		nanosPerSecond = uint64(time.Second)
		maxDuration    = uint64(math.MaxInt64)
	)
	maxSeconds := maxDuration / nanosPerSecond
	intPart = strings.TrimLeft(intPart, "0")
	if intPart == "" {
		intPart = "0"
	}
	if len(intPart) > len(strconv.FormatUint(maxSeconds, 10)) {
		return 0, fmt.Errorf("w32tm decimal seconds %q overflows", value)
	}
	seconds, err := strconv.ParseUint(intPart, 10, 64)
	if err != nil || seconds > maxSeconds {
		return 0, fmt.Errorf("w32tm decimal seconds %q overflows", value)
	}
	var fracNanos uint64
	roundUp := false
	for i := 0; i < 9; i++ {
		fracNanos *= 10
		if i < len(fracPart) {
			fracNanos += uint64(fracPart[i] - '0')
		}
	}
	for i := 9; i < len(fracPart); i++ {
		if fracPart[i] != '0' {
			roundUp = true
			break
		}
	}
	if roundUp {
		fracNanos++
	}
	base := seconds * nanosPerSecond
	if fracNanos > maxDuration-base {
		return 0, fmt.Errorf("w32tm decimal seconds %q overflows", value)
	}
	return time.Duration(base + fracNanos), nil
}

func splitW32TimeDecimal(number string) (string, string, bool) {
	if number == "" {
		return "", "", false
	}
	dot := strings.IndexByte(number, '.')
	if dot < 0 {
		for i := 0; i < len(number); i++ {
			if number[i] < '0' || number[i] > '9' {
				return "", "", false
			}
		}
		return number, "", true
	}
	if dot == 0 || dot == len(number)-1 || strings.IndexByte(number[dot+1:], '.') >= 0 {
		return "", "", false
	}
	for i := 0; i < len(number); i++ {
		if i == dot {
			continue
		}
		if number[i] < '0' || number[i] > '9' {
			return "", "", false
		}
	}
	return number[:dot], number[dot+1:], true
}

var w32TimeSyncTimeRE = regexp.MustCompile(`^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4}) ([0-9]{1,2}):([0-9]{2}):([0-9]{2}) (AM|PM)$`)

func validateW32TimeSyncTime(value string) error {
	m := w32TimeSyncTimeRE.FindStringSubmatch(value)
	if m == nil {
		return fmt.Errorf("delegation clock: invalid w32tm Last Successful Sync Time %q", value)
	}
	nums := make([]int, 6)
	for i := 0; i < 6; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return fmt.Errorf("delegation clock: invalid w32tm Last Successful Sync Time %q", value)
		}
		nums[i] = n
	}
	month, day, year, hour, minute, second := nums[0], nums[1], nums[2], nums[3], nums[4], nums[5]
	if month < 1 || month > 12 || year < 1970 || year > 9999 || hour < 1 || hour > 12 || minute > 59 || second > 59 {
		return fmt.Errorf("delegation clock: invalid w32tm Last Successful Sync Time %q", value)
	}
	maxDay := time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day < 1 || day > maxDay {
		return fmt.Errorf("delegation clock: invalid w32tm Last Successful Sync Time %q", value)
	}
	return nil
}

func validateW32TimeSource(value string) error {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fmt.Errorf("delegation clock: empty w32tm Source")
	}
	host := trimmed
	if comma := strings.IndexByte(trimmed, ','); comma >= 0 {
		host = strings.TrimSpace(trimmed[:comma])
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimRight(host, ".")
	if host == "" {
		return fmt.Errorf("delegation clock: empty w32tm Source host")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" {
		return fmt.Errorf("delegation clock: loopback w32tm Source %q", value)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return fmt.Errorf("delegation clock: local w32tm Source %q", value)
		}
	}
	for _, marker := range []string{"local cmos clock", "local clock", "free-running system clock", "free running system clock", "cmos", "system clock", "locl"} {
		if lowerHost == marker {
			return fmt.Errorf("delegation clock: local or free-running w32tm Source %q", value)
		}
	}
	return nil
}

func validateW32TimeSignedIntWithNote(value, label string) error {
	if value == "" {
		return fmt.Errorf("delegation clock: empty w32tm %s", label)
	}
	i := 0
	if value[i] == '+' || value[i] == '-' {
		i++
	}
	start := i
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		i++
	}
	if i == start {
		return fmt.Errorf("delegation clock: invalid w32tm %s %q", label, value)
	}
	if i < len(value) {
		if _, ok := singleParenNote(value[i:], true); !ok {
			return fmt.Errorf("delegation clock: invalid w32tm %s %q", label, value)
		}
	}
	return nil
}

func validateW32TimeUnsignedIntWithNote(value, label string) error {
	if value == "" {
		return fmt.Errorf("delegation clock: empty w32tm %s", label)
	}
	i := 0
	for i < len(value) && value[i] >= '0' && value[i] <= '9' {
		i++
	}
	if i == 0 {
		return fmt.Errorf("delegation clock: invalid w32tm %s %q", label, value)
	}
	if i < len(value) {
		if _, ok := singleParenNote(value[i:], true); !ok {
			return fmt.Errorf("delegation clock: invalid w32tm %s %q", label, value)
		}
	}
	return nil
}

func validateW32TimeReferenceID(value string) error {
	if len(value) < 3 || value[0] != '0' || (value[1] != 'x' && value[1] != 'X') {
		return fmt.Errorf("delegation clock: invalid w32tm ReferenceId %q", value)
	}
	i := 2
	for i < len(value) && isHexDigit(value[i]) {
		i++
	}
	if i == 2 || i-2 > 8 {
		return fmt.Errorf("delegation clock: invalid w32tm ReferenceId %q", value)
	}
	if i < len(value) {
		if _, ok := singleParenNote(value[i:], true); !ok {
			return fmt.Errorf("delegation clock: invalid w32tm ReferenceId %q", value)
		}
	}
	return nil
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}
