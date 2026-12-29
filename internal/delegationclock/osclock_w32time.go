package delegationclock

import (
	"fmt"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// w32TimeStatusRunner executes `w32tm.exe /query /status` directly without a
// shell. It is a seam so tests can exercise parser and command failure paths
// without requiring a real w32time service.
var w32TimeStatusRunner = func() ([]byte, error) {
	return exec.Command("w32tm.exe", "/query", "/status").Output()
}

func readW32TimeStatus() (int, time.Duration, error) {
	out, err := w32TimeStatusRunner()
	if err != nil {
		return 0, 0, fmt.Errorf("delegation clock: w32tm query failed: %w", err)
	}
	return parseW32TimeStatus(out)
}

// parseW32TimeStatus parses English `w32tm /query /status` output. It requires
// both the Leap Indicator and Root Dispersion fields and refuses duplicates,
// unknown labels, missing fields and invalid values. A leap indicator of 3
// means unsynchronized; Root Dispersion is a floating-point number of seconds.
func parseW32TimeStatus(out []byte) (int, time.Duration, error) {
	leapSeen, dispersionSeen := false, false
	leap := 0
	var maxError time.Duration
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		switch {
		case strings.HasPrefix(line, "Leap Indicator:"):
			if leapSeen {
				return 0, 0, fmt.Errorf("delegation clock: duplicate w32tm Leap Indicator")
			}
			value := strings.TrimSpace(strings.TrimPrefix(line, "Leap Indicator:"))
			parsed, err := parseW32TimeLeapIndicator(value)
			if err != nil {
				return 0, 0, err
			}
			leap, leapSeen = parsed, true
		case strings.HasPrefix(line, "Root Dispersion:"):
			if dispersionSeen {
				return 0, 0, fmt.Errorf("delegation clock: duplicate w32tm Root Dispersion")
			}
			value := strings.TrimSpace(strings.TrimPrefix(line, "Root Dispersion:"))
			parsed, err := parseW32TimeSeconds(value)
			if err != nil {
				return 0, 0, err
			}
			maxError, dispersionSeen = parsed, true
		}
	}
	if !leapSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Leap Indicator")
	}
	if !dispersionSeen {
		return 0, 0, fmt.Errorf("delegation clock: w32tm output missing Root Dispersion")
	}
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
	number := value
	if idx := strings.IndexByte(value, '('); idx >= 0 {
		if !strings.HasSuffix(value, ")") || strings.TrimSpace(value[idx+1:len(value)-1]) == "" {
			return 0, fmt.Errorf("delegation clock: malformed w32tm Leap Indicator %q", value)
		}
		number = strings.TrimSpace(value[:idx])
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 0 || n > 3 {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Leap Indicator %q", value)
	}
	return n, nil
}

func parseW32TimeSeconds(value string) (time.Duration, error) {
	if !strings.HasSuffix(value, "s") {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Root Dispersion %q", value)
	}
	number := strings.TrimSpace(strings.TrimSuffix(value, "s"))
	if number == "" {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Root Dispersion %q", value)
	}
	seconds, err := strconv.ParseFloat(number, 64)
	if err != nil || strings.HasPrefix(number, "-") || math.IsNaN(seconds) || math.IsInf(seconds, 0) || seconds < 0 {
		return 0, fmt.Errorf("delegation clock: invalid w32tm Root Dispersion %q", value)
	}
	maxSeconds := float64(math.MaxInt64 / int64(time.Second))
	if seconds > maxSeconds {
		return 0, fmt.Errorf("delegation clock: w32tm Root Dispersion %q overflows", value)
	}
	d := time.Duration(seconds * float64(time.Second))
	if d < 0 {
		return 0, fmt.Errorf("delegation clock: w32tm Root Dispersion %q overflows", value)
	}
	return d, nil
}
