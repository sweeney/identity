package service

import "time"

// SetClockForTest replaces the clock the refresh-reuse throttle reads.
func (s *AuthService) SetClockForTest(now func() time.Time) { s.now = now }

// SetDebugLogForTest captures the DEBUG_REFRESH_LOG lines.
func (s *AuthService) SetDebugLogForTest(f func(format string, args ...any)) { s.debugf = f }

// FormatAgeForTest exposes the debug log's age format.
func FormatAgeForTest(d time.Duration) string { return formatAge(d) }
