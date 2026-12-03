package service_test

// refresh_debug_log_test.go: with DEBUG_REFRESH_LOG on, every refresh writes
// one journal line naming the token it consumed and the one it issued, so a
// later refusal can be matched to the success that spent the token.
//
// On 2026-12-04 a client's proxy kept presenting spent refresh tokens, and
// successful refreshes left no trace: whether it was a concurrent double
// refresh, a retry, or a stale copy could not be told from the server side.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/sweeney/identity/internal/domain"
	"github.com/sweeney/identity/internal/mocks"
	"github.com/sweeney/identity/internal/service"
)

const debugRaw = "presented-token-value-long-enough-AbC123"

// newDebugLogService returns a service whose RotateToken succeeds, with the
// debug log either captured or left off.
func newDebugLogService(t *testing.T, enable bool) (*service.AuthService, *[]string) {
	t.Helper()
	ctrl := gomock.NewController(t)
	users := mocks.NewMockUserRepository(ctrl)
	tokens := mocks.NewMockTokenRepository(ctrl)

	users.EXPECT().GetByID("user-123").Return(activeUser(), nil).AnyTimes()
	// RefreshForClient checks the token's binding before rotating it.
	tokens.EXPECT().GetByHash(gomock.Any()).Return(&domain.RefreshToken{
		ID: "tok-old", UserID: "user-123", FamilyID: "fam-9", ClientID: "muse",
	}, nil).AnyTimes()
	tokens.EXPECT().RotateToken(gomock.Any(), gomock.Any()).DoAndReturn(
		func(hash string, newTok *domain.RefreshToken) (*domain.RefreshToken, error) {
			newTok.UserID = "user-123"
			newTok.FamilyID = "fam-9"
			return &domain.RefreshToken{
				ID: "tok-old", UserID: "user-123", TokenHash: hash,
				FamilyID: "fam-9", ClientID: "muse",
				IssuedAt:  time.Now().Add(-8 * 24 * time.Hour),
				ExpiresAt: time.Now().Add(22 * 24 * time.Hour),
			}, nil
		}).AnyTimes()

	svc := service.NewAuthService(newTestIssuer(t), users, tokens, nil, mocks.NewMockBackupService(ctrl), mocks.NewMockAuditRepository(ctrl), 30*24*time.Hour)
	var lines []string
	if enable {
		svc.SetDebugLogForTest(func(format string, args ...any) {
			lines = append(lines, fmt.Sprintf(format, args...))
		})
	}
	return svc, &lines
}

func TestRefreshDebugLog_Success_NamesBothTokens(t *testing.T) {
	svc, lines := newDebugLogService(t, true)

	res, err := svc.RefreshForClient(debugRaw, "muse", service.RequestMeta{IP: "2606:54c1::d5", UserAgent: "authd/3"})
	require.NoError(t, err)

	require.Len(t, *lines, 1)
	line := (*lines)[0]
	assert.True(t, strings.HasPrefix(line, "auth: refresh ok "), line)
	assert.Contains(t, line, `user="alice"`)
	assert.Contains(t, line, `client="muse"`)
	assert.Contains(t, line, `family="fam-9"`)
	assert.Contains(t, line, "via=oauth")
	assert.Contains(t, line, `presented="…AbC123"`)
	assert.Contains(t, line, fmt.Sprintf(`issued="…%s"`, res.RefreshToken[len(res.RefreshToken)-6:]))
	assert.Contains(t, line, "presented_age=192h ", "how long the client held the token it spent, in whole hours")
	assert.Contains(t, line, `ip="2606:54c1::d5"`)
	assert.Contains(t, line, `ua="authd/3"`)
}

func TestRefreshDebugLog_DirectRefresh_SaysAPI(t *testing.T) {
	svc, lines := newDebugLogService(t, true)

	_, err := svc.Refresh(debugRaw, service.RequestMeta{})
	require.NoError(t, err)
	require.Len(t, *lines, 1)
	assert.Contains(t, (*lines)[0], "via=api")
}

func TestRefreshDebugLog_OffByDefault(t *testing.T) {
	svc, lines := newDebugLogService(t, false)

	_, err := svc.RefreshForClient(debugRaw, "muse", service.RequestMeta{})
	require.NoError(t, err)
	assert.Empty(t, *lines, "nothing is captured, and the default writes nothing either")
}

// A refused reuse logs the suffix of the token presented, which is the
// `issued` suffix of the success that handed it out.
func TestRefreshDebugLog_Reuse_NamesPresentedToken(t *testing.T) {
	h := newReuseHarness(t, domain.RevokeReasonRotated, "fam-1")
	var lines []string
	h.svc.SetDebugLogForTest(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})

	_, err := h.svc.Refresh(debugRaw, reuseCaller)
	require.ErrorIs(t, err, service.ErrTokenFamilyCompromised)

	require.Len(t, lines, 1)
	line := lines[0]
	assert.True(t, strings.HasPrefix(line, "auth: refresh refused "), line)
	assert.Contains(t, line, `presented="…AbC123"`)
	assert.Contains(t, line, "reason=rotated")
	assert.Contains(t, line, `family="fam-1"`)
	assert.Contains(t, line, `client="thermostat"`)
	assert.Contains(t, line, `ip="203.0.113.9"`)
}

func TestRefreshDebugLog_ShortTokenIsNotExpanded(t *testing.T) {
	h := newReuseHarness(t, domain.RevokeReasonRotated, "fam-1")
	var lines []string
	h.svc.SetDebugLogForTest(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})

	_, _ = h.svc.Refresh("abc", reuseCaller)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `presented="…"`, "a token too short to quote a suffix of is not quoted at all")
}

func TestRefreshDebugLog_AgeFormat(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30s"},
		{4*time.Minute + 27*time.Second, "4m"},
		{3*time.Hour + 59*time.Minute, "3h"},
		{-time.Second, "0s"},
	} {
		assert.Equal(t, tc.want, service.FormatAgeForTest(tc.d), tc.d.String())
	}
}
