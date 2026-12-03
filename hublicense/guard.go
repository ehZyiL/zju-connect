package hublicense

import (
	"context"
	"sync"
	"time"
)

const (
	challengeTimeout = 8 * time.Second
	clockTolerance   = 5 * time.Second
	observationGap   = 30 * time.Second
)

type Guard struct {
	mu           sync.Mutex
	trust        *Trust
	component    string
	identity     string
	feature      string
	now          func() time.Time
	pending      Challenge
	challengeEnd time.Time
	claims       Claims
	deadline     time.Time
	lastObserved time.Time
	paused       bool
	expired      bool
}

func NewGuard(trust *Trust, component, identity, feature string) *Guard {
	return &Guard{trust: trust, component: component, identity: identity, feature: feature, now: time.Now}
}

func (guard *Guard) Challenge() (Challenge, error) {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	now := guard.now()
	if guard.trust == nil || !guard.observe(now) {
		return Challenge{}, ErrLicense
	}
	operation := "start"
	if guard.claims.Sequence != 0 {
		operation = "renew"
	}
	challenge, err := NewChallenge(guard.component, guard.identity, operation)
	if err != nil {
		return Challenge{}, err
	}
	guard.pending, guard.challengeEnd = challenge, now.Add(challengeTimeout)
	return challenge, nil
}

func (guard *Guard) Accept(proof Proof) error {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	now := guard.now()
	challenge, deadline := guard.pending, guard.challengeEnd
	guard.pending, guard.challengeEnd = Challenge{}, time.Time{}
	if !guard.observe(now) || !now.Before(deadline) {
		return ErrLicense
	}
	claims, err := guard.trust.VerifyProof(challenge, proof, now, guard.feature)
	if err != nil {
		return err
	}
	previous := guard.claims
	if previous.Sequence != 0 && (claims.Sequence <= previous.Sequence || claims.RunID != previous.RunID || claims.DeviceID != previous.DeviceID ||
		claims.Subject != previous.Subject || claims.DeviceJKT != previous.DeviceJKT || claims.Confirmation.JKT != previous.Confirmation.JKT) {
		return ErrLicense
	}
	guard.claims = claims
	guard.deadline = now.Add(time.Unix(claims.Expires, 0).Sub(now))
	guard.paused = false
	return nil
}

func (guard *Guard) Pause() {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	guard.paused = true
	guard.pending, guard.challengeEnd = Challenge{}, time.Time{}
}

func (guard *Guard) AcceptsNewWork() bool {
	guard.mu.Lock()
	defer guard.mu.Unlock()
	return guard.observe(guard.now()) && guard.claims.Sequence != 0 && !guard.paused
}

func (guard *Guard) Monitor(ctx context.Context, cancel context.CancelFunc) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			guard.mu.Lock()
			alive := guard.observe(guard.now())
			guard.mu.Unlock()
			if !alive {
				cancel()
				return
			}
		}
	}
}

func (guard *Guard) observe(now time.Time) bool {
	if guard.expired || now.IsZero() {
		return false
	}
	if !guard.lastObserved.IsZero() {
		elapsed := now.Sub(guard.lastObserved)
		wallElapsed := now.Round(0).Sub(guard.lastObserved.Round(0))
		if elapsed < 0 || elapsed > observationGap || wallElapsed < 0 || (elapsed-wallElapsed).Abs() > clockTolerance {
			guard.expired = true
		}
	}
	guard.lastObserved = now
	if !guard.deadline.IsZero() && (!now.Before(guard.deadline) || now.Unix() >= guard.claims.Expires) {
		guard.expired = true
	}
	return !guard.expired
}
