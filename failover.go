package xpfw

import (
	"sort"
	"sync"
	"time"
)

// A pinned landing is preferred until real connection attempts repeatedly fail.
// Once down, the next connection after a cooldown can try it again. There are
// no periodic or extra connections for health checks.
const (
	failoverDialTimeout = 3 * time.Second
	failoverRetryDelay  = 15 * time.Second
	failoverThreshold   = 3
	failoverEventCap    = 100
)

type pinnedTarget struct {
	down    bool
	fails   int
	retryAt time.Time
	since   time.Time
	lastErr string
	rules   []int
}

// FailoverState is a pinned landing that is currently down.
type FailoverState struct {
	Target  string `json:"target"`
	RuleIDs []int  `json:"rule_ids"`
	Since   string `json:"since"`
	Error   string `json:"error,omitempty"`
}

// FailoverEvent is one transition, kept until the panel acknowledges it so a
// transition that happened while the panel was offline is still reported.
type FailoverEvent struct {
	Seq     uint64 `json:"seq"`
	Target  string `json:"target"`
	RuleIDs []int  `json:"rule_ids"`
	Down    bool   `json:"down"`
	At      string `json:"at"`
	Error   string `json:"error,omitempty"`
}

// FailoverReport rides on the heartbeat.
type FailoverReport struct {
	Down   []FailoverState `json:"down,omitempty"`
	Events []FailoverEvent `json:"events,omitempty"`
}

var (
	failoverMu     sync.Mutex
	pinnedTargets  = make(map[string]*pinnedTarget)
	failoverEvents []FailoverEvent
	failoverSeq    uint64
)

// setPinnedTargets makes the monitor watch exactly the pinned landings of rules.
// A landing that stays pinned keeps its state, so a push that changes some other
// rule does not reset a landing that is down back to up.
func setPinnedTargets(rules []Rule) {
	next := make(map[string][]int)
	for _, r := range rules {
		if !r.Enabled || !hasDistinctFallback(r.Dest, r.Fallback) {
			continue
		}
		for _, d := range r.Dest {
			next[d] = append(next[d], r.ID)
		}
	}

	now := time.Now()
	failoverMu.Lock()
	defer failoverMu.Unlock()
	updated := make(map[string]*pinnedTarget, len(next))
	for addr, ids := range next {
		t := pinnedTargets[addr]
		if t == nil {
			t = &pinnedTarget{since: now}
		}
		sort.Ints(ids)
		t.rules = ids
		updated[addr] = t
	}
	pinnedTargets = updated
}

func failoverIsDown(addr string) bool {
	failoverMu.Lock()
	defer failoverMu.Unlock()
	t := pinnedTargets[addr]
	return t != nil && t.down
}

// claimPinnedRetry allows one real connection to retry a down target after the
// cooldown. Other concurrent connections keep using the fallback.
func claimPinnedRetry(addr string, now time.Time) bool {
	failoverMu.Lock()
	defer failoverMu.Unlock()
	t := pinnedTargets[addr]
	if t == nil || !t.down || now.Before(t.retryAt) {
		return false
	}
	t.retryAt = now.Add(failoverRetryDelay)
	return true
}

func failoverObserve(addr string, err error) {
	failoverMu.Lock()
	t := pinnedTargets[addr]
	if t == nil {
		failoverMu.Unlock()
		return
	}
	now := time.Now()
	var transition *FailoverEvent
	if err == nil {
		t.fails = 0
		if t.down {
			t.down, t.since = false, now
			transition = appendFailoverEventLocked(addr, t, false, now)
		}
	} else {
		t.lastErr = err.Error()
		if t.down {
			t.retryAt = now.Add(failoverRetryDelay)
		} else {
			t.fails++
			if t.fails >= failoverThreshold {
				t.down, t.since = true, now
				t.retryAt = now.Add(failoverRetryDelay)
				transition = appendFailoverEventLocked(addr, t, true, now)
			}
		}
	}
	failoverMu.Unlock()
	if transition == nil {
		return
	}
	if transition.Down {
		log.Warnf("[Failover] landing %s failed recent user dials (rules %v): new connections prefer fallback: %s", addr, transition.RuleIDs, transition.Error)
	} else {
		log.Infof("[Failover] landing %s accepted a user dial again (rules %v)", addr, transition.RuleIDs)
	}
}

func appendFailoverEventLocked(addr string, t *pinnedTarget, down bool, at time.Time) *FailoverEvent {
	// Time based so a restarted node never reuses a number the panel has already
	// acknowledged, and forced forward so it stays strictly increasing.
	seq := uint64(at.UnixNano())
	if seq <= failoverSeq {
		seq = failoverSeq + 1
	}
	failoverSeq = seq
	ev := FailoverEvent{
		Seq:     seq,
		Target:  addr,
		RuleIDs: append([]int(nil), t.rules...),
		Down:    down,
		At:      at.Format(time.RFC3339),
	}
	if down {
		ev.Error = t.lastErr
	}
	failoverEvents = append(failoverEvents, ev)
	if len(failoverEvents) > failoverEventCap {
		failoverEvents = append([]FailoverEvent(nil), failoverEvents[len(failoverEvents)-failoverEventCap:]...)
	}
	return &ev
}

// failoverReport is what the next heartbeat carries, nil when there is nothing
// to say.
func failoverReport() *FailoverReport {
	failoverMu.Lock()
	defer failoverMu.Unlock()
	rep := &FailoverReport{}
	for addr, t := range pinnedTargets {
		if !t.down {
			continue
		}
		rep.Down = append(rep.Down, FailoverState{
			Target:  addr,
			RuleIDs: append([]int(nil), t.rules...),
			Since:   t.since.Format(time.RFC3339),
			Error:   t.lastErr,
		})
	}
	sort.Slice(rep.Down, func(i, j int) bool { return rep.Down[i].Target < rep.Down[j].Target })
	rep.Events = append(rep.Events, failoverEvents...)
	if len(rep.Down) == 0 && len(rep.Events) == 0 {
		return nil
	}
	return rep
}

// ackFailoverEvents drops the events the panel has confirmed. An ack of zero is
// what a panel too old to know about failover sends, and acknowledges nothing.
func ackFailoverEvents(upTo uint64) {
	if upTo == 0 {
		return
	}
	failoverMu.Lock()
	defer failoverMu.Unlock()
	kept := failoverEvents[:0]
	for _, ev := range failoverEvents {
		if ev.Seq > upTo {
			kept = append(kept, ev)
		}
	}
	failoverEvents = kept
}
