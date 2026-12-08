package xpfw

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const backendStatusTTL = time.Minute

type backendStatus struct {
	latencyMS int
	observed  time.Time
}

var backendObservations = struct {
	sync.RWMutex
	byAddress map[string]backendStatus
}{byAddress: make(map[string]backendStatus)}

// Only real, rule-matched connection attempts populate this status.
func observeBackend(address string, started time.Time, err error) {
	now := time.Now()
	ms := int(now.Sub(started).Milliseconds())
	if err != nil {
		ms = -1
	}
	backendObservations.Lock()
	backendObservations.byAddress[address] = backendStatus{latencyMS: ms, observed: now}
	backendObservations.Unlock()
}

func preferredBackend(dests []string, now time.Time) string {
	backendObservations.RLock()
	defer backendObservations.RUnlock()
	best, bestMS := "", 0
	unknown := ""
	for _, dest := range dests {
		state, seen := backendObservations.byAddress[dest]
		if !seen || now.Sub(state.observed) >= backendStatusTTL {
			if unknown == "" {
				unknown = dest
			}
		} else if state.latencyMS >= 0 && (best == "" || state.latencyMS < bestMS) {
			best, bestMS = dest, state.latencyMS
		}
	}
	if best != "" {
		return best
	}
	return unknown
}

func recentBackendStatus(now time.Time) map[string]int {
	backendObservations.RLock()
	defer backendObservations.RUnlock()
	out := make(map[string]int)
	for addr, state := range backendObservations.byAddress {
		if now.Sub(state.observed) < backendStatusTTL {
			out[addr] = state.latencyMS
		}
	}
	return out
}

func pruneBackendStatus(rules []Rule) {
	active := make(map[string]bool)
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		for _, targets := range [][]string{rule.Dest, rule.Fallback} {
			for _, address := range targets {
				active[address] = true
			}
		}
	}
	backendObservations.Lock()
	defer backendObservations.Unlock()
	for address := range backendObservations.byAddress {
		if !active[address] {
			delete(backendObservations.byAddress, address)
		}
	}
}

// backendKey gives equivalent IP, DNS and port spellings the same identity.
func backendKey(address string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return strings.TrimSpace(address)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	if p, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(p)
	}
	return net.JoinHostPort(host, port)
}

func containsBackend(dests []string, key string) bool {
	for _, dest := range dests {
		if backendKey(dest) == key {
			return true
		}
	}
	return false
}

func hasDistinctFallback(dests, fallback []string) bool {
	for _, target := range fallback {
		if target != "" && !containsBackend(dests, backendKey(target)) {
			return true
		}
	}
	return false
}

// dialPicked retries other addresses before forwarding any bytes. Each group
// shares a deadline, including DNS, so dead targets cannot multiply the wait.
func dialPicked(entry *sniRouteEntry, preferred string, viaFallback bool) (net.Conn, string, bool, error) {
	if entry == nil {
		conn, err := dialBackendWithDNSCache("tcp", preferred, backendDialTimeout)
		return conn, preferred, false, err
	}
	if !entry.pinned() {
		conn, target, err := dialGroup(entry.dests, preferred, nil, backendDialTimeout, false)
		return conn, target, false, err
	}
	if viaFallback {
		for _, target := range entry.dests {
			if claimPinnedRetry(target, time.Now()) {
				conn, _, err := dialGroup([]string{target}, target, nil, failoverDialTimeout, true)
				if err == nil {
					return conn, target, false, nil
				}
				break
			}
		}
	} else {
		conn, target, err := dialGroup(entry.dests, preferred, nil, failoverDialTimeout, true)
		if err == nil {
			return conn, target, false, nil
		}
		preferred = selectBackend(entry.fallback, entry.strategy, &entry.counter)
	}
	conn, target, err := dialGroup(entry.fallback, preferred, entry.dests, backendDialTimeout, false)
	return conn, target, true, err
}

func dialGroup(dests []string, preferred string, excluded []string, budget time.Duration, pinned bool) (net.Conn, string, error) {
	// The usual single-address route needs no slice to hold retry candidates.
	if len(dests) == 1 && len(excluded) == 0 {
		conn, err := dialRuleBackend(dests[0], budget, pinned)
		return conn, dests[0], err
	}

	start := max(slices.Index(dests, preferred), 0)
	candidates := make([]string, 0, len(dests))
	for i := range dests {
		target := dests[(start+i)%len(dests)]
		key := backendKey(target)
		if target == "" || containsBackend(excluded, key) || containsBackend(candidates, key) {
			continue
		}
		candidates = append(candidates, target)
	}

	deadline := time.Now().Add(budget)
	var lastErr error
	var lastTarget string
	for i, target := range candidates {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		conn, err := dialRuleBackend(target, remaining/time.Duration(len(candidates)-i), pinned)
		if err == nil {
			return conn, target, nil
		}
		lastErr, lastTarget = err, target
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no remaining backend in route (preferred %q)", preferred)
	}
	return nil, lastTarget, lastErr
}

func dialRuleBackend(target string, timeout time.Duration, pinned bool) (net.Conn, error) {
	started := time.Now()
	conn, err := dialBackendWithDNSCache("tcp", target, timeout)
	observeBackend(target, started, err)
	noteDialResult(target, err == nil)
	if pinned {
		failoverObserve(target, err)
	}
	return conn, err
}
