//go:build race

package access

// raceEnabled: the race detector slows code 5-10x, so timing budgets only log.
const raceEnabled = true
