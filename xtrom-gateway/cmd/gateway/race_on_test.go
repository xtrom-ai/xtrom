//go:build race

package main

// The race detector slows code 5–20×: wall-clock budgets in tests scale by this.
const raceSlowdown = 20
