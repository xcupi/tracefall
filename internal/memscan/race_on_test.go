//go:build race

package memscan

// raceEnabled reports whether the binary was built with the race detector.
// The detector instruments every memory access, so a throughput floor measured
// under it says nothing about the scanner's real speed.
const raceEnabled = true
