//go:build !race

// Package racebuild tells tests whether they run with the race detector. It
// makes code 5 to 10 times slower and needs much more memory, so limits of time
// and memory mean something else there.
package racebuild

// On is true when the race detector is part of the build.
const On = false
