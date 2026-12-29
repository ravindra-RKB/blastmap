package server

import (
	"context"
	"testing"
)

// "No findings" after a crash would be the worst possible answer.
func TestCacheAfterPanic(t *testing.T) {
	c := newCache[[]int](2)
	key := [32]byte{1}
	func() {
		defer func() { _ = recover() }()
		_, _ = c.get(t.Context(), key, func(context.Context) ([]int, error) { panic("test") })
	}()
	got, err := c.get(t.Context(), key, func(context.Context) ([]int, error) { return []int{7}, nil })
	if err != nil || len(got) != 1 {
		t.Errorf("got %v, %v", got, err)
	}
}
