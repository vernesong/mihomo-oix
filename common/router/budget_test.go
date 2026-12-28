package router

import (
	"sync"
	"testing"
)

func TestConcurrentBudget(t *testing.T) {
	b := &Budget{max: 32}
	if !b.Take(31) || b.Take(2) || !b.Take(1) {
		t.Fatal("incorrect capacity")
	}
	b.Give(32)
	var wg sync.WaitGroup
	for range 48 {
		wg.Go(func() {
			for range 300 {
				if b.Take(3) {
					b.Give(3)
				}
			}
		})
	}
	wg.Wait()
	if b.used.Load() != 0 || !b.Take(32) {
		t.Fatal("budget leaked")
	}
}
