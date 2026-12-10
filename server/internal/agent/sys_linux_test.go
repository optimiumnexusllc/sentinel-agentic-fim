package agent

import (
	"fmt"
	"sync"
	"testing"
)

// The fanotify and FID readers describe processes concurrently (regression:
// unsynchronised user cache, "concurrent map writes" crash on Ubuntu 24.04).
func TestDescribeProcessConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				userName(fmt.Sprint((i*50 + j) % 40))
				describeProcess(1)
			}
		}(i)
	}
	wg.Wait()
}
