package playground

import "syscall"

// limitMemory asks the kernel to refuse more data memory than MaxMemory, and to
// refuse files and core dumps.
func limitMemory() {
	for res, max := range map[int]uint64{syscall.RLIMIT_DATA: MaxMemory, syscall.RLIMIT_FSIZE: 0, syscall.RLIMIT_CORE: 0} {
		// A failure leaves the watcher in charge.
		_ = syscall.Setrlimit(res, &syscall.Rlimit{Cur: max, Max: max})
	}
}
