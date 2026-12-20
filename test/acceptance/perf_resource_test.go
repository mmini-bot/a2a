package acceptance

// perfSampleBoth reads CPU seconds and resident memory for both daemons of a
// bench. The sum over the pair is what a two-node exchange costs; a single number
// would hide which side is doing the work.
//
// ok is false when the platform cannot sample (/proc absent) or the process is
// gone. Callers then omit the rows instead of printing a zero.
func perfSampleBoth(b *Bench) (cpuSeconds float64, rssKiB int64, ok bool) {
	return perfSampleHosts([]*Host{b.A, b.B})
}

// perfSampleHosts sums CPU seconds over every daemon and returns the largest
// RSS; ok is false if any non-nil host has no live process or /proc sample.
func perfSampleHosts(hosts []*Host) (cpuSeconds float64, rssKiB int64, ok bool) {
	for _, h := range hosts {
		if h == nil || h.cmd == nil || h.cmd.Process == nil {
			return 0, 0, false
		}
		s, err := sampleProc(h.cmd.Process.Pid)
		if err != nil {
			return 0, 0, false
		}
		cpuSeconds += s.CPUSeconds
		if s.RSSKiB > rssKiB {
			rssKiB = s.RSSKiB
		}
	}
	return cpuSeconds, rssKiB, true
}
