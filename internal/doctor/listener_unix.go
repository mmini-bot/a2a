//go:build !windows

package doctor

func checkListener(*Report, string, bool) {}
