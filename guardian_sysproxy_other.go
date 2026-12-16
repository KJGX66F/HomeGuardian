//go:build !windows

package main

func sysProxyTakeover(addr string) {}
func sysProxyRestore()             {}
func sysProxyCleanupStale()        {}
