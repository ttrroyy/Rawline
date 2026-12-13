//go:build !windows

package main

func wdttPlusPlatformArgs(args []string) ([]string, error) { return args, nil }
