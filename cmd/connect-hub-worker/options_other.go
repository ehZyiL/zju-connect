//go:build !android

package main

import "github.com/mythologyli/zju-connect/internal/desktop"

func runtimeOptions() (desktop.RunOptions, error) { return desktop.RunOptions{}, nil }
