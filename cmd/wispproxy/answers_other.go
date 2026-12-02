//go:build !unix

package main

func readFromBackground() {}

func readPaused(error) bool { return false }
