//go:build !(darwin && cgo)

package main

// Built without cgo the check can't be made. Hyperfocus builds with it.
func keychainWouldAsk(svc, acct string, write bool) error { return nil }
