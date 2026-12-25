//go:build windows && !fakes

package main

func configure(u *ui) (setup, error) { return real(u) }
