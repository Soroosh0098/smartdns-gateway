package main

import "strings"

func canonical(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func (s *service) selected(name string) bool { return s.decide(name).Action == "relay" }
