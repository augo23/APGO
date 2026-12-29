package main

import "time"

// quietHoldConfirmed is the phone's half of a hold (ios/core/power.go). This
// node never asks for one.
func quietHoldConfirmed(*session, time.Duration) {}
