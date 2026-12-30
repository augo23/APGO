package main

import "time"

// quietHoldConfirmed is the phone's half of a hold (ios/core/power.go). This
// node never asks for one.
func quietHoldConfirmed(*session, time.Duration) {}

// noteOldPeer is the phone's list of peers that do not know "hold".
func noteOldPeer(*session) {}

// pauseWhileDormant is where a phone's background loops stop. This node never does.
func pauseWhileDormant(<-chan struct{}) bool { return false }
