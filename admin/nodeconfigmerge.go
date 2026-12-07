package main

// nodeconfigmerge.go: what an admin panel does to a node-config change before
// signing it.
//
// MERGE. A node keeps ONE record per target (one per node, one network-wide),
// and a newer record replaces the older one whole. Signing only the fields a
// form shows would therefore reset every field it does not show -- changing
// the network-wide discovery switches would also wipe the network-wide relay,
// exit and proxy settings. So every field the change leaves unset (nil) is
// carried over from the record currently stored for the same target.
//
// RULE. A record that switches off trackers, the DHT and the rendezvous server
// together leaves the nodes it reaches with no way to find their network -- and
// no way to receive the record that would fix it. Nodes refuse to obey that
// (they keep trackers on), but the admin should hear it while the form is still
// open, not discover it from a node's log.

import (
	"reflect"
	"strings"
)

// mergeNodeConfig returns change with every nil pointer field taken from prev.
// Reflection rather than a field list, so a field added to SignedNodeConfig
// later is carried over without anyone remembering to add it here.
func mergeNodeConfig(prev, change SignedNodeConfig) SignedNodeConfig {
	out := change
	ov := reflect.ValueOf(&out).Elem()
	pv := reflect.ValueOf(prev)
	for i := 0; i < ov.NumField(); i++ {
		f := ov.Field(i)
		if f.Kind() == reflect.Pointer && f.IsNil() && f.CanSet() {
			f.Set(pv.Field(i))
		}
	}
	return out
}

// discoveryRuleError explains why c must not be signed, or returns "".
// A nil switch is "leave as it is" and never counts as off.
func discoveryRuleError(c SignedNodeConfig) string {
	off := func(p *bool) bool { return p != nil && !*p }
	if !off(c.TrackersOn) || !off(c.DHT) {
		return ""
	}
	if off(c.RendezvousOn) {
		return "this would switch off trackers, the DHT and the rendezvous server together, " +
			"leaving no way to find the network — keep at least one of them on"
	}
	if c.Rendezvous == nil || strings.TrimSpace(*c.Rendezvous) == "" {
		return "with trackers and the DHT off, the rendezvous server is the only way to find the " +
			"network — enter its URL (and credentials, if it needs them) in the same settings"
	}
	return ""
}
