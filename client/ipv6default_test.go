package main

import "testing"

func TestIPv6OnUnlessDisabled(t *testing.T) {
	tr, fa := true, false
	cases := []struct {
		cfg  *bool
		env  string
		want bool
	}{
		{nil, "", true},       // key absent: on
		{&tr, "", true},       // explicit true
		{&fa, "", false},      // explicit false: the only file-level off
		{nil, "0", false},     // env disables
		{nil, "false", false}, // env disables
		{nil, "OFF", false},
		{&fa, "1", true},       // env re-enables over the file
		{nil, "garbage", true}, // unrecognised env leaves it on
	}
	for _, c := range cases {
		if got := ipv6FromConfig(c.cfg, c.env); got != c.want {
			t.Errorf("ipv6FromConfig(%v, %q) = %v, want %v", c.cfg, c.env, got, c.want)
		}
	}
}
