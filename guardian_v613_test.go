package main

import (
	"strings"
	"testing"
)

func TestV613SNIPoolParse(t *testing.T) {
	pool := parseSNIPool("www.cloudflare.com\nBAD NAME\none.one.one.one\nwww.cloudflare.com\nconsumer-masque.cloudflareclient.com\n")
	if len(pool) != 2 || pool[0] != "www.cloudflare.com" {
		t.Fatalf("pool=%v", pool)
	}
}

func TestV613SNIFromFrontName(t *testing.T) {
	if got := sniFromFrontName("IPv6·H2 [::1]:443 SNI=one.one.one.one"); got != "one.one.one.one" {
		t.Fatalf("got %s", got)
	}
	if got := sniFromFrontName("IPv6·H3 [::1]:443"); got != defaultWarpSNI {
		t.Fatalf("got %s", got)
	}
}

func TestV613CapReserve(t *testing.T) {
	var names []string
	for i := 0; i < 20; i++ {
		names = append(names, "优选·H2 1.1.1.1:443")
	}
	names = append(names, "优选·H2 1.1.1.1:443 SNI=one.one.one.one")
	out := capWithSNIReserve(names, 12)
	found := false
	for _, n := range out {
		if strings.Contains(n, "SNI=") {
			found = true
		}
	}
	if len(out) != 12 || !found {
		t.Fatalf("out=%d found=%v", len(out), found)
	}
}

func TestV613Version(t *testing.T) {
	if guardianVersion != "v61.8.25" {
		t.Fatalf("version=%s", guardianVersion)
	}
}
