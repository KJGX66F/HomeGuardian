package main

import "testing"

// 全部国家 + limit 时，AU/CA 等稀有国家的最优节点必须入选，
// 不能被 JP 节点占满前排（2026-12-10 用户反馈：看不到澳大利亚节点）。
func TestDiversifyByCountryKeepsRareCountries(t *testing.T) {
	var nodes []Node
	id := 1
	for i := 0; i < 40; i++ {
		nodes = append(nodes, Node{ID: id, Country: "JP", Class: "residential", Reach: "handshake-ok", Score: int64(10000 - i)})
		id++
	}
	nodes = append(nodes, Node{ID: id, Country: "AU", Class: "residential", Reach: "handshake-ok", Score: 100})
	auID := id
	id++
	nodes = append(nodes, Node{ID: id, Country: "CA", Class: "residential", Reach: "handshake-ok", Score: 90})
	caID := id

	sortNodes(nodes)
	out := diversifyByCountry(nodes, 30)
	if len(out) != 30 {
		t.Fatalf("want 30 nodes, got %d", len(out))
	}
	found := map[int]bool{}
	for _, n := range out {
		found[n.ID] = true
	}
	if !found[auID] || !found[caID] {
		t.Fatalf("AU/CA best nodes must survive diversification, got %v", found)
	}
}

func TestCountryStatsCounts(t *testing.T) {
	nodes := []Node{
		{Country: "JP", CountryName: "Japan", Class: "residential"},
		{Country: "JP", CountryName: "Japan", Class: "unknown"},
		{Country: "AU", CountryName: "Australia", Class: "residential"},
		{Country: "JP", CountryName: "Japan", Class: "datacenter"},
	}
	stats := countryStats(nodes)
	if len(stats) != 2 {
		t.Fatalf("want 2 countries, got %+v", stats)
	}
	if stats[0].CC != "JP" || stats[0].Total != 2 || stats[0].Residential != 1 {
		t.Fatalf("JP stat wrong: %+v", stats[0])
	}
	if stats[1].CC != "AU" || stats[1].Residential != 1 {
		t.Fatalf("AU stat wrong: %+v", stats[1])
	}
}
