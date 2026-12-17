package main

import "testing"

func TestParsePublicURL(t *testing.T) {
	for in, ok := range map[string]bool{
		"https://panel.example.com": true, "https://panel.example.com:8443/": true, "http://localhost:8443": true,
		"panel.example.com": false, "http://panel.example.com": false, "https://panel.example.com/sub": false,
		"https://user@panel.example.com": false, "https://panel.example.com?x=1": false, "ftp://panel.example.com": false, "https://": false,
	} {
		if u, e := parsePublicURL(in); (e == nil && u != nil) != ok {
			t.Errorf("%s: %v %v", in, u, e)
		}
	}
	if u, e := parsePublicURL(""); u != nil || e != nil {
		t.Error("none:", u, e)
	}
}
