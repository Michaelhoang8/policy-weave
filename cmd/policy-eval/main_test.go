package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestStrictJSONWalker(t *testing.T) {
	for _, raw := range []string{`{"x":1,"x":2}`, `{"x":{"a":1,"a":2}}`, `{"x":NaN}`, strings.Repeat("[", 50) + "0" + strings.Repeat("]", 50)} {
		decoder := json.NewDecoder(strings.NewReader(raw))
		decoder.UseNumber()
		if err := walk(decoder, 0); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	decoder := json.NewDecoder(strings.NewReader(`{"x":1} {}`))
	decoder.UseNumber()
	if err := walk(decoder, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := decoder.Token(); err == io.EOF {
		t.Fatal("trailing tokens disappeared")
	}
}
