//go:build ignore

package main

import (
	"encoding/json"
	"gopkg.in/yaml.v3"
	"os"
)

func main() {
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var v any
	if err = yaml.Unmarshal(b, &v); err != nil {
		panic(err)
	}
	json.NewEncoder(os.Stdout).Encode(v)
}
