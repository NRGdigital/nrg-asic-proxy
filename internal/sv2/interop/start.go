//go:build interop

// Command interop starts the local regtest pool and prints only its public key.
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/btcsuite/btcd/btcec/v2"
)

func main() {
	key, err := btcec.NewPrivateKey()
	if err != nil {
		log.Fatal(err)
	}
	public := sv2.EncodeAuthorityKey(key.PubKey())
	cmd := exec.Command("docker", "compose", "-f", "internal/sv2/interop/docker-compose.yml",
		"up", "--wait", "--wait-timeout", "120")
	cmd.Env = append(os.Environ(), "SRI_TEST_PUBLIC="+public, "SRI_TEST_SECRET="+sv2.EncodeAuthoritySecret(key))
	key.Zero()
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatal(err)
	}
	fmt.Println(public)
}
