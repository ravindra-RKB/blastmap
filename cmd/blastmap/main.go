// Command blastmap shows what an attacker can reach from a compromised action,
// dependency or account.
package main

import (
	"os"

	"blastmap/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr)) }
