// Command terraform-provider-cp is the Terraform provider for the control plane (API-01): another
// client of the same published management API, identified as client "iac".
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/personalash/terraform-provider-cp/internal/provider"
)

var version = "dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run with support for debuggers")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.terraform.io/personalash/cp",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
