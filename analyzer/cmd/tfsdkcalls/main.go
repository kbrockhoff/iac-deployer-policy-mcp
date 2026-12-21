// Command tfsdkcalls writes, as JSON, the AWS SDK for Go v2 calls each resource and
// data source in a terraform-provider-aws or terraform-provider-awscc checkout makes per
// CRUD operation. For awscc (Cloud Control API) resources it also reports the
// CloudFormation type, its resource schema's handler permissions, and which handlers
// each operation invokes.
//
//	tfsdkcalls -dir path/to/terraform-provider-aws -version 6.75.0 -git-ref v6.75.0 -out calls.json
//	tfsdkcalls -dir path/to/terraform-provider-awscc -provider registry.terraform.io/hashicorp/awscc \
//		-version 1.70.0 -git-ref v1.70.0 -out awscc.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kbrockhoff/iac-deployer-policy-mcp/analyzer/internal/analyze"
)

func main() {
	dir := flag.String("dir", ".", "provider checkout (terraform-provider-aws or terraform-provider-awscc)")
	out := flag.String("out", "-", "output file ('-' for stdout)")
	provider := flag.String("provider", "registry.terraform.io/hashicorp/aws", "provider source address")
	version := flag.String("version", "", "provider version of the checkout, e.g. 6.75.0")
	gitRef := flag.String("git-ref", "", "git tag or commit of the checkout")
	flag.Parse()

	if err := run(*dir, *out, *provider, *version, *gitRef); err != nil {
		fmt.Fprintln(os.Stderr, "tfsdkcalls:", err)
		os.Exit(1)
	}
}

func run(dir, out, provider, version, gitRef string) error {
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	pkgs, err := analyze.Load(root)
	if err != nil {
		return err
	}
	result := analyze.New(root, pkgs).Analyze()
	result.Provider, result.Version, result.GitRef = provider, version, gitRef

	data, err := json.MarshalIndent(result, "", " ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if out == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}
