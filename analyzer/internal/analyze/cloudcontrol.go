package analyze

// Support for providers built on the AWS Cloud Control API (hashicorp/awscc).
//
// terraform-provider-awscc registers generated resources and data sources in init()
// functions (registry.AddResourceFactory("awscc_s3_bucket", bucketResource)). Every
// factory configures a generic implementation with its CloudFormation type name
// (opts.WithCloudFormationTypeName("AWS::S3::Bucket")), and that implementation makes the
// same Cloud Control API calls for every resource type. The service permissions behind
// those calls are the CloudFormation resource handlers' permissions, which the provider
// repository bundles as resource schemas (internal/service/cloudformation/schemas).

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	registryPkgSuffix   = "/internal/registry"
	cloudControlPackage = "cloudcontrol"
	cfnSchemaDir        = "internal/service/cloudformation/schemas"
)

// registryFactories are the awscc registry functions, by the kind they register.
var registryFactories = map[string]string{
	"AddResourceFactory":     "resource",
	"AddDataSourceFactory":   "data_source",
	"AddListResourceFactory": "list",
}

// cloudControlHandlers maps the Cloud Control API operations that invoke a CloudFormation
// resource handler to that handler. GetResourceRequestStatus invokes none.
var cloudControlHandlers = map[string]string{
	"CreateResource": "create",
	"GetResource":    "read",
	"UpdateResource": "update",
	"DeleteResource": "delete",
	"ListResources":  "list",
}

// registryRegistrations finds registry.Add*Factory(name, factory) calls. A factory given
// as a call (generic.NewListResource(bucketResource)) is analysed through the called
// constructor, and its function argument supplies the CloudFormation type name.
func (a *Analyzer) registryRegistrations() ([]registration, []string) {
	var regs []registration
	var warnings []string
	for _, p := range a.pkgs {
		info := p.TypesInfo
		for _, file := range p.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				f := funcOf(info, call.Fun)
				if f == nil || f.Pkg() == nil || !strings.HasSuffix(f.Pkg().Path(), registryPkgSuffix) {
					return true
				}
				kind, ok := registryFactories[f.Name()]
				if !ok {
					return true
				}
				pos := a.position(call.Pos())
				name, ok := stringConst(info, call.Args[0])
				if !ok {
					warnings = append(warnings, fmt.Sprintf("%s: type name is not a constant", pos))
					return false
				}
				factory, configured := funcOf(info, call.Args[1]), (*types.Func)(nil)
				if factory != nil {
					configured = factory
				} else if inner, ok := ast.Unparen(call.Args[1]).(*ast.CallExpr); ok {
					factory = funcOf(info, inner.Fun)
					for _, arg := range inner.Args {
						if configured = funcOf(info, arg); configured != nil {
							break
						}
					}
				}
				if factory == nil {
					warnings = append(warnings, fmt.Sprintf("%s: %s: factory is not a function", pos, name))
					return false
				}
				reg := registration{
					kind: kind, name: name, service: filepath.Base(p.PkgPath), framework: "framework",
					factory: factory, pkg: p, cloudControl: true,
				}
				if configured != nil {
					reg.cfnType, reg.attributeNames = a.cloudFormationOptions(configured)
				}
				regs = append(regs, reg)
				return false
			})
		}
	}
	return regs, warnings
}

// cloudFormationOptions reads a generated factory's WithCloudFormationTypeName("...")
// argument and its top-level WithAttributeNameMap / WithPathAwareAttributeNameMap
// (map[string]string{tf: cfn}) entries.
func (a *Analyzer) cloudFormationOptions(factory *types.Func) (string, map[string]string) {
	fd := a.funcs[factory]
	if fd == nil {
		return "", nil
	}
	info := fd.pkg.TypesInfo
	var typeName string
	names := map[string]string{}
	ast.Inspect(fd.decl.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "WithCloudFormationTypeName":
			if v, ok := stringConst(info, call.Args[0]); ok && typeName == "" {
				typeName = v
			}
		case "WithAttributeNameMap", "WithPathAwareAttributeNameMap":
			// Path-aware maps key nested attributes as "Parent/child": keep top-level ones.
			if lit, ok := ast.Unparen(call.Args[0]).(*ast.CompositeLit); ok {
				for _, elt := range lit.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					tf, ok1 := stringConst(info, kv.Key)
					cfn, ok2 := stringConst(info, kv.Value)
					if ok1 && ok2 && !strings.Contains(tf, "/") {
						names[tf] = cfn
					}
				}
			}
		}
		return true
	})
	return typeName, names
}

// cfnSchema is the part of a CloudFormation resource schema the analyzer reads.
type cfnSchema struct {
	Handlers map[string]struct {
		Permissions []string `json:"permissions"`
	} `json:"handlers"`
	Tagging *struct {
		Taggable    *bool    `json:"taggable"`
		TagProperty string   `json:"tagProperty"`
		Permissions []string `json:"permissions"`
	} `json:"tagging"`
}

type loadedSchema struct {
	path   string
	schema *cfnSchema
	err    error
}

// cfnSchemaFor loads (once per type) the bundled resource schema of a CloudFormation
// type: AWS::S3::Bucket -> internal/service/cloudformation/schemas/AWS_S3_Bucket.json.
func (a *Analyzer) cfnSchemaFor(typeName string) loadedSchema {
	if s, ok := a.cfnSchemas[typeName]; ok {
		return s
	}
	rel := path.Join(cfnSchemaDir, strings.ReplaceAll(typeName, "::", "_")+".json")
	s := loadedSchema{path: rel}
	data, err := os.ReadFile(filepath.Join(a.root, filepath.FromSlash(rel)))
	if err == nil {
		s.schema = &cfnSchema{}
		err = json.Unmarshal(data, s.schema)
	}
	if err != nil {
		s.schema, s.err = nil, err
	}
	a.cfnSchemas[typeName] = s
	return s
}

// cloudFormation describes a Cloud Control registration's CloudFormation type, and which
// of its handlers each operation invokes through the Cloud Control calls it makes.
func (a *Analyzer) cloudFormation(reg registration, rt *ResourceType) {
	if reg.cfnType == "" {
		rt.Unanalysed = append(rt.Unanalysed, "cloudformation: no CloudFormation type name found")
		return
	}
	loaded := a.cfnSchemaFor(reg.cfnType)
	cf := &CloudFormation{TypeName: reg.cfnType, Schema: loaded.path}
	rt.CloudFormation = cf
	if loaded.err != nil {
		rt.Unanalysed = append(rt.Unanalysed,
			fmt.Sprintf("cloudformation: cannot read resource schema %s: %v", loaded.path, loaded.err))
		return
	}
	s := loaded.schema
	cf.Handlers = map[string][]string{}
	for handler, h := range s.Handlers {
		cf.Handlers[handler] = sortedUnique(h.Permissions)
	}
	if t := s.Tagging; t != nil && (t.Taggable == nil || *t.Taggable) && t.TagProperty != "" {
		cf.TaggingPermissions = sortedUnique(t.Permissions)
		cf.TagAttribute = tagAttribute(t.TagProperty, reg.attributeNames)
	}

	rt.Handlers = map[string][]string{}
	for op, calls := range rt.Operations {
		var handlers, missing []string
		for _, c := range calls {
			if c.Package != cloudControlPackage {
				continue
			}
			if h, ok := cloudControlHandlers[c.Operation]; ok {
				if _, defined := s.Handlers[h]; !defined {
					// Types without an update handler are immutable: the provider
					// replaces them instead of updating.
					if h != "update" && !slices.Contains(missing, h) {
						rt.Unanalysed = append(rt.Unanalysed,
							fmt.Sprintf("%s: %s has no %s handler in %s", op, reg.cfnType, h, loaded.path))
						missing = append(missing, h)
					}
					continue
				}
				handlers = append(handlers, h)
			}
		}
		if handlers = sortedUnique(handlers); len(handlers) > 0 {
			rt.Handlers[op] = handlers
		}
		if missing = sortedUnique(missing); len(missing) > 0 {
			if rt.MissingHandlers == nil {
				rt.MissingHandlers = map[string][]string{}
			}
			rt.MissingHandlers[op] = missing
		}
	}
}

// tagAttribute maps a schema tagProperty ("/properties/Tags", or a nested
// "/properties/TagSpecifications/*/Tags") to the Terraform argument holding it: the
// top-level property's name in the factory's attribute name map.
func tagAttribute(tagProperty string, tfToCfn map[string]string) string {
	rest, ok := strings.CutPrefix(tagProperty, "/properties/")
	if !ok {
		return ""
	}
	property, _, _ := strings.Cut(rest, "/")
	var matches []string
	for tf, cfn := range tfToCfn {
		if cfn == property {
			matches = append(matches, tf)
		}
	}
	switch len(matches) {
	case 0:
		return ""
	case 1:
		return matches[0]
	}
	// The map also holds nested property names: prefer the snake_case form of the
	// top-level property (Tags -> tags, ResourceTags -> resource_tags).
	want := snakeCase(property)
	for _, m := range matches {
		if m == want {
			return m
		}
	}
	return ""
}

func snakeCase(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		upper := r >= 'A' && r <= 'Z'
		if upper && i > 0 {
			prevLower := runes[i-1] >= 'a' && runes[i-1] <= 'z'
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prevLower || (nextLower && runes[i-1] >= 'A' && runes[i-1] <= 'Z') {
				b.WriteByte('_')
			}
		}
		if upper {
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sortedUnique(values []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
