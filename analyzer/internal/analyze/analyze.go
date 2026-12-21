package analyze

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

const (
	sdkServicePrefix = "github.com/aws/aws-sdk-go-v2/service/"
	sdkv2SchemaPath  = "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	maxSites         = 3

	confidenceHigh   = "high"
	confidenceMedium = "medium"
)

// Load type-checks every package under <dir>/internal (the provider's code).
func Load(dir string) ([]*packages.Package, error) {
	cfg := &packages.Config{
		Dir: dir,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
			packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports,
	}
	pkgs, err := packages.Load(cfg, "./internal/...")
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, p := range pkgs {
		for _, e := range p.Errors {
			errs = append(errs, e)
		}
	}
	if len(errs) > 0 {
		if len(errs) > 10 {
			errs = append(errs[:10], fmt.Errorf("... and %d more", len(errs)-10))
		}
		return nil, fmt.Errorf("loading provider packages: %w", errors.Join(errs...))
	}
	return pkgs, nil
}

type funcDecl struct {
	decl *ast.FuncDecl
	pkg  *packages.Package
}

// Analyzer indexes the provider's functions and walks resource call graphs.
type Analyzer struct {
	root  string
	fset  *token.FileSet
	funcs map[*types.Func]*funcDecl
	// Package-level variables initialised to a provider function, e.g. exports.go's
	// `FindX = findX`; references to them are followed like calls.
	funcVars map[*types.Var]*types.Func
	// servicePackage methods by package path and method name.
	spMethods map[string]map[string]*types.Func
	// Named non-interface types defined in each provider package, for resolving
	// interface method calls to implementations in the interface's own package.
	namedTypes map[string][]*types.Named
	implCache  map[*types.Func][]*types.Func
	// Expressions assigned to local variables (x := expr), so guards like
	// `aclChanged := d.HasChange("acl")` ... `if aclChanged` resolve to their argument.
	localDefs map[*types.Var]ast.Expr
	pkgs      []*packages.Package
	// CloudFormation resource schemas by type name (Cloud Control providers).
	cfnSchemas map[string]loadedSchema
	// Walk results by operation and entry functions, shared by registrations with the
	// same entry points (every awscc resource uses the same generic implementation).
	walkCache map[string]cachedWalk
}

type cachedWalk struct {
	calls       []Call
	setsTagsOut bool
	noSDKCalls  bool
}

// New indexes every function declaration in pkgs. root is the provider checkout, used
// to make file names in call sites relative.
func New(root string, pkgs []*packages.Package) *Analyzer {
	a := &Analyzer{
		root:       root,
		funcs:      map[*types.Func]*funcDecl{},
		funcVars:   map[*types.Var]*types.Func{},
		spMethods:  map[string]map[string]*types.Func{},
		namedTypes: map[string][]*types.Named{},
		implCache:  map[*types.Func][]*types.Func{},
		localDefs:  map[*types.Var]ast.Expr{},
		pkgs:       pkgs,
		cfnSchemas: map[string]loadedSchema{},
		walkCache:  map[string]cachedWalk{},
	}
	for _, p := range pkgs {
		a.fset = p.Fset
		scope := p.Types.Scope()
		for _, name := range scope.Names() {
			tn, ok := scope.Lookup(name).(*types.TypeName)
			if !ok || tn.IsAlias() {
				continue
			}
			if named, ok := tn.Type().(*types.Named); ok && !types.IsInterface(named) {
				a.namedTypes[p.PkgPath] = append(a.namedTypes[p.PkgPath], named)
			}
		}
		for _, file := range p.Syntax {
			for _, d := range file.Decls {
				if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					a.indexFuncVars(p, gd)
					continue
				}
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				obj, ok := p.TypesInfo.Defs[fd.Name].(*types.Func)
				if !ok {
					continue
				}
				a.funcs[obj] = &funcDecl{fd, p}
				a.indexLocalDefs(p, fd)
				if recvName(obj) == "servicePackage" {
					if a.spMethods[p.PkgPath] == nil {
						a.spMethods[p.PkgPath] = map[string]*types.Func{}
					}
					a.spMethods[p.PkgPath][obj.Name()] = obj
				}
			}
		}
	}
	return a
}

func (a *Analyzer) indexLocalDefs(p *packages.Package, fd *ast.FuncDecl) {
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.DEFINE || len(as.Lhs) != len(as.Rhs) {
			return true
		}
		for i, lhs := range as.Lhs {
			if id, ok := lhs.(*ast.Ident); ok {
				if v, ok := p.TypesInfo.Defs[id].(*types.Var); ok {
					a.localDefs[v] = as.Rhs[i]
				}
			}
		}
		return true
	})
}

func (a *Analyzer) indexFuncVars(p *packages.Package, gd *ast.GenDecl) {
	for _, spec := range gd.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok || len(vs.Values) != len(vs.Names) {
			continue
		}
		for i, name := range vs.Names {
			v, ok := p.TypesInfo.Defs[name].(*types.Var)
			if !ok {
				continue
			}
			if f := funcOf(p.TypesInfo, vs.Values[i]); f != nil {
				a.funcVars[v] = f
			}
		}
	}
}

// Analyze returns the SDK calls of every registered resource and data source.
func (a *Analyzer) Analyze() Result {
	regs, warnings := a.registrations()
	result := Result{SchemaVersion: SchemaVersion, Warnings: warnings}
	for _, reg := range regs {
		result.ResourceTypes = append(result.ResourceTypes, a.analyzeResource(reg))
	}
	return result
}

// -- registrations --------------------------------------------------------------------

type registration struct {
	kind, name, service, framework string
	tagged                         bool
	// tagType is the resource type passed to servicePackage.ListTags/UpdateTags
	// (e.g. IAM "Role"), when the registration names one.
	tagType string
	factory *types.Func
	pkg     *packages.Package
	// Cloud Control registrations (awscc): the CloudFormation type name and the
	// generated Terraform -> CloudFormation attribute name map.
	cloudControl   bool
	cfnType        string
	attributeNames map[string]string
}

var registrationMethods = map[string][2]string{
	"SDKResources":         {"resource", "sdkv2"},
	"SDKDataSources":       {"data_source", "sdkv2"},
	"FrameworkResources":   {"resource", "framework"},
	"FrameworkDataSources": {"data_source", "framework"},
	"EphemeralResources":   {"ephemeral", "framework"},
	// List resources (terraform query): SDK ones are framework list types wrapping the
	// SDKv2 resource, so both are analysed through their List method.
	"SDKListResources":       {"list", "sdkv2"},
	"FrameworkListResources": {"list", "framework"},
	"Actions":                {"action", "framework"},
}

func (a *Analyzer) registrations() ([]registration, []string) {
	var regs []registration
	var warnings []string
	for pkgPath, methods := range a.spMethods {
		for method, obj := range methods {
			kf, ok := registrationMethods[method]
			if !ok {
				continue
			}
			fd := a.funcs[obj]
			info := fd.pkg.TypesInfo
			ast.Inspect(fd.decl.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				fields := keyedFields(lit)
				typeName, factory := fields["TypeName"], fields["Factory"]
				if typeName == nil || factory == nil {
					return true
				}
				pos := a.position(lit.Pos())
				name, ok := stringConst(info, typeName)
				if !ok {
					warnings = append(warnings, fmt.Sprintf("%s: TypeName is not a constant", pos))
					return false
				}
				f := funcOf(info, factory)
				if f == nil {
					warnings = append(warnings, fmt.Sprintf("%s: %s: factory is not a function", pos, name))
					return false
				}
				tagged, tagType := taggingOf(info, fields["Tags"])
				regs = append(regs, registration{
					kind: kf[0], name: name, service: filepath.Base(pkgPath), framework: kf[1],
					tagged: tagged, tagType: tagType, factory: f, pkg: fd.pkg,
				})
				return false
			})
		}
	}
	registry, registryWarnings := a.registryRegistrations()
	regs = append(regs, registry...)
	warnings = append(warnings, registryWarnings...)
	sort.Slice(regs, func(i, j int) bool {
		if regs[i].kind != regs[j].kind {
			return regs[i].kind < regs[j].kind
		}
		return regs[i].name < regs[j].name
	})
	sort.Strings(warnings)
	return regs, warnings
}

// taggingOf interprets a registration's Tags field. ResourceTagsInline() means the
// resource manages tags itself, so the interceptors make no calls; otherwise the first
// string constant argument of ResourceTagsTypeAndAttribute(...) is the tag type.
func taggingOf(info *types.Info, e ast.Expr) (tagged bool, tagType string) {
	if e == nil {
		return false, ""
	}
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return true, ""
	}
	if f := funcOf(info, call.Fun); f != nil {
		switch f.Name() {
		case "ResourceTagsInline":
			return false, ""
		case "ResourceTagsTypeAndAttribute":
			if len(call.Args) > 0 {
				tagType, _ = stringConst(info, call.Args[0])
			}
		}
	}
	return true, tagType
}

// -- entry points ---------------------------------------------------------------------

// entry is where an operation starts: a function, or an expression (e.g. a closure
// assigned to a schema.Resource field).
type entry struct {
	op    string
	fn    *types.Func
	expr  ast.Expr
	pkg   *packages.Package
	label string
}

var sdkv2CRUDFields = map[string]string{
	"Create": "create", "CreateContext": "create", "CreateWithoutTimeout": "create",
	"Read": "read", "ReadContext": "read", "ReadWithoutTimeout": "read",
	"Update": "update", "UpdateContext": "update", "UpdateWithoutTimeout": "update",
	"Delete": "delete", "DeleteContext": "delete", "DeleteWithoutTimeout": "delete",
	// CustomizeDiff runs during plan, which needs only read permissions otherwise.
	"CustomizeDiff": "read",
}

var frameworkCRUDMethods = map[string]string{
	"Create": "create", "Read": "read", "Update": "update", "Delete": "delete",
	"ModifyPlan": "read",
}

// Ephemeral resources are opened (and renewed and closed) in every phase that
// references them, so their calls count as reads.
var ephemeralMethods = map[string]string{
	"Open": "read", "Renew": "read", "Close": "read",
}

// List resources read (terraform query); actions run during apply only, so their
// Invoke calls count as updates (apply = read + create + update).
var listMethods = map[string]string{"List": "read"}
var actionMethods = map[string]string{"Invoke": "update"}

func (a *Analyzer) entries(reg registration) []entry {
	if reg.framework == "sdkv2" && reg.kind != "list" {
		return a.sdkv2Entries(reg.factory, 0)
	}
	return a.frameworkEntries(reg)
}

// sdkv2Entries finds the CRUD fields of the schema.Resource built by factory, following
// calls to other provider functions when the factory delegates.
func (a *Analyzer) sdkv2Entries(factory *types.Func, depth int) []entry {
	fd := a.funcs[factory]
	if fd == nil || depth > 2 {
		return nil
	}
	info := fd.pkg.TypesInfo
	var found []entry
	var delegates []*types.Func
	ast.Inspect(fd.decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if !isNamed(info.TypeOf(x), sdkv2SchemaPath, "Resource") {
				return true
			}
			for key, value := range keyedFields(x) {
				op, ok := sdkv2CRUDFields[key]
				if !ok {
					continue
				}
				e := entry{op: op, expr: value, pkg: fd.pkg, label: factory.Name() + "." + key}
				if f := funcOf(info, value); f != nil {
					e.fn, e.label = f, funcLabel(f)
				}
				found = append(found, e)
			}
		case *ast.CallExpr:
			if f := funcOf(info, x.Fun); f != nil && a.funcs[f] != nil {
				delegates = append(delegates, f)
			}
		}
		return true
	})
	if len(found) == 0 {
		for _, d := range delegates {
			if found = a.sdkv2Entries(d, depth+1); len(found) > 0 {
				break
			}
		}
	}
	return found
}

// frameworkEntries finds the CRUD methods of the type the factory instantiates.
func (a *Analyzer) frameworkEntries(reg registration) []entry {
	return a.frameworkEntriesFrom(reg, reg.factory, 0)
}

// frameworkEntriesFrom finds the type a factory instantiates (composite literal, new(T)
// or a declared variable) and returns its entry methods; if none qualifies it follows
// the provider helpers the factory calls (e.g. a generic list resource constructor).
func (a *Analyzer) frameworkEntriesFrom(reg registration, factory *types.Func, depth int) []entry {
	fd := a.funcs[factory]
	if fd == nil || depth > 2 {
		return nil
	}
	info := fd.pkg.TypesInfo
	var candidates []*types.Named
	var delegates []*types.Func
	add := func(t types.Type) {
		if named, ok := deref(t).(*types.Named); ok {
			if _, isStruct := named.Underlying().(*types.Struct); isStruct &&
				named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == fd.pkg.PkgPath {
				candidates = append(candidates, named)
			}
		}
	}
	ast.Inspect(fd.decl.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			add(info.TypeOf(x))
		case *ast.CallExpr:
			if id, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
				add(info.TypeOf(x.Args[0])) // new(T)
			} else if f := funcOf(info, x.Fun); f != nil && a.funcs[f] != nil {
				delegates = append(delegates, f)
			}
		case *ast.Ident:
			if v, ok := info.Defs[x].(*types.Var); ok {
				add(v.Type()) // var r T; return &r
			}
		}
		return true
	})
	methods := frameworkCRUDMethods
	switch reg.kind {
	case "ephemeral":
		methods = ephemeralMethods
	case "list":
		methods = listMethods
	case "action":
		methods = actionMethods
	}
	for _, named := range candidates {
		var found []entry
		for method, op := range methods {
			if reg.kind == "data_source" && method != "Read" {
				continue
			}
			obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(named), true, named.Obj().Pkg(), method)
			if f, ok := obj.(*types.Func); ok {
				f = f.Origin()
				found = append(found, entry{op: op, fn: f, pkg: fd.pkg, label: funcLabel(f)})
			}
		}
		if hasOp(found, "read") || (reg.kind == "action" && hasOp(found, "update")) {
			return found
		}
	}
	for _, d := range delegates {
		if found := a.frameworkEntriesFrom(reg, d, depth+1); found != nil {
			return found
		}
	}
	return nil
}

// -- traversal ------------------------------------------------------------------------

type callKey struct{ pkg, op, cond string }

type collector struct {
	calls map[callKey]*Call
}

func (c *collector) add(pkg, op, cond, site, confidence string) {
	k := callKey{pkg, op, cond}
	call := c.calls[k]
	if call == nil {
		call = &Call{Package: pkg, Operation: op, Condition: cond, Confidence: confidence}
		c.calls[k] = call
	}
	if confidence == confidenceHigh {
		call.Confidence = confidenceHigh
	}
	for _, s := range call.Sites {
		if s == site {
			return
		}
	}
	call.Sites = append(call.Sites, site)
}

// result drops conditional calls that are also reached unconditionally and sorts.
func (c *collector) result() []Call {
	var out []Call
	for k, call := range c.calls {
		if k.cond != "" {
			if _, unconditional := c.calls[callKey{k.pkg, k.op, ""}]; unconditional {
				continue
			}
		}
		sort.Strings(call.Sites)
		if len(call.Sites) > maxSites {
			call.Sites = call.Sites[:maxSites]
		}
		out = append(out, *call)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Package != y.Package {
			return x.Package < y.Package
		}
		if x.Operation != y.Operation {
			return x.Operation < y.Operation
		}
		return x.Condition < y.Condition
	})
	return out
}

type walk struct {
	a          *Analyzer
	col        *collector
	confidence string
	// tagType, when set, selects the matching case of `switch resourceType` in
	// servicePackage tag methods.
	tagType string
	// visited[f] holds the contexts f was walked under; the unconditional,
	// non-degraded context subsumes all others.
	visited map[*types.Func]map[walkCtx]bool
	// setsTagsOut records that the walk reached setTagsOut: the resource reports its
	// own tags, so the tagging interceptor does not call ListTags.
	setsTagsOut bool
}

// walkCtx is the context a call is reached in: the triggering argument(s), and whether
// it is degraded (inside a loop over data or an error-handling branch), which lowers the
// call's confidence without dropping it.
type walkCtx struct {
	cond     string
	degraded bool
}

var tagsOutSetters = map[string]bool{"setTagsOut": true, "SetTagsOut": true}
var tagsInGetters = map[string]bool{"getTagsIn": true, "GetTagsIn": true}

func (w *walk) visitFunc(f *types.Func, c walkCtx, chain []string) {
	fd := w.a.funcs[f]
	if fd == nil {
		return
	}
	seen := w.visited[f]
	if seen == nil {
		seen = map[walkCtx]bool{}
		w.visited[f] = seen
	}
	if seen[walkCtx{}] || seen[c] || (c.degraded && seen[walkCtx{cond: c.cond}]) {
		return
	}
	seen[c] = true
	w.walkNode(fd.decl.Body, fd.pkg, c, appendChain(chain, funcLabel(f)))
}

func (w *walk) walkNode(n ast.Node, pkg *packages.Package, c walkCtx, chain []string) {
	if n == nil {
		return
	}
	info := pkg.TypesInfo
	ast.Inspect(n, func(x ast.Node) bool {
		switch s := x.(type) {
		case *ast.SwitchStmt:
			clauses := w.selectTagCases(info, s)
			if clauses == nil {
				return true
			}
			if s.Init != nil {
				w.walkNode(s.Init, pkg, c, chain)
			}
			for _, cc := range clauses {
				for _, stmt := range cc.Body {
					w.walkNode(stmt, pkg, c, chain)
				}
			}
			return false
		case *ast.IfStmt:
			if s.Init != nil {
				w.walkNode(s.Init, pkg, c, chain)
			}
			w.walkNode(s.Cond, pkg, c, chain)
			inner := c
			if inner.cond == "" {
				inner.cond = w.a.guardArgument(info, s)
			}
			if isErrorCheck(info, s.Cond) {
				inner.degraded = true // error fallbacks and cleanup
			}
			w.walkNode(s.Body, pkg, inner, chain)
			// Else branches stay at the outer context: over-granting is safer than
			// marking a default-path call as conditional.
			if s.Else != nil {
				w.walkNode(s.Else, pkg, c, chain)
			}
			return false
		case *ast.RangeStmt:
			w.walkNode(s.X, pkg, c, chain)
			// Calls per element only happen when the collection is non-empty.
			w.walkNode(s.Body, pkg, walkCtx{cond: c.cond, degraded: true}, chain)
			return false
		case *ast.CallExpr:
			// Helpers given getTagsIn(ctx) (e.g. bucketCreateTags) do nothing without tags.
			if c.cond == "" && hasTagsInArg(info, s) {
				tagged := walkCtx{cond: "tags", degraded: c.degraded}
				w.walkNode(s.Fun, pkg, tagged, chain)
				for _, arg := range s.Args {
					w.walkNode(arg, pkg, tagged, chain)
				}
				return false
			}
		case *ast.Ident:
			var f *types.Func
			switch obj := info.Uses[s].(type) {
			case *types.Func:
				f = obj
			case *types.Var:
				f = w.a.funcVars[obj]
			}
			if f == nil {
				return true
			}
			f = f.Origin()
			if tagsOutSetters[f.Name()] {
				w.setsTagsOut = true
			}
			if svc, op, ok := sdkOperation(f); ok {
				site := fmt.Sprintf("%s via %s", w.a.position(s.Pos()), strings.Join(chain, " > "))
				confidence := w.confidence
				if c.degraded {
					confidence = confidenceMedium
				}
				w.col.add(svc, op, c.cond, site, confidence)
				return true
			}
			impls := w.a.implementations(f)
			dispatch := c
			if len(impls) > 1 {
				// Which implementation runs depends on runtime values: medium confidence.
				dispatch.degraded = true
			}
			for _, impl := range impls {
				w.visitFunc(impl, dispatch, chain)
			}
			w.visitFunc(f, c, chain)
		}
		return true
	})
}

func isBool(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Kind() == types.Bool
}

// hasTagsInArg reports whether a call passes getTagsIn(...) as an argument.
func hasTagsInArg(info *types.Info, call *ast.CallExpr) bool {
	for _, arg := range call.Args {
		inner, ok := ast.Unparen(arg).(*ast.CallExpr)
		if !ok {
			continue
		}
		if f := funcOf(info, inner.Fun); f != nil && tagsInGetters[f.Name()] {
			return true
		}
	}
	return false
}

// errorCheckFuncs are provider and SDK helpers that test an error value.
var errorCheckFuncs = map[string]bool{
	"ErrCodeEquals": true, "ErrCodeContains": true, "ErrMessageContains": true,
	"ErrMessageAndOrigErrContain": true, "IsA": true, "IsAErrorMessageContains": true,
	"NotFound": true, "TimedOut": true, "Contains": true, "As": true, "Is": true,
}

// isErrorCheck reports whether an if condition tests an error: `err != nil` or an
// error-matching helper such as tfawserr.ErrCodeEquals(err, ...) or retry.NotFound(err).
func isErrorCheck(info *types.Info, cond ast.Expr) bool {
	errType := types.Universe.Lookup("error").Type()
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			if x.Op == token.NEQ {
				for _, side := range []ast.Expr{x.X, x.Y} {
					if t := info.TypeOf(side); t != nil && types.Identical(t, errType) {
						found = true
					}
				}
			}
		case *ast.CallExpr:
			if f := funcOf(info, x.Fun); f != nil && errorCheckFuncs[f.Name()] {
				for _, arg := range x.Args {
					if t := info.TypeOf(arg); t != nil && types.Identical(t, errType) {
						found = true
					}
				}
			}
		}
		return !found
	})
	return found
}

// selectTagCases returns the clauses of `switch resourceType {...}` matching w.tagType
// (or the default clause if none match), or nil to walk the switch normally.
func (w *walk) selectTagCases(info *types.Info, s *ast.SwitchStmt) []*ast.CaseClause {
	if w.tagType == "" || s.Tag == nil {
		return nil
	}
	id, ok := ast.Unparen(s.Tag).(*ast.Ident)
	if !ok || id.Name != "resourceType" {
		return nil
	}
	var matched []*ast.CaseClause
	var fallback *ast.CaseClause
	for _, stmt := range s.Body.List {
		cc := stmt.(*ast.CaseClause)
		if cc.List == nil {
			fallback = cc
		}
		for _, e := range cc.List {
			if v, ok := stringConst(info, e); ok && v == w.tagType {
				matched = append(matched, cc)
			}
		}
	}
	if len(matched) == 0 && fallback != nil {
		matched = append(matched, fallback)
	}
	if matched == nil {
		matched = []*ast.CaseClause{}
	}
	return matched
}

func (a *Analyzer) analyzeResource(reg registration) ResourceType {
	rt := ResourceType{
		Kind: reg.kind, Name: reg.name, Service: reg.service, Framework: reg.framework,
		Tagged: reg.tagged, Operations: map[string][]Call{},
	}
	byOp := map[string][]entry{}
	for _, e := range a.entries(reg) {
		byOp[e.op] = append(byOp[e.op], e)
	}
	required := []string{"read"} // data sources, ephemeral (Open) and list resources
	switch reg.kind {
	case "action":
		required = []string{"update"} // Invoke
	case "resource":
		required = []string{"create", "read", "delete"}
	}
	for _, op := range required {
		if len(byOp[op]) == 0 {
			rt.Unanalysed = append(rt.Unanalysed, fmt.Sprintf("%s: no entry point found", op))
		}
	}

	tagging := a.taggingEntries(reg)
	setsTagsOut := false
	// Read first: whether it sets its own tags decides the interceptor's ListTags calls.
	for _, op := range []string{"read", "create", "update", "delete"} {
		// Without tagging interceptors, the walk depends only on the entry functions.
		cacheKey := ""
		if len(tagging) == 0 {
			cacheKey = walkCacheKey(op, byOp[op])
		}
		if cached, ok := a.walkCache[cacheKey]; ok && cacheKey != "" {
			if op == "read" && cached.setsTagsOut {
				setsTagsOut = true
			}
			if len(cached.calls) > 0 {
				rt.Operations[op] = append([]Call(nil), cached.calls...)
			} else if cached.noSDKCalls {
				rt.NoSDKCalls = append(rt.NoSDKCalls, op)
			}
			continue
		}
		unanalysed := len(rt.Unanalysed)
		readSetsTagsOut := false
		col := &collector{calls: map[callKey]*Call{}}
		for _, e := range byOp[op] {
			w := &walk{a: a, col: col, confidence: confidenceHigh, visited: map[*types.Func]map[walkCtx]bool{}}
			if e.fn != nil {
				if isSDKv2Noop(e.fn) {
					continue
				}
				if a.funcs[e.fn] == nil {
					rt.Unanalysed = append(rt.Unanalysed, fmt.Sprintf("%s: %s has no source", op, e.label))
					continue
				}
				w.visitFunc(e.fn, walkCtx{}, nil)
			} else {
				w.walkNode(e.expr, e.pkg, walkCtx{}, []string{e.label})
			}
			if op == "read" && w.setsTagsOut {
				setsTagsOut, readSetsTagsOut = true, true
			}
		}
		for _, t := range tagging[op] {
			if t.listTags && setsTagsOut {
				continue // the interceptor only lists tags when the resource did not
			}
			w := &walk{
				a: a, col: col, confidence: confidenceMedium, tagType: reg.tagType,
				visited: map[*types.Func]map[walkCtx]bool{},
			}
			w.visitFunc(t.fn, walkCtx{cond: t.cond}, []string{"tags interceptor"})
		}
		calls := col.result()
		noSDKCalls := len(calls) == 0 && hasRealEntry(byOp[op])
		if len(calls) > 0 {
			rt.Operations[op] = calls
		} else if noSDKCalls {
			rt.NoSDKCalls = append(rt.NoSDKCalls, op)
		}
		if cacheKey != "" && len(rt.Unanalysed) == unanalysed {
			a.walkCache[cacheKey] = cachedWalk{
				calls: append([]Call(nil), calls...), setsTagsOut: readSetsTagsOut, noSDKCalls: noSDKCalls,
			}
		}
	}
	if reg.cloudControl {
		a.cloudFormation(reg, &rt)
	}
	sort.Strings(rt.Unanalysed)
	return rt
}

// walkCacheKey identifies an operation's walk by its entry functions; "" (no caching)
// when an entry is an expression, whose walk is specific to the registration.
func walkCacheKey(op string, entries []entry) string {
	if len(entries) == 0 {
		return ""
	}
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.fn == nil {
			return ""
		}
		keys = append(keys, fmt.Sprintf("%p", e.fn))
	}
	sort.Strings(keys)
	return op + "|" + strings.Join(keys, ",")
}

type taggingEntry struct {
	fn       *types.Func
	cond     string
	listTags bool
}

// taggingEntries models the provider's transparent tagging interceptors: after create,
// read and update they list tags; before update they update tags when tags change.
func (a *Analyzer) taggingEntries(reg registration) map[string][]taggingEntry {
	if !reg.tagged || reg.kind != "resource" {
		return nil
	}
	methods := a.spMethods[reg.pkg.PkgPath]
	out := map[string][]taggingEntry{}
	if f := methods["ListTags"]; f != nil {
		for _, op := range []string{"create", "read", "update"} {
			out[op] = append(out[op], taggingEntry{f, "", true})
		}
	}
	if f := methods["UpdateTags"]; f != nil {
		out["update"] = append(out["update"], taggingEntry{f, "tags", false})
	}
	if f := methods["ListTags"]; f != nil {
		// After an update whose tags_all was not known at plan time, the SDKv2 interceptor
		// lists tags even when the resource reported its own (kept when setTagsOut skips
		// the unconditional entries).
		out["update"] = append(out["update"], taggingEntry{f, "tags", false})
	}
	return out
}

// implementations resolves a call to an interface method declared in a provider package
// to the concrete methods of types in that same package that implement the interface.
// Restricting to the interface's package resolves local strategy interfaces (e.g. the
// ingress/egress security group rule types) without fanning out across provider-wide
// interfaces implemented by every service.
func (a *Analyzer) implementations(f *types.Func) []*types.Func {
	if impls, ok := a.implCache[f]; ok {
		return impls
	}
	var impls []*types.Func
	recv := f.Type().(*types.Signature).Recv()
	if recv != nil && f.Pkg() != nil {
		if iface, ok := recv.Type().Underlying().(*types.Interface); ok {
			for _, named := range a.namedTypes[f.Pkg().Path()] {
				for _, t := range []types.Type{named, types.NewPointer(named)} {
					if !types.Implements(t, iface) {
						continue
					}
					obj, _, _ := types.LookupFieldOrMethod(t, true, f.Pkg(), f.Name())
					if m, ok := obj.(*types.Func); ok && a.funcs[m.Origin()] != nil {
						impls = append(impls, m.Origin())
					}
					break
				}
			}
		}
	}
	a.implCache[f] = impls
	return impls
}

// -- SDK calls and guards ---------------------------------------------------------------

// sdkOperation reports whether f invokes an AWS API operation: a method of a service
// package's Client (or <Op>APIClient interface), or a New<X>Paginator/New<X>Waiter
// constructor taking an <Op>APIClient.
func sdkOperation(f *types.Func) (service, operation string, ok bool) {
	pkg := f.Pkg()
	if pkg == nil || !strings.HasPrefix(pkg.Path(), sdkServicePrefix) {
		return "", "", false
	}
	service = strings.TrimPrefix(pkg.Path(), sdkServicePrefix)
	if strings.Contains(service, "/") || !f.Exported() {
		return "", "", false
	}
	sig := f.Type().(*types.Signature)
	if recv := sig.Recv(); recv != nil {
		named, isNamed := deref(recv.Type()).(*types.Named)
		if !isNamed {
			return "", "", false
		}
		name := named.Obj().Name()
		if (name == "Client" && f.Name() != "Options") || strings.HasSuffix(name, "APIClient") {
			return service, f.Name(), true
		}
		return "", "", false
	}
	name := f.Name()
	if strings.HasPrefix(name, "New") &&
		(strings.HasSuffix(name, "Paginator") || strings.HasSuffix(name, "Waiter")) &&
		sig.Params().Len() > 0 {
		if named, isNamed := deref(sig.Params().At(0).Type()).(*types.Named); isNamed {
			if client := named.Obj().Name(); strings.HasSuffix(client, "APIClient") {
				return service, strings.TrimSuffix(client, "APIClient"), true
			}
		}
	}
	return "", "", false
}

var sdkv2GuardMethods = map[string]bool{
	"Get": true, "GetOk": true, "GetOkExists": true, "GetChange": true,
	"HasChange": true, "HasChanges": true,
}

var frameworkGuardMethods = map[string]bool{
	"IsNull": true, "IsUnknown": true, "Equal": true,
}

// guardArgument returns the Terraform argument(s) an if statement tests, comma-joined:
// d.GetOk/HasChange/Get("arg") on SDKv2 ResourceData/ResourceDiff, or
// model.Field.IsNull/IsUnknown/Equal on a framework model field with a tfsdk tag.
func (a *Analyzer) guardArgument(info *types.Info, s *ast.IfStmt) string {
	g := guardEval{a: a, info: info, defs: map[*types.Var]ast.Expr{}}
	// Variables defined in the if's init (v, ok := d.GetOk("x")) stand for their call.
	if as, ok := s.Init.(*ast.AssignStmt); ok && len(as.Rhs) > 0 {
		for i, lhs := range as.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok {
				continue
			}
			if v, ok := info.Defs[id].(*types.Var); ok {
				rhs := as.Rhs[0]
				if len(as.Rhs) == len(as.Lhs) {
					rhs = as.Rhs[i]
				}
				g.defs[v] = rhs
			}
		}
	}
	required := g.eval(s.Cond, true, 0)
	if len(required) == 0 {
		return ""
	}
	out := make([]string, 0, len(required))
	for k := range required {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// guardEval works out, for an if condition, a set of arguments at least one of which must
// be set (or changed) for the condition to have the wanted truth value. A nil set means
// no such requirement can be established, so the guarded calls stay unconditional.
type guardEval struct {
	a    *Analyzer
	info *types.Info
	defs map[*types.Var]ast.Expr
}

func union(x, y map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k := range x {
		out[k] = true
	}
	for k := range y {
		out[k] = true
	}
	return out
}

// eval returns the requirement for expression e to evaluate to `want`.
func (g *guardEval) eval(e ast.Expr, want bool, depth int) map[string]bool {
	if e == nil || depth > 6 {
		return nil
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			return g.eval(x.X, !want, depth+1)
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND, token.LOR:
			left, right := g.eval(x.X, want, depth+1), g.eval(x.Y, want, depth+1)
			// "a && b" true (or "a || b" false) needs both: either side's requirement is
			// necessary, so any known side will do. Otherwise both sides must be known.
			if (x.Op == token.LAND) == want {
				if left == nil {
					return right
				}
				if right == nil {
					return left
				}
				return union(left, right)
			}
			if left == nil || right == nil {
				return nil
			}
			return union(left, right)
		case token.EQL, token.NEQ:
			for _, pair := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
				if isZeroValue(g.info, pair[1]) {
					// "v == zero" is true when v is unset: flip; "v != zero" keeps.
					return g.eval(pair[0], want == (x.Op == token.NEQ), depth+1)
				}
			}
			if want { // equal to (or different from) a specific value implies it is set
				return union(g.eval(x.X, true, depth+1), g.eval(x.Y, true, depth+1))
			}
			return nil
		case token.GTR, token.GEQ, token.LSS, token.LEQ:
			if want {
				return union(g.eval(x.X, true, depth+1), g.eval(x.Y, true, depth+1))
			}
			return nil
		}
	case *ast.TypeAssertExpr:
		return g.eval(x.X, want, depth+1)
	case *ast.Ident:
		if v, ok := g.info.Uses[x].(*types.Var); ok {
			if def, ok := g.defs[v]; ok {
				return g.eval(def, want, depth+1)
			}
			// Boolean locals only: other locals (e.g. an input struct built from many
			// arguments) would over-attribute the guard.
			if def, ok := g.a.localDefs[v]; ok && isBool(v.Type()) {
				return g.eval(def, want, depth+1)
			}
		}
	case *ast.CallExpr:
		return g.evalCall(x, want, depth)
	}
	return nil
}

// evalCall handles guard calls by their natural polarity: d.GetOk/HasChange/Get and
// getTagsIn are true when the argument is set; framework IsNull/IsUnknown/Equal are true
// when it is unset or unchanged.
func (g *guardEval) evalCall(call *ast.CallExpr, want bool, depth int) map[string]bool {
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		switch {
		case id.Name == "getTagsIn":
			return presence(want, true, "tags")
		case id.Name == "len" && len(call.Args) == 1:
			return g.eval(call.Args[0], want, depth+1)
		}
		return nil
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	switch {
	case sdkv2GuardMethods[sel.Sel.Name] && isSDKv2Data(g.info.TypeOf(sel.X)):
		var args []string
		for _, arg := range call.Args {
			if v, ok := stringConst(g.info, arg); ok {
				args = append(args, topLevel(v))
			}
		}
		return presence(want, true, args...)
	case tagsInGetters[sel.Sel.Name]:
		return presence(want, true, "tags")
	case frameworkGuardMethods[sel.Sel.Name]:
		if tag := modelFieldTag(g.info, sel.X); tag != "" {
			return presence(want, false, tag)
		}
	case sel.Sel.Name == "Len" || sel.Sel.Name == "List":
		// d.Get("x").(*schema.Set).Len(): the value of the receiver.
		return g.eval(sel.X, want, depth+1)
	}
	return nil
}

// presence: a call that is true when its arguments are set (positive) yields them when
// wanted true; one that is true when they are unset yields them when wanted false.
func presence(want, positive bool, args ...string) map[string]bool {
	if want != positive || len(args) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, a := range args {
		out[a] = true
	}
	return out
}

func isZeroValue(info *types.Info, e ast.Expr) bool {
	if id, ok := ast.Unparen(e).(*ast.Ident); ok && (id.Name == "nil" || id.Name == "false") {
		return true
	}
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil {
		return false
	}
	switch tv.Value.Kind() {
	case constant.String:
		return constant.StringVal(tv.Value) == ""
	case constant.Int, constant.Float:
		return constant.Sign(tv.Value) == 0
	case constant.Bool:
		return !constant.BoolVal(tv.Value)
	}
	return false
}

// modelFieldTag returns the tfsdk tag of a struct field selection like plan.Policy.
func modelFieldTag(info *types.Info, e ast.Expr) string {
	sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	selection, ok := info.Selections[sel]
	if !ok || selection.Kind() != types.FieldVal {
		return ""
	}
	field := selection.Obj()
	st, ok := deref(selection.Recv()).Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	for i := range st.NumFields() {
		if st.Field(i) == field {
			return reflect.StructTag(st.Tag(i)).Get("tfsdk")
		}
	}
	return ""
}

func isSDKv2Data(t types.Type) bool {
	return isNamed(t, sdkv2SchemaPath, "ResourceData") || isNamed(t, sdkv2SchemaPath, "ResourceDiff")
}

// topLevel trims an SDKv2 attribute path ("rule.0.id") to its top-level argument.
func topLevel(path string) string {
	head, _, _ := strings.Cut(path, ".")
	return head
}

// -- helpers ----------------------------------------------------------------------------

func (a *Analyzer) position(p token.Pos) string {
	pos := a.fset.Position(p)
	file := pos.Filename
	if rel, err := filepath.Rel(a.root, file); err == nil {
		file = rel
	}
	return fmt.Sprintf("%s:%d", filepath.ToSlash(file), pos.Line)
}

func keyedFields(lit *ast.CompositeLit) map[string]ast.Expr {
	fields := map[string]ast.Expr{}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				fields[key.Name] = kv.Value
			}
		}
	}
	return fields
}

func stringConst(info *types.Info, e ast.Expr) (string, bool) {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// funcOf resolves an expression naming a function or method (possibly instantiated).
func funcOf(info *types.Info, e ast.Expr) *types.Func {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if f, ok := info.Uses[x].(*types.Func); ok {
			return f.Origin()
		}
	case *ast.SelectorExpr:
		if f, ok := info.Uses[x.Sel].(*types.Func); ok {
			return f.Origin()
		}
	case *ast.IndexExpr:
		return funcOf(info, x.X)
	case *ast.IndexListExpr:
		return funcOf(info, x.X)
	}
	return nil
}

func deref(t types.Type) types.Type {
	if p, ok := t.(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

func isNamed(t types.Type, pkgPath, name string) bool {
	named, ok := deref(t).(*types.Named)
	return ok && named.Obj().Name() == name && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == pkgPath
}

func recvName(f *types.Func) string {
	recv := f.Type().(*types.Signature).Recv()
	if recv == nil {
		return ""
	}
	if named, ok := deref(recv.Type()).(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

func funcLabel(f *types.Func) string {
	if r := recvName(f); r != "" {
		return r + "." + f.Name()
	}
	return f.Name()
}

func appendChain(chain []string, label string) []string {
	out := make([]string, len(chain), len(chain)+1)
	copy(out, chain)
	return append(out, label)
}

// isSDKv2Noop reports whether f is the SDK's schema.Noop / schema.NoopContext.
func isSDKv2Noop(f *types.Func) bool {
	return f.Pkg() != nil && f.Pkg().Path() == sdkv2SchemaPath && strings.HasPrefix(f.Name(), "Noop")
}

func hasRealEntry(entries []entry) bool {
	for _, e := range entries {
		if e.fn == nil || !isSDKv2Noop(e.fn) {
			return true
		}
	}
	return false
}

func hasOp(entries []entry, op string) bool {
	for _, e := range entries {
		if e.op == op {
			return true
		}
	}
	return false
}
