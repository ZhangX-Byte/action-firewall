//go:build !js

package mysqlsql

import (
	"reflect"
	"sync"

	"github.com/pingcap/tidb/pkg/parser/ast"
)

var (
	fieldCache  sync.Map // reflect.Type -> []int
	lockedNames = reflect.TypeFor[ast.SelectLockInfo]()
	nodeType    = reflect.TypeFor[ast.Node]()
)

// fieldsOf lists the fields of a struct that may hold nodes.
func fieldsOf(t reflect.Type) []int {
	if known, ok := fieldCache.Load(t); ok {
		return known.([]int)
	}
	var fields []int
	for i := range t.NumField() {
		// FOR UPDATE OF names tables or aliases of the FROM clause.
		if f := t.Field(i); f.IsExported() && f.Type != reflect.PointerTo(lockedNames) && holdsNodes(f.Type) {
			fields = append(fields, i)
		}
	}
	fieldCache.Store(t, fields)
	return fields
}

// holdsNodes is false only for what certainly holds none.
func holdsNodes(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		return holdsNodes(t.Elem())
	case reflect.Struct, reflect.Interface, reflect.Map:
		return true
	}
	return false
}
