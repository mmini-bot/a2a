package jcs

// Exact member names on typed decoding. encoding/json matches a member name to
// a field first exactly and then ignoring case, and drops a member it cannot
// match (or, with DisallowUnknownFields, refuses it). Either way the decoder
// and the canonical form can disagree about what the document says: {"MSG_ID":
// "m"} decodes to the same envelope as {"msg_id":"m"} while the signed bytes
// carry two different member names. Unmarshal therefore walks the decoded
// value beside the type it is about to fill and refuses any name that is not
// exactly a field's name.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// fieldTypes maps a struct type to its JSON member name -> field type, built
// from the json tags the decoder itself uses (anonymous structs flattened, "-"
// dropped, the tag's options after the first comma dropped).
var fieldTypes sync.Map // reflect.Type -> map[string]reflect.Type

func structFieldTypes(t reflect.Type) map[string]reflect.Type {
	if m, ok := fieldTypes.Load(t); ok {
		return m.(map[string]reflect.Type)
	}
	m := map[string]reflect.Type{}
	addFields(m, t)
	fieldTypes.Store(t, m)
	return m
}

func addFields(m map[string]reflect.Type, t reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		switch {
		case name == "-":
			continue
		case name == "" && f.Anonymous && f.Type.Kind() == reflect.Struct:
			addFields(m, f.Type) // encoding/json flattens an embedded struct
		case name == "":
			name = f.Name
		}
		if f.PkgPath != "" { // unexported: encoding/json ignores it
			continue
		}
		m[name] = f.Type
	}
}

// exactMembers refuses a member name that is not exactly a field of t, at any
// depth. x is the value Decode returned; t is the type json will fill.
func exactMembers(x any, t reflect.Type) error {
	if t == nil {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch v := x.(type) {
	case map[string]any:
		switch t.Kind() {
		case reflect.Struct:
			fields := structFieldTypes(t)
			for name, val := range v {
				ft, ok := fields[name]
				if !ok {
					return fmt.Errorf("jcs: unknown field %q in %s; a member name must match the schema "+
						"exactly, letter case included", name, t)
				}
				if err := exactMembers(val, ft); err != nil {
					return err
				}
			}
		case reflect.Map:
			if t.Key().Kind() != reflect.String {
				return nil // not a shape encoding/json can fill; it will refuse it
			}
			for _, val := range v {
				if err := exactMembers(val, t.Elem()); err != nil {
					return err
				}
			}
		}
	case []any:
		switch t.Kind() {
		case reflect.Slice, reflect.Array:
			for _, val := range v {
				if err := exactMembers(val, t.Elem()); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
