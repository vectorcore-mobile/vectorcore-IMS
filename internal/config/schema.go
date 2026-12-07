package config

import (
	"fmt"
	"reflect"
	"strings"
)

// Schema describes one setting of a configuration file, from its Go type, so
// that a client can show and edit it.
type Schema struct {
	// Kind is object (fixed fields), map (free keys), list, bool, int, uint,
	// float, string or duration (text such as "30s").
	Kind string `json:"kind" enum:"object,map,list,bool,int,uint,float,string,duration"`
	// Fields of an object, in file order.
	Fields []Field `json:"fields,omitempty"`
	// Elem is the element of a list or the value of a map.
	Elem *Schema `json:"elem,omitempty"`
	// Optional: a pointer in the Go type. Such a setting may still be
	// required (most are: a pointer tells "left out" from false or 0).
	Optional bool `json:"optional,omitempty"`
	// Enum lists the only values a text setting may take (from the
	// field's enum tag; for a list, the values of its items).
	Enum []string `json:"enum,omitempty"`
}

// Field is one field of an object.
type Field struct {
	Name   string  `json:"name"`
	Schema *Schema `json:"schema"`
}

var durationType = reflect.TypeOf(Duration(0))

// SchemaOf describes a configuration type: a struct with yaml tags.
func SchemaOf(t reflect.Type) *Schema {
	if t.Kind() == reflect.Pointer {
		s := SchemaOf(t.Elem())
		c := *s
		c.Optional = true
		return &c
	}
	if t == durationType {
		return &Schema{Kind: "duration"}
	}
	switch t.Kind() {
	case reflect.Struct:
		s := &Schema{Kind: "object"}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" || name == "-" || !f.IsExported() {
				continue
			}
			fs := SchemaOf(f.Type)
			if e, ok := f.Tag.Lookup("enum"); ok {
				target := fs
				if fs.Kind == "list" {
					c := *fs.Elem
					fs.Elem = &c
					target = fs.Elem
				}
				// A comma list; a leading comma allows the empty value.
				target.Enum = strings.Split(e, ",")
			}
			s.Fields = append(s.Fields, Field{Name: name, Schema: fs})
		}
		return s
	case reflect.Map:
		return &Schema{Kind: "map", Elem: SchemaOf(t.Elem())}
	case reflect.Slice, reflect.Array:
		return &Schema{Kind: "list", Elem: SchemaOf(t.Elem())}
	case reflect.Bool:
		return &Schema{Kind: "bool"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return &Schema{Kind: "int"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return &Schema{Kind: "uint"}
	case reflect.Float32, reflect.Float64:
		return &Schema{Kind: "float"}
	}
	return &Schema{Kind: "string"}
}

// field finds an object's field.
func (s *Schema) field(name string) *Schema {
	for _, f := range s.Fields {
		if f.Name == name {
			return f.Schema
		}
	}
	return nil
}

// at returns the schema of a path, or nil.
func (s *Schema) at(path []string) *Schema {
	for _, p := range path {
		if s == nil {
			return nil
		}
		switch s.Kind {
		case "object":
			s = s.field(p)
		case "map", "list":
			s = s.Elem
		default:
			return nil
		}
	}
	return s
}

// CheckPaths reports the paths that name no setting of a file type.
func CheckPaths(f File, paths []string) error {
	s := SchemaOf(reflect.TypeOf(f))
	var bad []string
	for _, p := range paths {
		if s.at(splitPath(p)) == nil {
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("no such settings: %s", strings.Join(bad, ", "))
	}
	return nil
}
