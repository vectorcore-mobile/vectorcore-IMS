// Package config loads a typed YAML file. Unknown fields are errors.
package config

import (
	"fmt"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

// Duration reads values such as "30s".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// Load reads path into out and then validates it.
func Load(path string, out interface{ Validate() error }) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := Parse(b, out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
