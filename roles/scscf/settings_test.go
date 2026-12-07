package scscf

import (
	"testing"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/config/configtest"
)

// The settings page: restart paths name settings; a save changes only the
// line of the setting changed, and puts it in use.
func TestSettingsFile(t *testing.T) {
	configtest.Check(t, "../../config/scscf.example.yaml", func() config.File { return &Config{} }, RestartPaths,
		"registration.max_expires", "7200s", func(f config.File) bool {
			c := f.(*Config)
			return time.Duration(c.Registration.MaxExpires) == 2*time.Hour
		})
}

// Settings with fixed values (shown as select boxes): every value offered is
// one the program accepts.
func TestSettingsEnums(t *testing.T) {
	configtest.CheckEnums(t, "../../config/scscf.example.yaml", func() config.File { return &Config{} })
}
