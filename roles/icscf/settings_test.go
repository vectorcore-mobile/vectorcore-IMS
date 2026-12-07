package icscf

import (
	"testing"
	"time"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/config/configtest"
)

// The settings page: restart paths name settings; a save changes only the
// line of the setting changed, and puts it in use.
func TestSettingsFile(t *testing.T) {
	configtest.Check(t, "../../config/icscf.example.yaml", func() config.File { return &Config{} }, RestartPaths,
		"ims.scscf_register_timeout", "3s", func(f config.File) bool {
			c := f.(*Config)
			return time.Duration(c.IMS.RegisterTimeout) == 3*time.Second
		})
}

// Settings with fixed values (shown as select boxes): every value offered is
// one the program accepts.
func TestSettingsEnums(t *testing.T) {
	configtest.CheckEnums(t, "../../config/icscf.example.yaml", func() config.File { return &Config{} })
}
