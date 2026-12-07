package api

import (
	"context"
	"errors"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"vectorcore-ims/internal/config"
	"vectorcore-ims/internal/mgmt"
)

// SettingsInput is a whole configuration file to save.
type SettingsInput struct {
	Body struct {
		Version string `json:"version" doc:"The version GET /settings gave: the file must not have changed since."`
		Value   any    `json:"value" doc:"Every setting of the file, as GET /settings gives it."`
	}
}

// registerSettings adds GET and PUT /settings for a configuration file.
func registerSettings(a huma.API, m *config.Manager) {
	huma.Get(a, mgmt.BasePath+"/settings", func(context.Context, *struct{}) (*struct{ Body config.View }, error) {
		if m == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		v, err := m.View()
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body config.View }{v}, nil
	}, func(o *huma.Operation) {
		o.Description = "The configuration file: every setting, the file's comments, which settings are put in use " +
			"only by a restart, and which cannot be changed here (api)."
	})
	huma.Put(a, mgmt.BasePath+"/settings", func(_ context.Context, in *SettingsInput) (*struct{ Body config.Result }, error) {
		if m == nil {
			return nil, huma.Error503ServiceUnavailable("not running")
		}
		res, err := m.Save(in.Body.Version, in.Body.Value)
		var inv *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			return nil, huma.Error409Conflict(err.Error())
		case errors.Is(err, config.ErrLocked):
			return nil, huma.Error403Forbidden(err.Error())
		case errors.As(err, &inv):
			return nil, huma.Error422UnprocessableEntity("the settings are not valid", flatten(inv.Err)...)
		case err != nil:
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body config.Result }{res}, nil
	}, func(o *huma.Operation) {
		o.Description = "Checks and saves the whole configuration file (the old one is kept as <file>.bak), then " +
			"re-reads it and puts in use what can be without a restart. Settings under api cannot be changed."
	})
}

// flatten splits joined errors, one per problem.
func flatten(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		var out []error
		for _, e := range j.Unwrap() {
			out = append(out, flatten(e)...)
		}
		return out
	}
	if err == nil {
		return nil
	}
	var out []error
	for _, l := range strings.Split(err.Error(), "\n") {
		if l != "" {
			out = append(out, errors.New(l))
		}
	}
	return out
}
