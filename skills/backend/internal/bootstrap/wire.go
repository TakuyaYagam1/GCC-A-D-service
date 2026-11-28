//go:build wireinject

package bootstrap

import (
	"github.com/TakuyaYagam1/skills/config"
	"github.com/TakuyaYagam1/skills/internal/adapter/primary/http/v1"
	"github.com/goforj/wire"
)

var appSet = wire.NewSet(
	NewApp,
	newHandlerDependencies,
	v1.NewHandler,
	v1.NewRouter,
)

func newHandlerDependencies() v1.Dependencies {
	return v1.Dependencies{}
}

func Build(config.Config) (*App, error) {
	wire.Build(appSet)
	return nil, nil
}
