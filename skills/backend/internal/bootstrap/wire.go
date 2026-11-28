//go:build wireinject

package bootstrap

import (
	"github.com/TakuyaYagam1/skills/config"
	"github.com/goforj/wire"
)

var appSet = wire.NewSet(NewApp)

func Build(config.Config) (*App, error) {
	wire.Build(appSet)
	return nil, nil
}
