package router

import (
	"github.com/devtron-labs/devtron/api/restHandler"
	"github.com/gorilla/mux"
)

type SecretSearchRouter interface {
	InitSecretSearchRouter(secretSearchRouter *mux.Router)
}

type SecretSearchRouterImpl struct {
	restHandler restHandler.SecretSearchRestHandler
}

func NewSecretSearchRouterImpl(restHandler restHandler.SecretSearchRestHandler) *SecretSearchRouterImpl {
	return &SecretSearchRouterImpl{restHandler: restHandler}
}

func (router *SecretSearchRouterImpl) InitSecretSearchRouter(secretSearchRouter *mux.Router) {
	secretSearchRouter.Path("/secret/search").
		HandlerFunc(router.restHandler.SearchClusterSecrets).Methods("GET")
	secretSearchRouter.Path("/secret/search/reveal").
		HandlerFunc(router.restHandler.RevealSecretValue).Methods("POST")
}
